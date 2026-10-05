package dashboard

import (
	"errors"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/assetgraph"
	"github.com/example/pqcscan/internal/model"
)

const maximumProjectionInputs = 10000

var algorithmDisplayPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+:/#()\-]{0,127}$`)

var enterpriseContextKeys = []struct {
	key  string
	id   string
	list bool
}{
	{"organization.application_id", "application_id", false},
	{"organization.business_criticality", "business_criticality", false},
	{"organization.business_unit", "business_unit", false},
	{"organization.data_classification", "data_classification", false},
	{"organization.environment", "environment", false},
	{"organization.regions", "regions", true},
	{"organization.service_id", "service_id", false},
}

type algorithmAccumulator struct {
	algorithm            string
	categories           map[string]struct{}
	uses                 map[string]struct{}
	bases                map[string]struct{}
	detectionCount       int
	suppressedDetections int
	posture              AlgorithmPostureCounts
	parameters           parameterAccumulator
}

type parameterAccumulator struct {
	keySizes, strengths, iterations, tagBits map[int]struct{}
	curves, modes, paddings, digests         map[string]struct{}
	protocols, groups, signatures, sets      map[string]struct{}
	operations                               map[string]AlgorithmOperation
}

func BuildAlgorithmInventory(findings []model.Finding, components []model.Component) (AlgorithmInventory, error) {
	if len(findings) > maximumProjectionInputs || len(components) > maximumProjectionInputs {
		return AlgorithmInventory{}, errors.New("dashboard algorithm inventory input exceeds limit")
	}
	values := make(map[string]*algorithmAccumulator)
	get := func(algorithm string) (*algorithmAccumulator, error) {
		if !boundedProjectionText(algorithm, 1, 128) || !algorithmDisplayPattern.MatchString(algorithm) {
			return nil, errors.New("dashboard algorithm inventory contains invalid algorithm")
		}
		value := values[algorithm]
		if value == nil {
			if len(values) >= maximumProjectionInputs {
				return nil, errors.New("dashboard algorithm inventory unique algorithm limit exceeded")
			}
			value = &algorithmAccumulator{algorithm: algorithm, categories: map[string]struct{}{}, uses: map[string]struct{}{}, bases: map[string]struct{}{}, parameters: newParameterAccumulator()}
			values[algorithm] = value
		}
		return value, nil
	}
	for _, finding := range findings {
		value, err := get(finding.Algorithm)
		if err != nil || !ValidStatus(finding.Status) || !boundedOptionalProjectionText(finding.Category, 128) || !boundedOptionalProjectionText(finding.Use, 128) {
			return AlgorithmInventory{}, errors.New("dashboard algorithm inventory contains invalid finding")
		}
		value.bases["OBSERVED_FINDING"] = struct{}{}
		value.detectionCount++
		if finding.Category != "" {
			if _, exists := value.categories[finding.Category]; !exists && len(value.categories) >= 16 {
				return AlgorithmInventory{}, errors.New("dashboard algorithm inventory category limit exceeded")
			}
			value.categories[finding.Category] = struct{}{}
		}
		if finding.Use != "" {
			if _, exists := value.uses[finding.Use]; !exists && len(value.uses) >= 32 {
				return AlgorithmInventory{}, errors.New("dashboard algorithm inventory use limit exceeded")
			}
			value.uses[finding.Use] = struct{}{}
		}
		if finding.Suppressed {
			value.suppressedDetections++
			continue
		}
		if finding.Parameters != nil {
			if finding.Parameters.Validate() != nil {
				return AlgorithmInventory{}, errors.New("dashboard algorithm inventory contains invalid typed parameters")
			}
			parameters := *finding.Parameters
			if (finding.Detector == "csharp-tree-sitter-v9" || finding.Detector == "csharp-lexical-v9" || finding.Detector == "csharp-tree-sitter-v8" || finding.Detector == "csharp-lexical-v8" || finding.Detector == "csharp-tree-sitter-v7" || finding.Detector == "csharp-lexical-v7" || finding.Detector == "csharp-tree-sitter-v6" || finding.Detector == "csharp-lexical-v6") && (finding.Use == "factory-observation" || finding.Use == "invalid-factory-observation" || finding.Use == "key-generation-request") {
				// Current DTO has no numeric configuration basis. Do not combine
				// source requests with actual parameter arrays for the same family.
				parameters.KeySizeBits, parameters.EstimatedSecurityStrengthBits, parameters.AuthenticationTagBits, parameters.PBKDF2Iterations = 0, 0, 0, 0
			}
			value.parameters.add(parameters)
		}
		switch finding.Status {
		case model.Red:
			value.posture.Red++
		case model.Yellow:
			value.posture.Yellow++
		case model.Green:
			value.posture.Green++
		case model.Gray:
			value.posture.Gray++
		}
	}
	algorithmReferences := 0
	for _, component := range components {
		if len(component.Algorithms) > 64 {
			return AlgorithmInventory{}, errors.New("dashboard algorithm inventory component exceeds algorithm limit")
		}
		for _, algorithm := range component.Algorithms {
			algorithmReferences++
			if algorithmReferences > maximumProjectionInputs {
				return AlgorithmInventory{}, errors.New("dashboard algorithm inventory declaration limit exceeded")
			}
			value, err := get(algorithm)
			if err != nil {
				return AlgorithmInventory{}, err
			}
			value.bases["CBOM_DECLARATION"] = struct{}{}
		}
	}
	ordered := make([]*algorithmAccumulator, 0, len(values))
	for _, value := range values {
		ordered = append(ordered, value)
	}
	sort.Slice(ordered, func(i, j int) bool {
		left, right := strings.ToLower(ordered[i].algorithm), strings.ToLower(ordered[j].algorithm)
		if left == right {
			return ordered[i].algorithm < ordered[j].algorithm
		}
		return left < right
	})
	result := AlgorithmInventory{Total: len(ordered), Truncated: len(ordered) > MaximumAlgorithmSummaries, Items: []AlgorithmSummary{}}
	for _, value := range ordered[:min(len(ordered), MaximumAlgorithmSummaries)] {
		result.Items = append(result.Items, AlgorithmSummary{Algorithm: value.algorithm, Categories: sortedKeys(value.categories), Uses: sortedKeys(value.uses),
			EvidenceBases: sortedKeys(value.bases), DetectionCount: value.detectionCount, SuppressedDetections: value.suppressedDetections, PQC: value.posture,
			Parameters: value.parameters.project()})
	}
	return result, nil
}

func newParameterAccumulator() parameterAccumulator {
	return parameterAccumulator{keySizes: map[int]struct{}{}, strengths: map[int]struct{}{}, iterations: map[int]struct{}{}, tagBits: map[int]struct{}{},
		curves: map[string]struct{}{}, modes: map[string]struct{}{}, paddings: map[string]struct{}{}, digests: map[string]struct{}{}, protocols: map[string]struct{}{},
		groups: map[string]struct{}{}, signatures: map[string]struct{}{}, sets: map[string]struct{}{}, operations: map[string]AlgorithmOperation{}}
}

func (values *parameterAccumulator) add(parameters model.CryptographicParameters) {
	addInt(values.keySizes, parameters.KeySizeBits)
	addInt(values.strengths, parameters.EstimatedSecurityStrengthBits)
	addInt(values.iterations, parameters.PBKDF2Iterations)
	addInt(values.tagBits, parameters.AuthenticationTagBits)
	addString(values.curves, parameters.Curve)
	addString(values.modes, parameters.CipherMode)
	addString(values.paddings, parameters.Padding)
	addString(values.digests, parameters.Digest)
	addString(values.protocols, parameters.ProtocolVersion)
	addString(values.groups, parameters.KeyEstablishmentGroup)
	addString(values.signatures, parameters.SignatureAlgorithm)
	addString(values.sets, parameters.ParameterSet)
	if parameters.Operation != "" {
		key := string(parameters.Operation) + "\x00" + parameters.OperationConfidence
		values.operations[key] = AlgorithmOperation{Operation: parameters.Operation, Confidence: parameters.OperationConfidence}
	}
}

func (values parameterAccumulator) project() AlgorithmParameters {
	result := AlgorithmParameters{KeySizesBits: sortedInts(values.keySizes), EstimatedSecurityStrengthsBits: sortedInts(values.strengths), Curves: sortedKeys(values.curves),
		CipherModes: sortedKeys(values.modes), Paddings: sortedKeys(values.paddings), Digests: sortedKeys(values.digests), ProtocolVersions: sortedKeys(values.protocols),
		KeyEstablishmentGroups: sortedKeys(values.groups), SignatureAlgorithms: sortedKeys(values.signatures), ParameterSets: sortedKeys(values.sets),
		PBKDF2Iterations: sortedInts(values.iterations), AuthenticationTagBits: sortedInts(values.tagBits), Operations: []AlgorithmOperation{}}
	operationKeys := make([]string, 0, len(values.operations))
	for key := range values.operations {
		operationKeys = append(operationKeys, key)
	}
	sort.Strings(operationKeys)
	for _, key := range operationKeys {
		result.Operations = append(result.Operations, values.operations[key])
	}
	for _, values := range []*[]string{&result.Curves, &result.CipherModes, &result.Paddings, &result.Digests, &result.ProtocolVersions,
		&result.KeyEstablishmentGroups, &result.SignatureAlgorithms, &result.ParameterSets} {
		if truncateStrings(values) {
			result.Truncated = true
		}
	}
	for _, values := range []*[]int{&result.KeySizesBits, &result.EstimatedSecurityStrengthsBits, &result.PBKDF2Iterations, &result.AuthenticationTagBits} {
		if truncateInts(values) {
			result.Truncated = true
		}
	}
	if truncateOperations(&result.Operations) {
		result.Truncated = true
	}
	return result
}

func addInt(target map[int]struct{}, value int) {
	if value > 0 {
		target[value] = struct{}{}
	}
}
func addString(target map[string]struct{}, value string) {
	if value != "" {
		target[value] = struct{}{}
	}
}
func sortedInts(values map[int]struct{}) []int {
	result := make([]int, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Ints(result)
	return result
}
func truncateStrings(values *[]string) bool {
	if len(*values) <= MaximumParameterValues {
		return false
	}
	*values = (*values)[:MaximumParameterValues]
	return true
}
func truncateInts(values *[]int) bool {
	if len(*values) <= MaximumParameterValues {
		return false
	}
	*values = (*values)[:MaximumParameterValues]
	return true
}
func truncateOperations(values *[]AlgorithmOperation) bool {
	if len(*values) <= MaximumParameterValues {
		return false
	}
	*values = (*values)[:MaximumParameterValues]
	return true
}

func ProjectEnterpriseContext(set assetgraph.AttributeSet) (EnterpriseContext, error) {
	if err := assetgraph.ValidateAttributeSet(set); err != nil {
		return EnterpriseContext{}, errors.New("dashboard enterprise context failed source validation")
	}
	result := EnterpriseContext{Version: set.Version, ProvenanceKind: set.Provenance.Kind, Confidence: set.Provenance.Confidence,
		ObservedAt: set.Provenance.ObservedAt, ValidFrom: set.ValidFrom, ValidUntil: set.ValidUntil, Fields: []EnterpriseContextField{}}
	for _, candidate := range enterpriseContextKeys {
		value, exists := set.Attributes[candidate.key]
		if !exists {
			continue
		}
		if !candidate.list {
			text, ok := value.(string)
			if !ok || !boundedProjectionText(text, 1, 256) {
				return EnterpriseContext{}, errors.New("dashboard enterprise context contains invalid reviewed field")
			}
			result.Fields = append(result.Fields, EnterpriseContextField{ID: candidate.id, Value: text})
			continue
		}
		items, ok := value.([]string)
		if !ok {
			generic, genericOK := value.([]any)
			if !genericOK {
				return EnterpriseContext{}, errors.New("dashboard enterprise context contains invalid reviewed list")
			}
			items = make([]string, len(generic))
			for index, item := range generic {
				text, textOK := item.(string)
				if !textOK {
					return EnterpriseContext{}, errors.New("dashboard enterprise context contains non-string reviewed list item")
				}
				items[index] = text
			}
		}
		items = append([]string(nil), items...)
		if len(items) < 1 || len(items) > 16 {
			return EnterpriseContext{}, errors.New("dashboard enterprise context reviewed list exceeds limit")
		}
		for _, item := range items {
			if !boundedProjectionText(item, 1, 256) {
				return EnterpriseContext{}, errors.New("dashboard enterprise context contains invalid reviewed list item")
			}
		}
		sort.Strings(items)
		result.Fields = append(result.Fields, EnterpriseContextField{ID: candidate.id, Values: items})
	}
	return result, nil
}

func sortedKeys(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func boundedProjectionText(value string, minimum, maximum int) bool {
	if value != strings.TrimSpace(value) || !utf8.ValidString(value) || len(value) < minimum || len(value) > maximum {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func boundedOptionalProjectionText(value string, maximum int) bool {
	return value == "" || boundedProjectionText(value, 1, maximum)
}
