package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

type pqcscanReportAdapter struct{}

func (pqcscanReportAdapter) Format() Format { return FormatPQCScanReport }

func (pqcscanReportAdapter) Normalize(ctx context.Context, envelope Envelope) (adapterResult, error) {
	var report model.Report
	if err := strictDecode(envelope.Payload, &report); err != nil {
		return adapterResult{}, fmt.Errorf("normalize pqcscan report: %w", err)
	}
	if (report.SchemaVersion != "1.4.0" && report.SchemaVersion != "1.5.0") || report.Asset.ID != envelope.AssetID || report.Asset.Type != envelope.Target.Kind || report.Target != envelope.Target.Identifier {
		return adapterResult{}, errors.New("normalize pqcscan report: schema, asset, or target binding is invalid")
	}
	if len(report.Findings) > MaxFindings || len(report.CBOM) > MaxComponents {
		return adapterResult{}, errors.New("normalize pqcscan report: record limit exceeded")
	}
	findings, unknown, err := normalizeSourceFindings(ctx, envelope, report.Findings, "pqcscan-report-adapter-v1")
	if err != nil {
		return adapterResult{}, err
	}
	components := normalizeComponents(report.CBOM)
	claimedStatus := ""
	if validStatus(report.Status) {
		claimedStatus = string(report.Status)
	}
	result := adapterResult{Findings: findings, Components: components, Coverage: normalizeCoverage(report.Coverage), SourceClaimedStatus: claimedStatus}
	result.Notices = importNotices(unknown, len(report.Findings), "Native report status was preserved only as a source claim; pqcscan recomputed imported posture.")
	return result, nil
}

type sarifAdapter struct{}

func (sarifAdapter) Format() Format { return FormatSARIF }

type sarifDocument struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Results []sarifResult `json:"results"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Locations  []sarifLocation `json:"locations"`
	Properties struct {
		KeyBits        int      `json:"key_bits"`
		ParameterSet   string   `json:"parameter_set"`
		CryptoFunction string   `json:"crypto_function"`
		Algorithm      string   `json:"algorithm"`
		SemanticFacts  []string `json:"semantic_facts"`
	} `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

func (sarifAdapter) Normalize(ctx context.Context, envelope Envelope) (adapterResult, error) {
	var document sarifDocument
	if err := standardDecode(envelope.Payload, &document); err != nil {
		return adapterResult{}, fmt.Errorf("normalize SARIF: %w", err)
	}
	if document.Version != "2.1.0" || len(document.Runs) == 0 || len(document.Runs) > 32 {
		return adapterResult{}, errors.New("normalize SARIF: version must be 2.1.0 with 1-32 runs")
	}
	var findings []model.Finding
	unknown, total := 0, 0
	files := map[string]struct{}{}
	for _, run := range document.Runs {
		if len(run.Results)+total > MaxFindings {
			return adapterResult{}, errors.New("normalize SARIF: result limit exceeded")
		}
		for _, result := range run.Results {
			if err := ctx.Err(); err != nil {
				return adapterResult{}, err
			}
			total++
			ruleID := strings.TrimPrefix(result.RuleID, "pqcscan/")
			observation, ok := canonicalObservation(ruleID, result.Properties.Algorithm)
			if !ok {
				unknown++
				continue
			}
			location := model.Location{File: "external-sarif"}
			if len(result.Locations) > 0 {
				candidate := result.Locations[0].PhysicalLocation.ArtifactLocation.URI
				if safe := safeLocation(candidate); safe != "" {
					location.File = safe
					files[safe] = struct{}{}
				}
				if line := result.Locations[0].PhysicalLocation.Region.StartLine; line > 0 && line <= 100000000 {
					location.Line = line
				}
			}
			facts := safeSemanticFacts(result.Properties.SemanticFacts)
			facts = appendStructuredFacts(facts, observation, result.Properties.KeyBits, result.Properties.ParameterSet, result.Properties.CryptoFunction)
			findings = append(findings, buildFinding(envelope, len(findings), observation, location, facts, "sarif-adapter-v1"))
		}
	}
	coverage := model.Coverage{FilesDiscovered: len(files)}
	return adapterResult{Findings: findings, Coverage: coverage, Notices: importNotices(unknown, total,
		"SARIF imports accept only reviewed pqcscan rule identifiers; vendor-specific mappings require a versioned adapter.")}, nil
}

type cycloneDXAdapter struct{}

func (cycloneDXAdapter) Format() Format { return FormatCycloneDX }

type cycloneDXDocument struct {
	BOMFormat   string             `json:"bomFormat"`
	SpecVersion string             `json:"specVersion"`
	Components  []cycloneComponent `json:"components"`
}

type cycloneComponent struct {
	Type             string `json:"type"`
	BOMRef           string `json:"bom-ref"`
	Name             string `json:"name"`
	Version          string `json:"version"`
	CryptoProperties *struct {
		AssetType           string `json:"assetType"`
		AlgorithmProperties *struct {
			Primitive              string   `json:"primitive"`
			AlgorithmFamily        string   `json:"algorithmFamily"`
			ParameterSetIdentifier string   `json:"parameterSetIdentifier"`
			EllipticCurve          string   `json:"ellipticCurve"`
			Mode                   string   `json:"mode"`
			CryptoFunctions        []string `json:"cryptoFunctions"`
		} `json:"algorithmProperties"`
	} `json:"cryptoProperties"`
}

func (cycloneDXAdapter) Normalize(ctx context.Context, envelope Envelope) (adapterResult, error) {
	var document cycloneDXDocument
	if err := standardDecode(envelope.Payload, &document); err != nil {
		return adapterResult{}, fmt.Errorf("normalize CycloneDX: %w", err)
	}
	if document.BOMFormat != "CycloneDX" || document.SpecVersion != "1.6" || len(document.Components) > MaxComponents {
		return adapterResult{}, errors.New("normalize CycloneDX: expected a bounded CycloneDX 1.6 JSON document")
	}
	var findings []model.Finding
	var components []model.Component
	unknown, total := 0, 0
	for _, component := range document.Components {
		if err := ctx.Err(); err != nil {
			return adapterResult{}, err
		}
		if component.Type != "cryptographic-asset" || component.CryptoProperties == nil || component.CryptoProperties.AssetType != "algorithm" || component.CryptoProperties.AlgorithmProperties == nil {
			continue
		}
		total++
		properties := component.CryptoProperties.AlgorithmProperties
		algorithmText := firstNonEmpty(properties.AlgorithmFamily, component.Name)
		observation, ok := canonicalCycloneObservation(algorithmText, properties.Mode, properties.Primitive)
		if !ok {
			unknown++
			continue
		}
		facts := appendStructuredFacts(nil, observation, parsePositiveInt(properties.ParameterSetIdentifier), properties.ParameterSetIdentifier, first(properties.CryptoFunctions))
		if curve := boundedToken(properties.EllipticCurve, 128); curve != "" {
			facts = append(facts, "CURVE="+strings.ToUpper(curve))
		}
		findings = append(findings, buildFinding(envelope, len(findings), observation, model.Location{File: "external-cbom"}, facts, "cyclonedx-1.6-adapter-v1"))
		components = append(components, model.Component{Name: observation.Algorithm, Type: "cryptographic-asset", Path: safeReference(component.BOMRef),
			Algorithms: []string{observation.Algorithm}, Version: safeParameter(properties.ParameterSetIdentifier), Ecosystem: "CycloneDX"})
	}
	return adapterResult{Findings: findings, Components: components, Notices: importNotices(unknown, total,
		"CycloneDX CBOM imports describe declared inventory, not proof of complete runtime coverage.")}, nil
}

type observation struct {
	RuleID      string
	Algorithm   string
	Category    string
	Status      model.Status
	QuantumRisk bool
}

func canonicalObservation(ruleID, algorithm string) (observation, bool) {
	database, err := cryptodb.Load()
	if err == nil {
		for _, rule := range database.Rules {
			if rule.ID == ruleID {
				return observation{RuleID: rule.ID, Algorithm: rule.Algorithm, Category: rule.Category, Status: rule.Status, QuantumRisk: rule.QuantumRisk}, true
			}
		}
	}
	upper := strings.ToUpper(algorithm)
	switch ruleID {
	case "x509-public-key", "tls-peer-certificate":
		if strings.Contains(upper, "RSA") {
			return observation{RuleID: ruleID, Algorithm: "RSA", Category: "asymmetric", Status: model.Red, QuantumRisk: true}, true
		}
		if strings.Contains(upper, "EC") || strings.Contains(upper, "25519") {
			return observation{RuleID: ruleID, Algorithm: "ECC", Category: "asymmetric", Status: model.Red, QuantumRisk: true}, true
		}
	case "tls-protocol":
		return observation{RuleID: ruleID, Algorithm: "TLS", Category: "protocol", Status: model.Green}, true
	case "tls-key-exchange":
		if strings.Contains(upper, "ML-KEM") || strings.Contains(upper, "MLKEM") {
			return observation{RuleID: ruleID, Algorithm: "ML-KEM", Category: "post-quantum", Status: model.Green}, true
		}
		return observation{RuleID: ruleID, Algorithm: boundedDisplay(algorithm, 128), Category: "asymmetric", Status: model.Red, QuantumRisk: true}, true
	case "private-key-marker", "rsa-private-key-marker":
		return observation{RuleID: ruleID, Algorithm: "Private key material", Category: "key-management", Status: model.Red}, true
	case "private-key-container-marker":
		return observation{RuleID: ruleID, Algorithm: "Private key container", Category: "key-management", Status: model.Gray}, true
	}
	return observation{}, false
}

func canonicalCycloneObservation(family, mode, _ string) (observation, bool) {
	value := strings.ToUpper(strings.NewReplacer("_", "-", " ", "-").Replace(family))
	mode = strings.ToUpper(mode)
	switch {
	case strings.Contains(value, "ML-KEM") || strings.Contains(value, "MLKEM") || strings.Contains(value, "KYBER"):
		return canonicalObservation("ml-kem", family)
	case strings.Contains(value, "ML-DSA") || strings.Contains(value, "MLDSA") || strings.Contains(value, "DILITHIUM"):
		return canonicalObservation("ml-dsa", family)
	case strings.Contains(value, "RSA"):
		return canonicalObservation("rsa", family)
	case strings.Contains(value, "ECDSA") || strings.Contains(value, "ECDH") || strings.Contains(value, "ELLIPTIC") || strings.Contains(value, "X25519") || strings.Contains(value, "ED25519"):
		return canonicalObservation("ecc", family)
	case value == "DSA":
		return canonicalObservation("dsa", family)
	case value == "DH" || strings.Contains(value, "DIFFIE-HELLMAN"):
		return canonicalObservation("diffie-hellman", family)
	case strings.Contains(value, "AES") && (mode == "GCM" || strings.Contains(value, "GCM")):
		return canonicalObservation("aes-gcm", family)
	case strings.Contains(value, "AES") && (mode == "CBC" || strings.Contains(value, "CBC")):
		return canonicalObservation("aes-cbc", family)
	case strings.Contains(value, "AES") && (mode == "ECB" || strings.Contains(value, "ECB")):
		return canonicalObservation("aes-ecb", family)
	case value == "DES":
		return canonicalObservation("des", family)
	case strings.Contains(value, "TDEA") || strings.Contains(value, "TRIPLE-DES") || strings.Contains(value, "3DES"):
		return canonicalObservation("triple-des", family)
	case value == "RC4":
		return canonicalObservation("rc4", family)
	case value == "MD5":
		return canonicalObservation("md5", family)
	case value == "SHA-1" || value == "SHA1":
		return canonicalObservation("sha1", family)
	case strings.Contains(value, "HMAC"):
		return canonicalObservation("hmac", family)
	case strings.Contains(value, "PBKDF2"):
		return canonicalObservation("pbkdf2", family)
	}
	return observation{}, false
}

func normalizeSourceFindings(ctx context.Context, envelope Envelope, source []model.Finding, detector string) ([]model.Finding, int, error) {
	result := make([]model.Finding, 0, len(source))
	unknown := 0
	for _, candidate := range source {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		canonical, ok := canonicalObservation(candidate.RuleID, candidate.Algorithm)
		if !ok {
			unknown++
			continue
		}
		result = append(result, buildFinding(envelope, len(result), canonical,
			model.Location{File: firstNonEmpty(safeLocation(candidate.Location.File), "external-report"), Line: safeLine(candidate.Location.Line)},
			safeSemanticFacts(candidate.SemanticFacts), detector))
	}
	return result, unknown, nil
}

func buildFinding(envelope Envelope, index int, value observation, location model.Location, facts []string, detector string) model.Finding {
	return model.Finding{ID: envelope.ImportID + ":" + strconv.Itoa(index+1), RuleID: value.RuleID, RuleVersion: "external-adapter-1",
		Scanner: envelope.Source.Name, Category: value.Category, Algorithm: value.Algorithm, QuantumRisk: value.QuantumRisk,
		Status: value.Status, Confidence: "medium", Detector: detector, EvidenceKind: "external-import",
		SemanticFacts: facts, Location: location}
}

func normalizeComponents(source []model.Component) []model.Component {
	result := make([]model.Component, 0, len(source))
	for _, component := range source {
		algorithms := make([]string, 0, len(component.Algorithms))
		for _, candidate := range component.Algorithms {
			if value, ok := canonicalCycloneObservation(candidate, "", ""); ok {
				algorithms = append(algorithms, value.Algorithm)
			}
		}
		if len(algorithms) == 0 {
			continue
		}
		result = append(result, model.Component{Name: strings.Join(algorithms, "+"), Type: "cryptographic-asset",
			Path: safeLocation(component.Path), Algorithms: algorithms, Ecosystem: "PQCScan external report"})
	}
	return result
}

var extensionPattern = regexp.MustCompile(`^\.[A-Za-z0-9][A-Za-z0-9+_-]{0,15}$`)

func normalizeCoverage(source model.Coverage) model.Coverage {
	result := source
	result.UnsupportedExtensions = nil
	for _, extension := range source.UnsupportedExtensions {
		if extensionPattern.MatchString(extension) {
			result.UnsupportedExtensions = append(result.UnsupportedExtensions, extension)
		}
		if len(result.UnsupportedExtensions) == 1024 {
			break
		}
	}
	return result
}

var safeFactPattern = regexp.MustCompile(`^(PUBLIC-KEY|KEY_SIZE|MODULUS_LENGTH|RSA_KEYGEN_BITS|CURVE|SIGNATURE|TAG_BITS|ITERATIONS|CRYPTO-OPERATION|TLS-VERSION)=[A-Za-z0-9._:/+ -]{1,128}$`)

func safeSemanticFacts(source []string) []string {
	if len(source) > 32 {
		source = source[:32]
	}
	result := make([]string, 0, len(source))
	for _, fact := range source {
		fact = strings.TrimSpace(fact)
		upper := strings.ToUpper(fact)
		if safeFactPattern.MatchString(fact) && !containsSensitiveMarker(upper) {
			result = append(result, fact)
		}
	}
	return result
}

func appendStructuredFacts(facts []string, value observation, keyBits int, parameterSet, function string) []string {
	if keyBits >= 128 && keyBits <= 32768 && value.RuleID == "rsa" {
		facts = append(facts, "PUBLIC-KEY=RSA-"+strconv.Itoa(keyBits))
	}
	if parameter := boundedToken(parameterSet, 64); parameter != "" {
		facts = append(facts, "KEY_SIZE="+parameter)
	}
	if operation := normalizedOperation(function); operation != "" {
		facts = append(facts, "CRYPTO-OPERATION="+operation)
	}
	return safeSemanticFacts(facts)
}

func normalizedOperation(value string) string {
	switch strings.ToLower(value) {
	case "sign":
		return "signing"
	case "verify":
		return "verification"
	case "encrypt":
		return "encryption"
	case "decrypt":
		return "decryption"
	case "keygen":
		return "key-generation"
	case "keyderive", "derive":
		return "key-derivation"
	case "digest", "hash":
		return "hashing"
	}
	return ""
}

func importNotices(unknown, total int, message string) []Notice {
	result := []Notice{{Code: "NON_AUTHORITATIVE_SOURCE_STATUS", Message: message}}
	if unknown > 0 {
		result = append(result, Notice{Code: "UNMAPPED_OBSERVATIONS", Message: "Unmapped observations were retained only in the source system and were not converted into pqcscan findings.", Count: unknown})
	}
	if total == 0 {
		result = append(result, Notice{Code: "NO_CRYPTO_OBSERVATIONS", Message: "The import contained no recognized cryptographic observations."})
	}
	return result
}

func strictDecode(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("document must contain exactly one JSON value")
	}
	return nil
}

// Standard formats intentionally allow fields outside our reviewed projection:
// SARIF and CycloneDX documents contain extensive standard metadata and defined
// extension points. Ignored fields are never copied to the normalized record.
func standardDecode(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("document must contain exactly one JSON value")
	}
	return nil
}

func safeLocation(value string) string {
	if !boundedText(value, 1, 1024) || filepath.IsAbs(value) || strings.Contains(value, "\\") || strings.Contains(value, "://") || containsSensitiveMarker(strings.ToUpper(value)) {
		return ""
	}
	clean := filepath.Clean(value)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return ""
	}
	return clean
}

func safeReference(value string) string {
	if value := boundedToken(value, 256); value != "" && !containsSensitiveMarker(strings.ToUpper(value)) {
		return value
	}
	return "external-cbom"
}

func safeParameter(value string) string {
	if value := boundedToken(value, 64); value != "" && !containsSensitiveMarker(strings.ToUpper(value)) {
		return value
	}
	return ""
}

func containsSensitiveMarker(value string) bool {
	for _, marker := range []string{"PRIVATE KEY", "SECRET", "PASSWORD", "ACCESS_TOKEN", "API_TOKEN", "CANARY"} {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

func boundedToken(value string, maximum int) string {
	if len(value) == 0 || len(value) > maximum || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n\t") {
		return ""
	}
	return value
}

func boundedDisplay(value string, maximum int) string {
	if !boundedText(value, 1, maximum) {
		return ""
	}
	return value
}

func safeLine(value int) int {
	if value > 0 && value <= 100000000 {
		return value
	}
	return 0
}

func parsePositiveInt(value string) int {
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 || parsed > 32768 {
		return 0
	}
	return parsed
}

func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
