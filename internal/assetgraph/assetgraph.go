// Package assetgraph defines bounded, non-executable asset metadata and
// directed relationship contracts for the hosted control plane. These records
// describe governed context; they never alter scanner findings or readiness.
package assetgraph

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/google/jsonschema-go/jsonschema"
)

const (
	SchemaVersion   = "1.0.0"
	MaxRecordBytes  = 1 << 20
	MaxAttributes   = 32
	StateRegistered = "REGISTERED"
)

//go:embed relationship-types.json
var catalogBytes []byte

//go:embed relationship.schema.json
var relationshipSchemaBytes []byte

//go:embed attribute-set.schema.json
var attributeSetSchemaBytes []byte

type RelationshipType struct {
	ID           string `json:"id"`
	Category     string `json:"category"`
	ForwardLabel string `json:"forward_label"`
	InverseLabel string `json:"inverse_label"`
	Description  string `json:"description"`
	Symmetric    bool   `json:"symmetric"`
}

type TypeCatalog struct {
	SchemaVersion string             `json:"schema_version"`
	Types         []RelationshipType `json:"types"`
}

type Provenance struct {
	Kind       string    `json:"kind"`
	SourceID   string    `json:"source_id"`
	ObservedAt time.Time `json:"observed_at"`
	Confidence string    `json:"confidence"`
	Reference  string    `json:"reference,omitempty"`
}

type Relationship struct {
	SchemaVersion string         `json:"schema_version"`
	ID            string         `json:"id"`
	Version       int64          `json:"version"`
	SourceAssetID string         `json:"source_asset_id"`
	TargetAssetID string         `json:"target_asset_id"`
	TypeID        string         `json:"type_id"`
	Attributes    map[string]any `json:"attributes,omitempty"`
	Provenance    Provenance     `json:"provenance"`
	ValidFrom     time.Time      `json:"valid_from"`
	ValidUntil    *time.Time     `json:"valid_until,omitempty"`
}

type AttributeSet struct {
	SchemaVersion string         `json:"schema_version"`
	AssetID       string         `json:"asset_id"`
	Version       int64          `json:"version"`
	Attributes    map[string]any `json:"attributes"`
	Provenance    Provenance     `json:"provenance"`
	ValidFrom     time.Time      `json:"valid_from"`
	ValidUntil    *time.Time     `json:"valid_until,omitempty"`
}

type RelationshipRecord struct {
	Relationship Relationship `json:"relationship"`
	Digest       string       `json:"digest"`
	State        string       `json:"state"`
	CreatedAt    time.Time    `json:"created_at"`
	CreatedBy    string       `json:"created_by"`
}

type AttributeSetRecord struct {
	AttributeSet AttributeSet `json:"attribute_set"`
	Digest       string       `json:"digest"`
	State        string       `json:"state"`
	CreatedAt    time.Time    `json:"created_at"`
	CreatedBy    string       `json:"created_by"`
}

var (
	relationshipIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,127}$`)
	assetIDPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	typeIDPattern         = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	attributeKeyPattern   = regexp.MustCompile(`^organization\.[a-z0-9][a-z0-9_.-]{0,51}$`)
	sourceIDPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}$`)
	sensitiveKeyPattern   = regexp.MustCompile(`(^|[._-])(password|passwd|credential|credentials|token|private[_-]?key|secret[_-]?value|api[_-]?key)($|[._-])`)
)

func Catalog() (TypeCatalog, error) {
	var catalog TypeCatalog
	decoder := json.NewDecoder(bytes.NewReader(catalogBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&catalog); err != nil {
		return TypeCatalog{}, fmt.Errorf("decode asset relationship catalog: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return TypeCatalog{}, errors.New("decode asset relationship catalog: multiple JSON values")
	}
	if catalog.SchemaVersion != SchemaVersion || len(catalog.Types) == 0 || len(catalog.Types) > 128 {
		return TypeCatalog{}, errors.New("validate asset relationship catalog: invalid schema version or type count")
	}
	seen := make(map[string]struct{}, len(catalog.Types))
	for _, candidate := range catalog.Types {
		if !typeIDPattern.MatchString(candidate.ID) || !validCategory(candidate.Category) || !boundedText(candidate.ForwardLabel, 1, 128) || !boundedText(candidate.InverseLabel, 1, 128) || !boundedText(candidate.Description, 1, 1024) {
			return TypeCatalog{}, fmt.Errorf("validate asset relationship catalog: invalid type %q", candidate.ID)
		}
		if _, exists := seen[candidate.ID]; exists {
			return TypeCatalog{}, fmt.Errorf("validate asset relationship catalog: duplicate type %q", candidate.ID)
		}
		if candidate.Symmetric && candidate.ForwardLabel != candidate.InverseLabel {
			return TypeCatalog{}, fmt.Errorf("validate asset relationship catalog: symmetric type %q has different labels", candidate.ID)
		}
		seen[candidate.ID] = struct{}{}
	}
	sort.Slice(catalog.Types, func(i, j int) bool { return catalog.Types[i].ID < catalog.Types[j].ID })
	return catalog, nil
}

func ParseRelationship(data []byte) (Relationship, error) {
	if err := validateRecordSize(data, "asset relationship"); err != nil {
		return Relationship{}, err
	}
	if err := validateJSONSchema(data, relationshipSchemaBytes); err != nil {
		return Relationship{}, fmt.Errorf("validate asset relationship schema: %w", err)
	}
	var relationship Relationship
	if err := strictDecode(data, &relationship); err != nil {
		return Relationship{}, fmt.Errorf("decode asset relationship: %w", err)
	}
	if err := validateRelationshipSemantics(relationship); err != nil {
		return Relationship{}, err
	}
	return relationship, nil
}

func ValidateRelationship(relationship Relationship) error {
	data, err := json.Marshal(relationship)
	if err != nil {
		return fmt.Errorf("validate asset relationship: encode: %w", err)
	}
	_, err = ParseRelationship(data)
	return err
}

func ParseAttributeSet(data []byte) (AttributeSet, error) {
	if err := validateRecordSize(data, "asset attribute set"); err != nil {
		return AttributeSet{}, err
	}
	if err := validateJSONSchema(data, attributeSetSchemaBytes); err != nil {
		return AttributeSet{}, fmt.Errorf("validate asset attribute set schema: %w", err)
	}
	var set AttributeSet
	if err := strictDecode(data, &set); err != nil {
		return AttributeSet{}, fmt.Errorf("decode asset attribute set: %w", err)
	}
	if err := validateAttributeSetSemantics(set); err != nil {
		return AttributeSet{}, err
	}
	return set, nil
}

func ValidateAttributeSet(set AttributeSet) error {
	data, err := json.Marshal(set)
	if err != nil {
		return fmt.Errorf("validate asset attribute set: encode: %w", err)
	}
	_, err = ParseAttributeSet(data)
	return err
}

func DigestRelationship(relationship Relationship) (string, error) {
	if err := ValidateRelationship(relationship); err != nil {
		return "", err
	}
	data, err := json.Marshal(relationship)
	if err != nil {
		return "", err
	}
	return contentdigest.Compute(data, contentdigest.DefaultAlgorithm)
}

func DigestAttributeSet(set AttributeSet) (string, error) {
	if err := ValidateAttributeSet(set); err != nil {
		return "", err
	}
	data, err := json.Marshal(set)
	if err != nil {
		return "", err
	}
	return contentdigest.Compute(data, contentdigest.DefaultAlgorithm)
}

func VerifyRelationshipDigest(relationship Relationship, digest string) error {
	data, err := json.Marshal(relationship)
	if err != nil {
		return err
	}
	return contentdigest.Verify(data, digest)
}

func VerifyAttributeSetDigest(set AttributeSet, digest string) error {
	data, err := json.Marshal(set)
	if err != nil {
		return err
	}
	return contentdigest.Verify(data, digest)
}

func RelationshipSchema() []byte { return append([]byte(nil), relationshipSchemaBytes...) }
func AttributeSetSchema() []byte { return append([]byte(nil), attributeSetSchemaBytes...) }
func CatalogJSON() []byte        { return append([]byte(nil), catalogBytes...) }

func validateRelationshipSemantics(relationship Relationship) error {
	if relationship.SchemaVersion != SchemaVersion || !relationshipIDPattern.MatchString(relationship.ID) || relationship.Version < 1 || relationship.Version > 2147483647 {
		return errors.New("validate asset relationship: invalid identity, version, or schema version")
	}
	if !assetIDPattern.MatchString(relationship.SourceAssetID) || !assetIDPattern.MatchString(relationship.TargetAssetID) || relationship.SourceAssetID == relationship.TargetAssetID {
		return errors.New("validate asset relationship: source and target must be distinct valid asset ids")
	}
	catalog, err := Catalog()
	if err != nil {
		return err
	}
	found := false
	for _, candidate := range catalog.Types {
		if candidate.ID == relationship.TypeID {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("validate asset relationship: unknown relationship type %q", relationship.TypeID)
	}
	if err := validateAttributes(relationship.Attributes, false); err != nil {
		return err
	}
	return validateTemporalAndProvenance(relationship.ValidFrom, relationship.ValidUntil, relationship.Provenance)
}

func validateAttributeSetSemantics(set AttributeSet) error {
	if set.SchemaVersion != SchemaVersion || !assetIDPattern.MatchString(set.AssetID) || set.Version < 1 || set.Version > 2147483647 {
		return errors.New("validate asset attribute set: invalid asset id, version, or schema version")
	}
	if err := validateAttributes(set.Attributes, true); err != nil {
		return err
	}
	return validateTemporalAndProvenance(set.ValidFrom, set.ValidUntil, set.Provenance)
}

func validateAttributes(attributes map[string]any, required bool) error {
	if required && len(attributes) == 0 {
		return errors.New("validate asset graph: at least one attribute is required")
	}
	if len(attributes) > MaxAttributes {
		return errors.New("validate asset graph: too many attributes")
	}
	keys := make([]string, 0, len(attributes))
	for key := range attributes {
		if !attributeKeyPattern.MatchString(key) {
			return fmt.Errorf("validate asset graph: invalid or reserved attribute key %q", key)
		}
		if sensitiveKeyPattern.MatchString(strings.TrimPrefix(key, "organization.")) {
			return fmt.Errorf("validate asset graph: credential-oriented attribute key %q is prohibited", key)
		}
		if containsPrivateKeyMarker(attributes[key]) {
			return fmt.Errorf("validate asset graph: private-key marker in attribute %q is prohibited", key)
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return nil
}

func validateTemporalAndProvenance(validFrom time.Time, validUntil *time.Time, provenance Provenance) error {
	if validFrom.IsZero() || !isUTC(validFrom) || (validUntil != nil && (validUntil.IsZero() || !isUTC(*validUntil) || !validUntil.After(validFrom))) {
		return errors.New("validate asset graph: validity timestamps must be UTC, non-zero, and ordered")
	}
	if provenance.Kind != "manual" && provenance.Kind != "import" {
		return errors.New("validate asset graph: tenant-authored provenance must be manual or import")
	}
	if !sourceIDPattern.MatchString(provenance.SourceID) || provenance.ObservedAt.IsZero() || !isUTC(provenance.ObservedAt) || (provenance.Confidence != "declared" && provenance.Confidence != "verified") {
		return errors.New("validate asset graph: provenance is invalid")
	}
	if provenance.Reference != "" && !validReference(provenance.Reference) {
		return errors.New("validate asset graph: provenance reference must be HTTPS or URN without credentials or fragment")
	}
	return nil
}

func validateJSONSchema(data, schemaData []byte) error {
	var schema jsonschema.Schema
	if err := json.Unmarshal(schemaData, &schema); err != nil {
		return err
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return err
	}
	var instance any
	if err := json.Unmarshal(data, &instance); err != nil {
		return err
	}
	return resolved.Validate(instance)
}

func strictDecode(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}

func validateRecordSize(data []byte, name string) error {
	if len(data) == 0 || len(data) > MaxRecordBytes {
		return fmt.Errorf("%s must be between 1 byte and 1 MiB", name)
	}
	return nil
}

func validReference(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return false
	}
	return (parsed.Scheme == "https" && parsed.Host != "") || (parsed.Scheme == "urn" && parsed.Opaque != "")
}

func containsPrivateKeyMarker(value any) bool {
	check := func(candidate string) bool {
		upper := strings.ToUpper(candidate)
		return strings.Contains(upper, "-----BEGIN") && strings.Contains(upper, "PRIVATE KEY")
	}
	switch typed := value.(type) {
	case string:
		return check(typed)
	case []string:
		for _, candidate := range typed {
			if check(candidate) {
				return true
			}
		}
	case []any:
		for _, candidate := range typed {
			if text, ok := candidate.(string); ok && check(text) {
				return true
			}
		}
	}
	return false
}

func validCategory(value string) bool {
	switch value {
	case "dependency", "communication", "data", "deployment", "security", "operations", "continuity", "composition", "business":
		return true
	default:
		return false
	}
}

func boundedText(value string, minimum, maximum int) bool {
	return strings.TrimSpace(value) == value && len(value) >= minimum && len(value) <= maximum && !strings.ContainsRune(value, '\x00')
}

func isUTC(value time.Time) bool {
	_, offset := value.Zone()
	return offset == 0
}
