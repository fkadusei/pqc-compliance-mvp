// Package policyprofile defines the immutable, non-executable contract used to
// register regional, industry, platform, and organization policy profiles.
// Registration does not activate a profile for scanning; activation requires a
// separately reviewed evaluator and signed distribution path.
package policyprofile

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/model"
	"github.com/google/jsonschema-go/jsonschema"
)

const (
	SchemaVersion   = "1.0.0"
	MaxProfileBytes = 1 << 20
	MaxRules        = 1000
)

// DigestAlgorithm identifies a reviewed policy-profile content digest. The
// allowlist is deliberately closed: callers cannot select an arbitrary hash
// name, and unknown algorithms fail closed during verification.
type DigestAlgorithm string

const (
	DigestSHA256   DigestAlgorithm = "sha256"
	DigestSHA384   DigestAlgorithm = "sha384"
	DigestSHA3_384 DigestAlgorithm = "sha3-384"
	DigestSHA3_512 DigestAlgorithm = "sha3-512"

	// DefaultDigestAlgorithm is used for newly registered policy profiles.
	// SHA-256 remains verification-compatible for existing records.
	DefaultDigestAlgorithm DigestAlgorithm = DigestSHA3_384
)

//go:embed profile.schema.json
var schemaBytes []byte

type AuthorityType string

const (
	AuthorityPlatform     AuthorityType = "platform"
	AuthorityRegional     AuthorityType = "regional"
	AuthorityIndustry     AuthorityType = "industry"
	AuthorityOrganization AuthorityType = "organization"
)

type EnforcementMode string

const (
	ModeAdvisory EnforcementMode = "advisory"
	ModeEnforced EnforcementMode = "enforced"
)

type RequirementKind string

const (
	RequirementDeny                   RequirementKind = "deny"
	RequirementMinimumKeyBits         RequirementKind = "minimum-key-bits"
	RequirementMinimumKDFIterations   RequirementKind = "minimum-kdf-iterations"
	RequirementMinimumTagBits         RequirementKind = "minimum-tag-bits"
	RequirementAllowedTLSVersions     RequirementKind = "allowed-tls-versions"
	RequirementCertificateValidAtScan RequirementKind = "certificate-valid-at-scan"
	RequirementCertificateKeyUsage    RequirementKind = "certificate-key-usage"
	RequirementKnownOperationContext  RequirementKind = "known-operation-context"
)

type Issuer struct {
	ID   string        `json:"id"`
	Name string        `json:"name"`
	Type AuthorityType `json:"type"`
}

type Source struct {
	Title       string    `json:"title"`
	URI         string    `json:"uri"`
	PublishedAt time.Time `json:"published_at"`
}

type Compatibility struct {
	EngineVersions       []string `json:"engine_versions"`
	JobSchemaVersions    []string `json:"job_schema_versions"`
	ReportSchemaVersions []string `json:"report_schema_versions"`
	RulesetDigests       []string `json:"ruleset_digests,omitempty"`
}

type Selector struct {
	AssetTypes  []string                `json:"asset_types,omitempty"`
	ScannerIDs  []string                `json:"scanner_ids,omitempty"`
	CryptoRules []string                `json:"crypto_rule_ids,omitempty"`
	Algorithms  []string                `json:"algorithms,omitempty"`
	Operations  []model.CryptoOperation `json:"operations,omitempty"`
}

type Requirement struct {
	Kind          RequirementKind `json:"kind"`
	Minimum       int             `json:"minimum,omitempty"`
	AllowedValues []string        `json:"allowed_values,omitempty"`
}

type Rule struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Reference   string                 `json:"reference"`
	Selector    Selector               `json:"selector"`
	Requirement Requirement            `json:"requirement"`
	Violation   model.ComplianceStatus `json:"violation"`
}

type Profile struct {
	SchemaVersion string          `json:"schema_version"`
	ID            string          `json:"id"`
	Version       string          `json:"version"`
	Name          string          `json:"name"`
	Description   string          `json:"description"`
	Issuer        Issuer          `json:"issuer"`
	Mode          EnforcementMode `json:"mode"`
	Jurisdictions []string        `json:"jurisdictions,omitempty"`
	Industries    []string        `json:"industries,omitempty"`
	EffectiveAt   time.Time       `json:"effective_at"`
	ExpiresAt     *time.Time      `json:"expires_at,omitempty"`
	Source        Source          `json:"source"`
	Compatibility Compatibility   `json:"compatibility"`
	Rules         []Rule          `json:"rules"`
}

type State string

const StateRegistered State = "REGISTERED"

// Record adds server-authored audit metadata to an immutable profile. There is
// intentionally no activation state or update operation in schema 1.0.0.
type Record struct {
	Profile   Profile   `json:"profile"`
	Digest    string    `json:"digest"`
	State     State     `json:"state"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

type CompatibilityInput struct {
	EngineVersion       string
	JobSchemaVersion    string
	ReportSchemaVersion string
	RulesetDigest       string
}

var (
	idPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,127}$`)
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	tokenPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$`)
	regionPattern  = regexp.MustCompile(`^[A-Z]{2}$`)
)

func Parse(data []byte) (Profile, error) {
	if len(data) == 0 || len(data) > MaxProfileBytes {
		return Profile{}, errors.New("policy profile must be between 1 byte and 1 MiB")
	}
	if err := validateJSONSchema(data); err != nil {
		return Profile{}, fmt.Errorf("validate policy profile schema: %w", err)
	}
	var profile Profile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil {
		return Profile{}, fmt.Errorf("decode policy profile: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err == nil {
		return Profile{}, errors.New("decode policy profile: multiple JSON values")
	}
	if err := Validate(profile); err != nil {
		return Profile{}, err
	}
	return profile, nil
}

func Validate(profile Profile) error {
	if profile.SchemaVersion != SchemaVersion {
		return fmt.Errorf("validate policy profile: unsupported schema version %q", profile.SchemaVersion)
	}
	if !idPattern.MatchString(profile.ID) || !versionPattern.MatchString(profile.Version) {
		return errors.New("validate policy profile: invalid profile id or version")
	}
	if !boundedText(profile.Name, 1, 256) || !boundedText(profile.Description, 1, 2048) {
		return errors.New("validate policy profile: name or description is invalid")
	}
	if !idPattern.MatchString(profile.Issuer.ID) || !boundedText(profile.Issuer.Name, 1, 256) || !validAuthority(profile.Issuer.Type) {
		return errors.New("validate policy profile: issuer is invalid")
	}
	if profile.Issuer.Type == AuthorityRegional && len(profile.Jurisdictions) == 0 {
		return errors.New("validate policy profile: regional authority requires at least one jurisdiction")
	}
	if profile.Issuer.Type == AuthorityIndustry && len(profile.Industries) == 0 {
		return errors.New("validate policy profile: industry authority requires at least one industry")
	}
	if profile.Mode != ModeAdvisory && profile.Mode != ModeEnforced {
		return errors.New("validate policy profile: mode must be advisory or enforced")
	}
	if profile.EffectiveAt.IsZero() || !isUTC(profile.EffectiveAt) || (profile.ExpiresAt != nil && (profile.ExpiresAt.IsZero() || !isUTC(*profile.ExpiresAt) || !profile.ExpiresAt.After(profile.EffectiveAt))) {
		return errors.New("validate policy profile: effective and expiry timestamps must be UTC and ordered")
	}
	if !boundedText(profile.Source.Title, 1, 512) || len(profile.Source.URI) > 2048 || profile.Source.PublishedAt.IsZero() || !isUTC(profile.Source.PublishedAt) || !validSourceURI(profile.Source.URI) {
		return errors.New("validate policy profile: source metadata is invalid")
	}
	if err := validateTokens("jurisdiction", profile.Jurisdictions, 32, regionPattern); err != nil {
		return err
	}
	if err := validateTokens("industry", profile.Industries, 32, tokenPattern); err != nil {
		return err
	}
	if err := validateCompatibility(profile.Compatibility); err != nil {
		return err
	}
	if len(profile.Rules) == 0 || len(profile.Rules) > MaxRules {
		return fmt.Errorf("validate policy profile: rules must contain 1-%d entries", MaxRules)
	}
	seen := make(map[string]struct{}, len(profile.Rules))
	for index, rule := range profile.Rules {
		if err := validateRule(rule); err != nil {
			return fmt.Errorf("validate policy profile: rule %d: %w", index, err)
		}
		if _, exists := seen[rule.ID]; exists {
			return fmt.Errorf("validate policy profile: duplicate rule id %q", rule.ID)
		}
		seen[rule.ID] = struct{}{}
	}
	return nil
}

func Digest(profile Profile) (string, error) {
	return DigestWithAlgorithm(profile, DefaultDigestAlgorithm)
}

// DigestWithAlgorithm returns a deterministic digest over the normalized Go
// representation of a validated profile. It exists for controlled migrations
// and compatibility testing; normal registration uses Digest and therefore the
// reviewed default rather than tenant-selected input.
func DigestWithAlgorithm(profile Profile, algorithm DigestAlgorithm) (string, error) {
	if err := Validate(profile); err != nil {
		return "", err
	}
	data, err := json.Marshal(profile)
	if err != nil {
		return "", fmt.Errorf("digest policy profile: %w", err)
	}
	if len(data) > MaxProfileBytes {
		return "", errors.New("digest policy profile: profile exceeds 1 MiB")
	}
	var sum []byte
	switch algorithm {
	case DigestSHA256:
		value := sha256.Sum256(data)
		sum = value[:]
	case DigestSHA384:
		value := sha512.Sum384(data)
		sum = value[:]
	case DigestSHA3_384:
		value := sha3.Sum384(data)
		sum = value[:]
	case DigestSHA3_512:
		value := sha3.Sum512(data)
		sum = value[:]
	default:
		return "", fmt.Errorf("digest policy profile: unsupported digest algorithm %q", algorithm)
	}
	return string(algorithm) + ":" + hex.EncodeToString(sum), nil
}

// ParseDigest validates the external algorithm:value representation and
// returns a private copy of the decoded digest. Only reviewed algorithms and
// exact output sizes are accepted.
func ParseDigest(encoded string) (DigestAlgorithm, []byte, error) {
	algorithmText, value, found := strings.Cut(encoded, ":")
	if !found || algorithmText == "" || value == "" {
		return "", nil, errors.New("invalid digest encoding")
	}
	algorithm := DigestAlgorithm(algorithmText)
	expectedBytes := 0
	switch algorithm {
	case DigestSHA256:
		expectedBytes = sha256.Size
	case DigestSHA384, DigestSHA3_384:
		expectedBytes = sha512.Size384
	case DigestSHA3_512:
		expectedBytes = sha512.Size
	default:
		return "", nil, fmt.Errorf("unsupported digest algorithm %q", algorithm)
	}
	if len(value) != expectedBytes*2 || value != strings.ToLower(value) {
		return "", nil, fmt.Errorf("invalid %s digest length or encoding", algorithm)
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != expectedBytes {
		return "", nil, fmt.Errorf("invalid %s digest value", algorithm)
	}
	return algorithm, decoded, nil
}

// ValidateDigest validates a digest without exposing its decoded bytes.
func ValidateDigest(encoded string) error {
	_, _, err := ParseDigest(encoded)
	return err
}

// VerifyDigest recomputes a profile using the algorithm named by the stored
// digest. This preserves immutable SHA-256 records while new records use the
// stronger default and prevents algorithm-confusion or downgrade fallback.
func VerifyDigest(profile Profile, encoded string) error {
	algorithm, _, err := ParseDigest(encoded)
	if err != nil {
		return fmt.Errorf("verify policy profile digest: %w", err)
	}
	actual, err := DigestWithAlgorithm(profile, algorithm)
	if err != nil {
		return err
	}
	if actual != encoded {
		return errors.New("verify policy profile digest: digest does not match content")
	}
	return nil
}

func CheckCompatibility(profile Profile, input CompatibilityInput) error {
	if err := Validate(profile); err != nil {
		return err
	}
	checks := []struct {
		name  string
		value string
		set   []string
	}{
		{"engine version", input.EngineVersion, profile.Compatibility.EngineVersions},
		{"job schema version", input.JobSchemaVersion, profile.Compatibility.JobSchemaVersions},
		{"report schema version", input.ReportSchemaVersion, profile.Compatibility.ReportSchemaVersions},
	}
	for _, check := range checks {
		if !contains(check.set, check.value) {
			return fmt.Errorf("policy profile is incompatible with %s %q", check.name, check.value)
		}
	}
	if len(profile.Compatibility.RulesetDigests) > 0 && !contains(profile.Compatibility.RulesetDigests, input.RulesetDigest) {
		return fmt.Errorf("policy profile is incompatible with ruleset digest %q", input.RulesetDigest)
	}
	return nil
}

func ActiveAt(profile Profile, at time.Time) bool {
	if at.IsZero() || !isUTC(at) || at.Before(profile.EffectiveAt) {
		return false
	}
	return profile.ExpiresAt == nil || at.Before(*profile.ExpiresAt)
}

func validateRule(rule Rule) error {
	if !idPattern.MatchString(rule.ID) || !boundedText(rule.Title, 1, 256) || !boundedText(rule.Reference, 1, 1024) {
		return errors.New("identity, title, or reference is invalid")
	}
	if err := validateSelector(rule.Selector); err != nil {
		return err
	}
	switch rule.Violation {
	case model.ComplianceDisallowed, model.ComplianceDeprecated, model.ComplianceLegacyUse, model.ComplianceReviewRequired:
	default:
		return errors.New("violation must be DISALLOWED, DEPRECATED, LEGACY_USE, or REVIEW_REQUIRED")
	}
	requirement := rule.Requirement
	switch requirement.Kind {
	case RequirementDeny, RequirementCertificateValidAtScan, RequirementKnownOperationContext:
		if requirement.Minimum != 0 || len(requirement.AllowedValues) != 0 {
			return errors.New("requirement does not accept parameters")
		}
	case RequirementMinimumKeyBits, RequirementMinimumKDFIterations, RequirementMinimumTagBits:
		if requirement.Minimum < 1 || requirement.Minimum > 1_000_000_000 || len(requirement.AllowedValues) != 0 {
			return errors.New("minimum requirement needs one bounded positive minimum")
		}
	case RequirementAllowedTLSVersions, RequirementCertificateKeyUsage:
		if requirement.Minimum != 0 || len(requirement.AllowedValues) == 0 || len(requirement.AllowedValues) > 64 {
			return errors.New("allowed-values requirement needs 1-64 values")
		}
		if err := validateTokens("allowed value", requirement.AllowedValues, 64, tokenPattern); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported requirement kind %q", requirement.Kind)
	}
	return nil
}

func validateSelector(selector Selector) error {
	count := len(selector.AssetTypes) + len(selector.ScannerIDs) + len(selector.CryptoRules) + len(selector.Algorithms) + len(selector.Operations)
	if count == 0 || count > 128 {
		return errors.New("selector must contain 1-128 bounded values")
	}
	if err := validateTokens("asset type", selector.AssetTypes, 16, tokenPattern); err != nil {
		return err
	}
	if err := validateTokens("scanner id", selector.ScannerIDs, 32, tokenPattern); err != nil {
		return err
	}
	if err := validateTokens("crypto rule id", selector.CryptoRules, 64, tokenPattern); err != nil {
		return err
	}
	if err := validateStrings("algorithm", selector.Algorithms, 64); err != nil {
		return err
	}
	for _, operation := range selector.Operations {
		if !validOperation(operation) {
			return fmt.Errorf("unsupported operation %q", operation)
		}
	}
	seenOperations := make(map[model.CryptoOperation]struct{}, len(selector.Operations))
	for _, operation := range selector.Operations {
		if _, exists := seenOperations[operation]; exists {
			return fmt.Errorf("duplicate operation %q", operation)
		}
		seenOperations[operation] = struct{}{}
	}
	return nil
}

func validateCompatibility(value Compatibility) error {
	sets := []struct {
		name string
		set  []string
	}{
		{"engine version", value.EngineVersions},
		{"job schema version", value.JobSchemaVersions},
		{"report schema version", value.ReportSchemaVersions},
	}
	for _, candidate := range sets {
		if len(candidate.set) == 0 {
			return fmt.Errorf("validate policy profile: at least one %s is required", candidate.name)
		}
		if err := validateTokens(candidate.name, candidate.set, 64, versionPattern); err != nil {
			return err
		}
	}
	if len(value.RulesetDigests) > 64 {
		return errors.New("validate policy profile: too many ruleset digests")
	}
	seenDigests := make(map[string]struct{}, len(value.RulesetDigests))
	for _, digest := range value.RulesetDigests {
		if err := ValidateDigest(digest); err != nil {
			return errors.New("validate policy profile: invalid ruleset digest")
		}
		if _, exists := seenDigests[digest]; exists {
			return errors.New("validate policy profile: duplicate ruleset digest")
		}
		seenDigests[digest] = struct{}{}
	}
	return nil
}

func validateTokens(name string, values []string, maximum int, pattern *regexp.Regexp) error {
	if len(values) > maximum {
		return fmt.Errorf("validate policy profile: too many %s values", name)
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if !pattern.MatchString(value) {
			return fmt.Errorf("validate policy profile: invalid %s %q", name, value)
		}
		if _, exists := seen[value]; exists {
			return fmt.Errorf("validate policy profile: duplicate %s %q", name, value)
		}
		seen[value] = struct{}{}
	}
	return nil
}

func validateStrings(name string, values []string, maximum int) error {
	if len(values) > maximum {
		return fmt.Errorf("validate policy profile: too many %s values", name)
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if !boundedText(value, 1, 128) || strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("validate policy profile: invalid %s", name)
		}
		key := strings.ToUpper(value)
		if _, exists := seen[key]; exists {
			return fmt.Errorf("validate policy profile: duplicate %s %q", name, value)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func validateJSONSchema(data []byte) error {
	var schema jsonschema.Schema
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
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

func validSourceURI(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	return (parsed.Scheme == "https" && parsed.Host != "") || (parsed.Scheme == "urn" && parsed.Opaque != "")
}

func validAuthority(value AuthorityType) bool {
	return value == AuthorityPlatform || value == AuthorityRegional || value == AuthorityIndustry || value == AuthorityOrganization
}

func validOperation(value model.CryptoOperation) bool {
	switch value {
	case model.OperationUnknown, model.OperationKeyGeneration, model.OperationSigning, model.OperationVerification,
		model.OperationEncryption, model.OperationDecryption, model.OperationLegacyRead, model.OperationHashing,
		model.OperationNonSecurityChecksum, model.OperationMessageAuthentication, model.OperationKeyDerivation,
		model.OperationRandomGeneration, model.OperationNonceGeneration, model.OperationKeyEstablishment,
		model.OperationTransportProtection, model.OperationCertificateValidation, model.OperationPrivateKeyStorage:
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

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func Schema() []byte {
	return append([]byte(nil), schemaBytes...)
}
