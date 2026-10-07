package model

import (
	"encoding/hex"
	"io/fs"
	"strings"
	"time"
)

type Status string

const (
	Red    Status = "RED"
	Yellow Status = "YELLOW"
	Green  Status = "GREEN"
	Gray   Status = "GRAY"
)

type ComplianceStatus string

const (
	ComplianceDisallowed     ComplianceStatus = "DISALLOWED"
	ComplianceDeprecated     ComplianceStatus = "DEPRECATED"
	ComplianceLegacyUse      ComplianceStatus = "LEGACY_USE"
	ComplianceAcceptable     ComplianceStatus = "ACCEPTABLE"
	ComplianceReviewRequired ComplianceStatus = "REVIEW_REQUIRED"
	ComplianceNotApplicable  ComplianceStatus = "NOT_APPLICABLE"
)

// CryptoOperation is the bounded operation context inferred from collected
// evidence. Unknown is intentional: static evidence must not invent an active
// operation or a legacy-use exception.
type CryptoOperation string

const (
	OperationUnknown               CryptoOperation = "unknown"
	OperationKeyGeneration         CryptoOperation = "key-generation"
	OperationSigning               CryptoOperation = "signing"
	OperationVerification          CryptoOperation = "verification"
	OperationEncryption            CryptoOperation = "encryption"
	OperationDecryption            CryptoOperation = "decryption"
	OperationLegacyRead            CryptoOperation = "legacy-read"
	OperationHashing               CryptoOperation = "hashing"
	OperationNonSecurityChecksum   CryptoOperation = "non-security-checksum"
	OperationMessageAuthentication CryptoOperation = "message-authentication"
	OperationKeyDerivation         CryptoOperation = "key-derivation"
	OperationRandomGeneration      CryptoOperation = "random-generation"
	OperationNonceGeneration       CryptoOperation = "nonce-generation"
	OperationKeyEstablishment      CryptoOperation = "key-establishment"
	OperationTransportProtection   CryptoOperation = "transport-protection"
	OperationCertificateValidation CryptoOperation = "certificate-validation"
	OperationPrivateKeyStorage     CryptoOperation = "private-key-storage"
)

type ClassicalAssessment struct {
	Status              Status          `json:"status"`
	Reason              string          `json:"reason"`
	StrengthBits        int             `json:"security_strength_bits,omitempty"`
	Operation           CryptoOperation `json:"operation,omitempty"`
	OperationConfidence string          `json:"operation_confidence,omitempty"`
}

type StandardAssessment struct {
	Profile   string           `json:"profile"`
	Version   string           `json:"version"`
	Status    ComplianceStatus `json:"status"`
	Reference string           `json:"reference"`
	Reason    string           `json:"reason"`
}

type ClassicalPosture struct {
	Status     Status         `json:"status"`
	Conclusion string         `json:"conclusion"`
	Summary    map[Status]int `json:"summary"`
}

type StandardsPosture struct {
	Profile    string                   `json:"profile"`
	Version    string                   `json:"version"`
	Status     Status                   `json:"status"`
	Conclusion string                   `json:"conclusion"`
	Summary    map[ComplianceStatus]int `json:"summary"`
}

type Location struct {
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
}

type Owner struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	Team  string `json:"team,omitempty"`
}

type Asset struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Platform    string    `json:"platform,omitempty"`
	LastScanned time.Time `json:"last_scanned"`
	Owner       *Owner    `json:"owner,omitempty"`
}

type Finding struct {
	Assessment      *Assessment              `json:"assessment,omitempty"`
	LocalSourceRole *LocalSourceRoleEvidence `json:"-"`
	ID              string                   `json:"id"`
	RuleID          string                   `json:"rule_id"`
	RuleVersion     string                   `json:"rule_version"`
	Scanner         string                   `json:"scanner"`
	Category        string                   `json:"category"`
	Algorithm       string                   `json:"algorithm"`
	Use             string                   `json:"use,omitempty"`
	QuantumRisk     bool                     `json:"quantum_risk"`
	Status          Status                   `json:"status"`
	Confidence      string                   `json:"confidence"`
	Detector        string                   `json:"detector"`
	EvidenceKind    string                   `json:"evidence_kind"`
	SemanticFacts   []string                 `json:"semantic_facts,omitempty"`
	Location        Location                 `json:"location"`
	Locations       []Location               `json:"locations,omitempty"`
	Suppressed      bool                     `json:"suppressed,omitempty"`
	SuppressionID   string                   `json:"suppression_id,omitempty"`
	Evidence        string                   `json:"evidence,omitempty"`
	Remediation     string                   `json:"remediation,omitempty"`
	Classical       *ClassicalAssessment     `json:"classical_security,omitempty"`
	Standards       []StandardAssessment     `json:"standards,omitempty"`
	Parameters      *CryptographicParameters `json:"cryptographic_parameters,omitempty"`
}

type Suppression struct {
	ID            string `json:"id"`
	RuleID        string `json:"rule_id"`
	Path          string `json:"path"`
	Line          int    `json:"line,omitempty"`
	Owner         string `json:"owner"`
	Justification string `json:"justification"`
	Expires       string `json:"expires"`
	Used          bool   `json:"used"`
}

type Coverage struct {
	FilesDiscovered        int      `json:"files_discovered"`
	FilesScanned           int      `json:"files_scanned"`
	FilesSkipped           int      `json:"files_skipped"`
	FilesIgnored           int      `json:"files_intentionally_ignored"`
	ManifestsDiscovered    int      `json:"manifests_discovered"`
	ManifestsAnalyzed      int      `json:"manifests_analyzed"`
	ManifestsFailed        int      `json:"manifests_failed"`
	CertificatesDiscovered int      `json:"certificates_discovered"`
	CertificatesAnalyzed   int      `json:"certificates_analyzed"`
	CertificatesIgnored    int      `json:"certificates_ignored"`
	CertificatesFailed     int      `json:"certificates_failed"`
	FilesUnsupported       int      `json:"files_unsupported"`
	FilesFailed            int      `json:"files_failed"`
	UnsupportedExtensions  []string `json:"unsupported_extensions,omitempty"`
}

// LocalCoveragePaths is an opt-in, bounded CLI-only companion to a repository
// scan. It is deliberately excluded from Report JSON, signed results, imports,
// database history and API projections. Counts, not omitted path text, explain
// incomplete disclosure.
type LocalCoveragePaths struct {
	SchemaVersion string              `json:"schema_version"`
	Scope         string              `json:"scope"`
	TotalSkipped  int                 `json:"total_skipped"`
	TotalIgnored  int                 `json:"total_intentionally_ignored"`
	Withheld      int                 `json:"withheld"`
	Entries       []LocalCoveragePath `json:"entries"`
}

const (
	LocalCoveragePathsSchemaVersion = "1.0.0"
	LocalCoveragePathsScope         = "LOCAL_OPT_IN_REPOSITORY"
	LocalCoverageMaxEntries         = 256
	LocalCoverageManifestCandidate  = "MANIFEST_CANDIDATE"
	LocalCoverageIgnored            = "INTENTIONALLY_IGNORED"
	LocalCoverageCertificate        = "CERTIFICATE_CANDIDATE"
)

type LocalCoveragePath struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
}

// LocalSourceRoles is a bounded, opt-in CLI-only source-role preview. It does
// not enter the signed finding/report schema or influence any posture value.
type LocalSourceRoles struct {
	SchemaVersion       string                 `json:"schema_version"`
	Scope               string                 `json:"scope"`
	ReportSchemaVersion string                 `json:"report_schema_version"`
	ToolVersion         string                 `json:"tool_version"`
	ReportGeneratedAt   time.Time              `json:"report_generated_at"`
	FindingCount        int                    `json:"finding_count"`
	GoTestSourceCount   int                    `json:"go_test_source_count"`
	UnresolvedCount     int                    `json:"unresolved_count"`
	Withheld            int                    `json:"withheld"`
	Entries             []LocalSourceRoleEntry `json:"entries"`
}

const (
	LocalSourceRolesSchemaVersion = "1.0.0"
	LocalSourceRolesScope         = "LOCAL_OPT_IN_GO_SOURCE_ROLE"
	LocalSourceRolesMaxEntries    = 512
	LocalSourceRolesMaxFindings   = 10000
	LocalRoleGoTestSource         = "GO_TEST_SOURCE"
	LocalRoleUnresolved           = "UNRESOLVED"
	LocalRoleBasisGoTestSuffix    = "GO_AST_TEST_FILE_SUFFIX"
	LocalRoleBasisUnresolved      = "BUILD_CONTEXT_UNPROVEN"
)

type LocalSourceRoleEvidence struct {
	Role  string `json:"role"`
	Basis string `json:"basis"`
}

type LocalSourceRoleEntry struct {
	FindingID string `json:"finding_id"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Role      string `json:"role"`
	Basis     string `json:"basis"`
}

// FindingSourceContext is the receive-first report-1.7 contract. It carries
// only IDs already present in the report, never another copy of target paths
// or content. Build selection and purpose remain explicitly unverified.
type FindingSourceContext struct {
	SchemaVersion     string                      `json:"schema_version"`
	EvidenceTrust     string                      `json:"evidence_trust"`
	BuildSelection    string                      `json:"build_selection"`
	Purpose           string                      `json:"purpose"`
	FindingCount      int                         `json:"finding_count"`
	GoTestSourceCount int                         `json:"go_test_source_count"`
	UnresolvedCount   int                         `json:"unresolved_count"`
	Withheld          int                         `json:"withheld"`
	Entries           []FindingSourceContextEntry `json:"entries"`
}

type FindingSourceContextEntry struct {
	FindingID  string `json:"finding_id"`
	SourceRole string `json:"source_role"`
	Basis      string `json:"basis"`
}

const (
	FindingSourceContextSchemaVersion = "1.0.0"
	FindingSourceContextTrust         = "SCANNER_DERIVED_REPOSITORY_SOURCE"
	FindingSourceContextUnverified    = "UNVERIFIED"
	FindingSourceContextMaxEntries    = 512
	FindingSourceContextMaxFindings   = 10000
)

// ValidLocalCoveragePath admits only a conservative root-relative ASCII
// identity. A withheld path still contributes to coverage counts; target-
// controlled names cannot become report text merely by matching an extension.
func ValidLocalCoveragePath(path string) bool {
	if len(path) == 0 || len(path) > 192 || path == "." || !fs.ValidPath(path) || strings.Contains(path, "\\") {
		return false
	}
	for _, b := range []byte(path) {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '.' || b == '_' || b == '-' || b == '/' {
			continue
		}
		return false
	}
	upper := strings.ToUpper(path)
	for _, marker := range []string{"PRIVATE", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL", "APIKEY", "AKIA", "GHP_"} {
		if strings.Contains(upper, marker) {
			return false
		}
	}
	return true
}

// ValidLocalFindingID keeps local companion references to generated short
// hexadecimal identities; untrusted free-form IDs are withheld.
func ValidLocalFindingID(id string) bool {
	if len(id) != 16 || id != strings.ToLower(id) {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func (c Coverage) Complete() bool {
	return c.FilesScanned > 0 && c.FilesUnsupported == 0 && c.FilesFailed == 0 && c.ManifestsFailed == 0 && c.CertificatesIgnored == 0 && c.CertificatesFailed == 0
}

type Component struct {
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	Path           string   `json:"path"`
	Algorithms     []string `json:"algorithms"`
	Version        string   `json:"version,omitempty"`
	Ecosystem      string   `json:"ecosystem,omitempty"`
	DependencyType string   `json:"dependency_type,omitempty"`
}

type ScanError struct {
	Scanner string `json:"scanner"`
	Target  string `json:"target"`
	Message string `json:"message"`
}

type Report struct {
	Assessment         *Assessment                `json:"assessment,omitempty"`
	NPMReconciliation  *NPMReconciliationEvidence `json:"npm_reconciliation,omitempty"`
	SchemaVersion      string                     `json:"schema_version"`
	ToolVersion        string                     `json:"tool_version"`
	GeneratedAt        time.Time                  `json:"generated_at"`
	Target             string                     `json:"target"`
	Asset              Asset                      `json:"asset"`
	Status             Status                     `json:"readiness_status"`
	Classical          *ClassicalPosture          `json:"classical_posture,omitempty"`
	Standards          *StandardsPosture          `json:"standards_compliance,omitempty"`
	Conclusion         string                     `json:"conclusion,omitempty"`
	Summary            map[Status]int             `json:"summary"`
	Findings           []Finding                  `json:"findings"`
	CBOM               []Component                `json:"cbom"`
	Coverage           Coverage                   `json:"coverage"`
	LocalCoveragePaths *LocalCoveragePaths        `json:"-"`
	LocalSourceRoles   *LocalSourceRoles          `json:"-"`
	SourceContext      *FindingSourceContext      `json:"source_context,omitempty"`
	Suppressions       []Suppression              `json:"suppressions,omitempty"`
	Errors             []ScanError                `json:"errors,omitempty"`
}

// Assessment identifies the built-in evaluator actually executed. Historical
// reports without this field retain their original meaning.
type Assessment struct {
	Version string `json:"version"`
	Status  Status `json:"status"`
	Reason  string `json:"reason"`
}
