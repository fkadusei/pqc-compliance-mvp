package dashboard

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyresult"
)

const (
	SchemaVersion                   = "1.0.0"
	AssetPageSchemaVersion          = "1.1.0"
	AssetDetailSchemaVersion        = "1.4.0"
	AssetHistorySchemaVersion       = "1.1.0"
	EvidenceComparisonSchemaVersion = "1.1.0"
	MaximumAlgorithmSummaries       = 100
	MaximumParameterValues          = 64
	DefaultLimit                    = 50
	MaximumLimit                    = 100
	MaximumSnapshotAge              = 15 * time.Minute
)

const (
	CursorResourceAssets        = "assets"
	CursorResourceFindings      = "asset-findings"
	CursorResourceCBOM          = "asset-cbom"
	CursorResourceHistory       = "asset-history"
	CursorResourceRelationships = "asset-relationships"
	CursorResourceAudit         = "audit"
)

var (
	ErrInvalidQuery  = errors.New("dashboard: invalid query")
	ErrSnapshotStale = errors.New("dashboard: snapshot is stale")
)

var (
	assetIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	recordIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

type OwnerSummary struct {
	Name string `json:"name"`
	Team string `json:"team,omitempty"`
}

type AssetSummary struct {
	ID             string                    `json:"id"`
	Name           string                    `json:"name"`
	Type           string                    `json:"type"`
	Platform       string                    `json:"platform"`
	Owner          OwnerSummary              `json:"owner"`
	UpdatedAt      time.Time                 `json:"updated_at"`
	LatestEvidence *PortfolioEvidenceSummary `json:"latest_evidence,omitempty"`
}

type PortfolioEvidenceSummary struct {
	SourceKind      string       `json:"source_kind"`
	ObservedAt      time.Time    `json:"observed_at"`
	Trust           string       `json:"trust"`
	Visibility      string       `json:"visibility"`
	PQCStatus       model.Status `json:"pqc_status"`
	ClassicalStatus model.Status `json:"classical_status"`
	StandardsStatus model.Status `json:"standards_status"`
}

type AssetPage struct {
	SchemaVersion string         `json:"schema_version"`
	SnapshotAt    time.Time      `json:"snapshot_at"`
	Items         []AssetSummary `json:"items"`
	NextCursor    string         `json:"next_cursor,omitempty"`
}

type OwnerDetail struct {
	Name            string `json:"name"`
	Email           string `json:"email"`
	Team            string `json:"team,omitempty"`
	Authority       string `json:"authority"`
	DirectoryStatus string `json:"directory_status"`
}

type AlgorithmPostureCounts struct {
	Red    int `json:"red"`
	Yellow int `json:"yellow"`
	Green  int `json:"green"`
	Gray   int `json:"gray"`
}

type AlgorithmSummary struct {
	Algorithm            string                 `json:"algorithm"`
	Categories           []string               `json:"categories"`
	Uses                 []string               `json:"uses"`
	EvidenceBases        []string               `json:"evidence_bases"`
	DetectionCount       int                    `json:"detection_count"`
	SuppressedDetections int                    `json:"suppressed_detections"`
	PQC                  AlgorithmPostureCounts `json:"pqc"`
	Parameters           AlgorithmParameters    `json:"parameters"`
}

type AlgorithmOperation struct {
	Operation  model.CryptoOperation `json:"operation"`
	Confidence string                `json:"confidence"`
}

type AlgorithmParameters struct {
	Truncated                      bool                 `json:"truncated"`
	KeySizesBits                   []int                `json:"key_sizes_bits"`
	EstimatedSecurityStrengthsBits []int                `json:"estimated_security_strengths_bits"`
	Curves                         []string             `json:"curves"`
	CipherModes                    []string             `json:"cipher_modes"`
	Paddings                       []string             `json:"paddings"`
	Digests                        []string             `json:"digests"`
	ProtocolVersions               []string             `json:"protocol_versions"`
	KeyEstablishmentGroups         []string             `json:"key_establishment_groups"`
	SignatureAlgorithms            []string             `json:"signature_algorithms"`
	ParameterSets                  []string             `json:"parameter_sets"`
	PBKDF2Iterations               []int                `json:"pbkdf2_iterations"`
	AuthenticationTagBits          []int                `json:"authentication_tag_bits"`
	Operations                     []AlgorithmOperation `json:"operations"`
}

type AlgorithmInventory struct {
	Total     int                `json:"total"`
	Truncated bool               `json:"truncated"`
	Items     []AlgorithmSummary `json:"items"`
}

type EnterpriseContextField struct {
	ID     string   `json:"id"`
	Value  string   `json:"value,omitempty"`
	Values []string `json:"values,omitempty"`
}

type EnterpriseContext struct {
	Version        int64                    `json:"version"`
	ProvenanceKind string                   `json:"provenance_kind"`
	Confidence     string                   `json:"confidence"`
	ObservedAt     time.Time                `json:"observed_at"`
	ValidFrom      time.Time                `json:"valid_from"`
	ValidUntil     *time.Time               `json:"valid_until,omitempty"`
	Fields         []EnterpriseContextField `json:"fields"`
}

type CoverageSummary struct {
	State                  string `json:"state"`
	FilesDiscovered        int    `json:"files_discovered"`
	FilesScanned           int    `json:"files_scanned"`
	FilesUnsupported       int    `json:"files_unsupported"`
	FilesFailed            int    `json:"files_failed"`
	CertificatesDiscovered int    `json:"certificates_discovered"`
	CertificatesAnalyzed   int    `json:"certificates_analyzed"`
	CertificatesFailed     int    `json:"certificates_failed"`
}

type EvidenceSummary struct {
	SourceKind         string                      `json:"source_kind"`
	EvidenceID         string                      `json:"evidence_id"`
	ObservedAt         time.Time                   `json:"observed_at"`
	Trust              string                      `json:"trust"`
	Visibility         string                      `json:"visibility"`
	SourceName         string                      `json:"source_name,omitempty"`
	SourceVersion      string                      `json:"source_version,omitempty"`
	IntegrationID      string                      `json:"integration_id,omitempty"`
	SignatureProfile   string                      `json:"signature_profile,omitempty"`
	PQCStatus          model.Status                `json:"pqc_status"`
	ClassicalStatus    model.Status                `json:"classical_status"`
	StandardsStatus    model.Status                `json:"standards_status"`
	OrganizationPolicy PolicyAssessment            `json:"organization_policy"`
	NPMReconciliation  NPMReconciliationAssessment `json:"npm_reconciliation"`
	Coverage           CoverageSummary             `json:"coverage"`
	Algorithms         AlgorithmInventory          `json:"algorithms"`
}

type AssetDetail struct {
	SchemaVersion     string             `json:"schema_version"`
	SnapshotAt        time.Time          `json:"snapshot_at"`
	ID                string             `json:"id"`
	Name              string             `json:"name"`
	Type              string             `json:"type"`
	Platform          string             `json:"platform"`
	Owner             OwnerDetail        `json:"owner"`
	UpdatedAt         time.Time          `json:"updated_at"`
	EnterpriseContext *EnterpriseContext `json:"enterprise_context,omitempty"`
	LatestEvidence    *EvidenceSummary   `json:"latest_evidence,omitempty"`
}

type FindingSummary struct {
	ID         string       `json:"id"`
	RuleID     string       `json:"rule_id"`
	Category   string       `json:"category"`
	Algorithm  string       `json:"algorithm"`
	Use        string       `json:"use,omitempty"`
	Status     model.Status `json:"status"`
	Confidence string       `json:"confidence"`
}
type ComponentSummary struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Algorithms []string `json:"algorithms"`
	Version    string   `json:"version,omitempty"`
	Ecosystem  string   `json:"ecosystem,omitempty"`
}
type AssetArtifacts struct {
	SchemaVersion     string             `json:"schema_version"`
	SnapshotAt        time.Time          `json:"snapshot_at"`
	AssetID           string             `json:"asset_id"`
	SourceKind        string             `json:"source_kind,omitempty"`
	EvidenceID        string             `json:"evidence_id,omitempty"`
	FindingTotal      int                `json:"finding_total"`
	FindingsTruncated bool               `json:"findings_truncated"`
	Findings          []FindingSummary   `json:"findings"`
	CBOMTotal         int                `json:"cbom_total"`
	CBOMTruncated     bool               `json:"cbom_truncated"`
	CBOM              []ComponentSummary `json:"cbom"`
}

type FindingPage struct {
	SchemaVersion string           `json:"schema_version"`
	SnapshotAt    time.Time        `json:"snapshot_at"`
	AssetID       string           `json:"asset_id"`
	SourceKind    string           `json:"source_kind,omitempty"`
	EvidenceID    string           `json:"evidence_id,omitempty"`
	Total         int              `json:"total"`
	Items         []FindingSummary `json:"items"`
	NextCursor    string           `json:"next_cursor,omitempty"`
}

type ComponentPage struct {
	SchemaVersion string             `json:"schema_version"`
	SnapshotAt    time.Time          `json:"snapshot_at"`
	AssetID       string             `json:"asset_id"`
	SourceKind    string             `json:"source_kind,omitempty"`
	EvidenceID    string             `json:"evidence_id,omitempty"`
	Total         int                `json:"total"`
	Items         []ComponentSummary `json:"items"`
	NextCursor    string             `json:"next_cursor,omitempty"`
}

type EvidenceHistoryEntry struct {
	SourceKind         string           `json:"source_kind"`
	EvidenceID         string           `json:"evidence_id"`
	ObservedAt         time.Time        `json:"observed_at"`
	Trust              string           `json:"trust"`
	Visibility         string           `json:"visibility"`
	PQCStatus          model.Status     `json:"pqc_status"`
	ClassicalStatus    model.Status     `json:"classical_status"`
	StandardsStatus    model.Status     `json:"standards_status"`
	OrganizationPolicy PolicyAssessment `json:"organization_policy"`
}
type AssetHistory struct {
	SchemaVersion string                 `json:"schema_version"`
	SnapshotAt    time.Time              `json:"snapshot_at"`
	AssetID       string                 `json:"asset_id"`
	Total         int                    `json:"total"`
	Truncated     bool                   `json:"truncated"`
	Entries       []EvidenceHistoryEntry `json:"entries"`
	NextCursor    string                 `json:"next_cursor,omitempty"`
}
type PolicyAssessment struct {
	State      string            `json:"state"`
	Evaluation *PolicyEvaluation `json:"evaluation,omitempty"`
}
type PolicyEvaluationCounts struct {
	Pass          int `json:"pass"`
	Fail          int `json:"fail"`
	Unknown       int `json:"unknown"`
	NotApplicable int `json:"not_applicable"`
}
type PolicyEvaluation struct {
	Outcome          policyresult.Outcome   `json:"outcome"`
	ProfileID        string                 `json:"profile_id"`
	ProfileVersion   string                 `json:"profile_version"`
	ProfileDigest    string                 `json:"profile_digest"`
	EvaluatorVersion string                 `json:"evaluator_version"`
	EvaluatedAt      time.Time              `json:"evaluated_at"`
	CoverageComplete bool                   `json:"coverage_complete"`
	Counts           PolicyEvaluationCounts `json:"counts"`
}
type EvidenceRef struct {
	SourceKind string
	EvidenceID string
}
type EvidenceComparison struct {
	SchemaVersion         string               `json:"schema_version"`
	AssetID               string               `json:"asset_id"`
	Baseline              EvidenceHistoryEntry `json:"baseline"`
	Current               EvidenceHistoryEntry `json:"current"`
	AcquisitionEquivalent bool                 `json:"acquisition_equivalent"`
	NonEquivalenceReason  string               `json:"non_equivalence_reason,omitempty"`
	PQCChanged            bool                 `json:"pqc_changed"`
	ClassicalChanged      bool                 `json:"classical_changed"`
	StandardsChanged      bool                 `json:"standards_changed"`
}

type RelationshipSummary struct {
	ID                   string     `json:"id"`
	Version              int64      `json:"version"`
	Direction            string     `json:"direction"`
	TypeID               string     `json:"type_id"`
	Label                string     `json:"label"`
	RelatedAssetID       string     `json:"related_asset_id"`
	RelatedAssetName     string     `json:"related_asset_name"`
	RelatedAssetType     string     `json:"related_asset_type"`
	ProvenanceKind       string     `json:"provenance_kind"`
	ProvenanceConfidence string     `json:"provenance_confidence"`
	ValidFrom            time.Time  `json:"valid_from"`
	ValidUntil           *time.Time `json:"valid_until,omitempty"`
}
type RelationshipPage struct {
	SchemaVersion string                `json:"schema_version"`
	SnapshotAt    time.Time             `json:"snapshot_at"`
	AssetID       string                `json:"asset_id"`
	Total         int                   `json:"total"`
	Truncated     bool                  `json:"truncated"`
	Items         []RelationshipSummary `json:"items"`
	NextCursor    string                `json:"next_cursor,omitempty"`
}
type AuditSummary struct {
	Sequence   int64     `json:"sequence"`
	OccurredAt time.Time `json:"occurred_at"`
	ActorType  string    `json:"actor_type"`
	Action     string    `json:"action"`
	ObjectType string    `json:"object_type"`
	ObjectID   string    `json:"object_id"`
}
type AuditPage struct {
	SchemaVersion string         `json:"schema_version"`
	SnapshotAt    time.Time      `json:"snapshot_at"`
	Total         int            `json:"total"`
	Truncated     bool           `json:"truncated"`
	Items         []AuditSummary `json:"items"`
	NextCursor    string         `json:"next_cursor,omitempty"`
}

type CountByStatus struct {
	Red        int `json:"red"`
	Yellow     int `json:"yellow"`
	Green      int `json:"green"`
	Gray       int `json:"gray"`
	NoEvidence int `json:"no_evidence"`
}

type SourceCounts struct {
	Native     int `json:"native"`
	Imported   int `json:"imported"`
	NoEvidence int `json:"no_evidence"`
}

type VisibilityCounts struct {
	Complete   int `json:"complete"`
	Partial    int `json:"partial"`
	NoEvidence int `json:"no_evidence"`
}

type PortfolioSummary struct {
	SchemaVersion string           `json:"schema_version"`
	SnapshotAt    time.Time        `json:"snapshot_at"`
	TotalAssets   int              `json:"total_assets"`
	Source        SourceCounts     `json:"source"`
	Visibility    VisibilityCounts `json:"visibility"`
	PQC           CountByStatus    `json:"pqc"`
	Classical     CountByStatus    `json:"classical"`
	Standards     CountByStatus    `json:"standards"`
}

func ValidStatus(status model.Status) bool {
	return status == model.Red || status == model.Yellow || status == model.Green || status == model.Gray
}

type AssetQuery struct {
	Limit   int
	Cursor  string
	Filters AssetFilters
}

type AssetFilters struct {
	Type            string `json:"type,omitempty"`
	Platform        string `json:"platform,omitempty"`
	OwnerTeam       string `json:"owner_team,omitempty"`
	SourceKind      string `json:"source_kind,omitempty"`
	PQCStatus       string `json:"pqc_status,omitempty"`
	ClassicalStatus string `json:"classical_status,omitempty"`
	StandardsStatus string `json:"standards_status,omitempty"`
}

type PageQuery struct {
	Limit  int
	Cursor string
}

type Cursor struct {
	SchemaVersion   string       `json:"schema_version"`
	Resource        string       `json:"resource"`
	SnapshotAt      time.Time    `json:"snapshot_at"`
	AssetID         string       `json:"asset_id,omitempty"`
	Filters         AssetFilters `json:"filters,omitempty"`
	AfterName       string       `json:"after_name,omitempty"`
	AfterID         string       `json:"after_id,omitempty"`
	AfterIndex      int          `json:"after_index,omitempty"`
	AfterObservedAt time.Time    `json:"after_observed_at,omitempty"`
	AfterKind       string       `json:"after_kind,omitempty"`
	AfterType       string       `json:"after_type,omitempty"`
	AfterSequence   int64        `json:"after_sequence,omitempty"`
	SourceKind      string       `json:"source_kind,omitempty"`
	EvidenceID      string       `json:"evidence_id,omitempty"`
}

func EncodeCursor(cursor Cursor) (string, error) {
	if err := ValidateCursor(cursor); err != nil {
		return "", err
	}
	body, err := json.Marshal(cursor)
	if err != nil {
		return "", ErrInvalidQuery
	}
	return base64.RawURLEncoding.EncodeToString(body), nil
}

func DecodeCursor(value string) (Cursor, error) {
	if len(value) < 1 || len(value) > 2048 || strings.TrimSpace(value) != value {
		return Cursor{}, ErrInvalidQuery
	}
	body, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(body) > 1024 {
		return Cursor{}, ErrInvalidQuery
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var cursor Cursor
	if err := decoder.Decode(&cursor); err != nil {
		return Cursor{}, ErrInvalidQuery
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || ValidateCursor(cursor) != nil {
		return Cursor{}, ErrInvalidQuery
	}
	return cursor, nil
}

func ValidateCursor(cursor Cursor) error {
	if cursor.SchemaVersion != SchemaVersion || cursor.SnapshotAt.IsZero() || cursor.SnapshotAt.Location() != time.UTC {
		return ErrInvalidQuery
	}
	validText := func(value string, max int) bool {
		return len(value) >= 1 && len(value) <= max && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n")
	}
	validEvidence := func() bool {
		return (cursor.SourceKind == "NATIVE_SIGNED_SCAN" || cursor.SourceKind == "EXTERNAL_EVIDENCE_IMPORT") && recordIDPattern.MatchString(cursor.EvidenceID)
	}
	switch cursor.Resource {
	case CursorResourceAssets:
		if !validText(cursor.AfterName, 256) || !assetIDPattern.MatchString(cursor.AfterID) || ValidateAssetFilters(cursor.Filters) != nil || cursor.AssetID != "" || cursor.AfterIndex != 0 || !cursor.AfterObservedAt.IsZero() || cursor.AfterKind != "" || cursor.AfterType != "" || cursor.AfterSequence != 0 || cursor.SourceKind != "" || cursor.EvidenceID != "" {
			return ErrInvalidQuery
		}
	case CursorResourceFindings, CursorResourceCBOM:
		if !assetIDPattern.MatchString(cursor.AssetID) || cursor.AfterIndex < 1 || cursor.AfterIndex > 10000 || !validEvidence() || cursor.AfterName != "" || cursor.AfterID != "" || !cursor.AfterObservedAt.IsZero() || cursor.AfterKind != "" || cursor.AfterType != "" || cursor.AfterSequence != 0 || cursor.Filters != (AssetFilters{}) {
			return ErrInvalidQuery
		}
	case CursorResourceHistory:
		if !assetIDPattern.MatchString(cursor.AssetID) || cursor.AfterObservedAt.IsZero() || cursor.AfterObservedAt.Location() != time.UTC || (cursor.AfterKind != "NATIVE_SIGNED_SCAN" && cursor.AfterKind != "EXTERNAL_EVIDENCE_IMPORT") || !recordIDPattern.MatchString(cursor.AfterID) || cursor.AfterName != "" || cursor.AfterIndex != 0 || cursor.AfterType != "" || cursor.AfterSequence != 0 || cursor.SourceKind != "" || cursor.EvidenceID != "" || cursor.Filters != (AssetFilters{}) {
			return ErrInvalidQuery
		}
	case CursorResourceRelationships:
		if !assetIDPattern.MatchString(cursor.AssetID) || !validText(cursor.AfterType, 64) || !recordIDPattern.MatchString(cursor.AfterID) || cursor.AfterName != "" || cursor.AfterIndex != 0 || !cursor.AfterObservedAt.IsZero() || cursor.AfterKind != "" || cursor.AfterSequence != 0 || cursor.SourceKind != "" || cursor.EvidenceID != "" || cursor.Filters != (AssetFilters{}) {
			return ErrInvalidQuery
		}
	case CursorResourceAudit:
		if cursor.AfterSequence < 1 || cursor.AssetID != "" || cursor.AfterName != "" || cursor.AfterID != "" || cursor.AfterIndex != 0 || !cursor.AfterObservedAt.IsZero() || cursor.AfterKind != "" || cursor.AfterType != "" || cursor.SourceKind != "" || cursor.EvidenceID != "" || cursor.Filters != (AssetFilters{}) {
			return ErrInvalidQuery
		}
	default:
		return ErrInvalidQuery
	}
	return nil
}

func ValidateAssetFilters(filters AssetFilters) error {
	bounded := func(value string, max int) bool {
		return value == "" || (len(value) <= max && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n"))
	}
	if filters.Type != "" && filters.Type != "repository" && filters.Type != "tls-endpoint" {
		return ErrInvalidQuery
	}
	if !bounded(filters.Platform, 128) || !bounded(filters.OwnerTeam, 256) {
		return ErrInvalidQuery
	}
	if filters.SourceKind != "" && filters.SourceKind != "NATIVE_SIGNED_SCAN" && filters.SourceKind != "EXTERNAL_EVIDENCE_IMPORT" {
		return ErrInvalidQuery
	}
	for _, status := range []string{filters.PQCStatus, filters.ClassicalStatus, filters.StandardsStatus} {
		if status != "" && status != "RED" && status != "YELLOW" && status != "GREEN" && status != "GRAY" {
			return ErrInvalidQuery
		}
	}
	return nil
}
