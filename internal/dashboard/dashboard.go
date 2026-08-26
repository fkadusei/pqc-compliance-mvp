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
)

const (
	SchemaVersion      = "1.0.0"
	DefaultLimit       = 50
	MaximumLimit       = 100
	MaximumSnapshotAge = 15 * time.Minute
)

var (
	ErrInvalidQuery  = errors.New("dashboard: invalid query")
	ErrSnapshotStale = errors.New("dashboard: snapshot is stale")
)

var assetIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type OwnerSummary struct {
	Name string `json:"name"`
	Team string `json:"team,omitempty"`
}

type AssetSummary struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Type      string       `json:"type"`
	Platform  string       `json:"platform"`
	Owner     OwnerSummary `json:"owner"`
	UpdatedAt time.Time    `json:"updated_at"`
}

type AssetPage struct {
	SchemaVersion string         `json:"schema_version"`
	SnapshotAt    time.Time      `json:"snapshot_at"`
	Items         []AssetSummary `json:"items"`
	NextCursor    string         `json:"next_cursor,omitempty"`
}

type OwnerDetail struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	Team  string `json:"team,omitempty"`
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
	SourceKind       string          `json:"source_kind"`
	EvidenceID       string          `json:"evidence_id"`
	ObservedAt       time.Time       `json:"observed_at"`
	Trust            string          `json:"trust"`
	Visibility       string          `json:"visibility"`
	SourceName       string          `json:"source_name,omitempty"`
	SourceVersion    string          `json:"source_version,omitempty"`
	IntegrationID    string          `json:"integration_id,omitempty"`
	SignatureProfile string          `json:"signature_profile,omitempty"`
	PQCStatus        model.Status    `json:"pqc_status"`
	ClassicalStatus  model.Status    `json:"classical_status"`
	StandardsStatus  model.Status    `json:"standards_status"`
	Coverage         CoverageSummary `json:"coverage"`
}

type AssetDetail struct {
	SchemaVersion  string           `json:"schema_version"`
	SnapshotAt     time.Time        `json:"snapshot_at"`
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	Type           string           `json:"type"`
	Platform       string           `json:"platform"`
	Owner          OwnerDetail      `json:"owner"`
	UpdatedAt      time.Time        `json:"updated_at"`
	LatestEvidence *EvidenceSummary `json:"latest_evidence,omitempty"`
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

type EvidenceHistoryEntry struct {
	SourceKind      string       `json:"source_kind"`
	EvidenceID      string       `json:"evidence_id"`
	ObservedAt      time.Time    `json:"observed_at"`
	Trust           string       `json:"trust"`
	Visibility      string       `json:"visibility"`
	PQCStatus       model.Status `json:"pqc_status"`
	ClassicalStatus model.Status `json:"classical_status"`
	StandardsStatus model.Status `json:"standards_status"`
}
type AssetHistory struct {
	SchemaVersion string                 `json:"schema_version"`
	SnapshotAt    time.Time              `json:"snapshot_at"`
	AssetID       string                 `json:"asset_id"`
	Total         int                    `json:"total"`
	Truncated     bool                   `json:"truncated"`
	Entries       []EvidenceHistoryEntry `json:"entries"`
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
}

func ValidStatus(status model.Status) bool {
	return status == model.Red || status == model.Yellow || status == model.Green || status == model.Gray
}

type AssetQuery struct {
	Limit  int
	Cursor string
}

type Cursor struct {
	SchemaVersion string    `json:"schema_version"`
	SnapshotAt    time.Time `json:"snapshot_at"`
	AfterName     string    `json:"after_name"`
	AfterID       string    `json:"after_id"`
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
	if cursor.SchemaVersion != SchemaVersion || cursor.SnapshotAt.IsZero() || cursor.SnapshotAt.Location() != time.UTC ||
		len(cursor.AfterName) < 1 || len(cursor.AfterName) > 256 || !utf8.ValidString(cursor.AfterName) ||
		strings.TrimSpace(cursor.AfterName) != cursor.AfterName || strings.ContainsAny(cursor.AfterName, "\x00\r\n") ||
		!assetIDPattern.MatchString(cursor.AfterID) {
		return ErrInvalidQuery
	}
	return nil
}
