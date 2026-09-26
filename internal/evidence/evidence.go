// Package evidence accepts bounded, customer-provided cryptographic evidence
// and converts it into the same deterministic observation vocabulary used by
// pqcscan. Imported evidence is deliberately not equivalent to a signed native
// scan result: it can establish a known risk, but it cannot establish GREEN by
// omission.
package evidence

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/google/jsonschema-go/jsonschema"
)

//go:embed envelope.schema.json
var envelopeSchema []byte

const (
	SchemaVersion      = "1.0.0"
	BatchSchemaVersion = "1.0.0"
	MaxEnvelopeBytes   = 2 << 20
	MaxPayloadBytes    = 1536 << 10
	MaxFindings        = 10000
	MaxComponents      = 10000
)

type Format string

const (
	FormatPQCScanReport Format = "pqcscan-report-1.4-json"
	FormatSARIF         Format = "sarif-2.1.0-json"
	FormatCycloneDX     Format = "cyclonedx-1.6-json"
)

type Visibility string

const (
	// VisibilityPartial means recognized evidence is actionable, but absence of
	// an observation is not evidence that the asset is clear.
	VisibilityPartial Visibility = "PARTIAL"
)

type Trust string

const TrustCustomerAttested Trust = "CUSTOMER_ATTESTED"

type AcquisitionType string

const AcquisitionExternalImport AcquisitionType = "EXTERNAL_EVIDENCE_IMPORT"

type State string

const StateRegistered State = "REGISTERED"

type Source struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	IntegrationID string `json:"integration_id"`
}

type Target struct {
	Kind       string `json:"kind"`
	Identifier string `json:"identifier"`
	Revision   string `json:"revision,omitempty"`
}

// Envelope is tenant-neutral. The authenticated API principal supplies the
// organization and actor, so neither can be spoofed in imported JSON.
type Envelope struct {
	SchemaVersion string          `json:"schema_version"`
	ImportID      string          `json:"import_id"`
	AssetID       string          `json:"asset_id"`
	Format        Format          `json:"format"`
	Source        Source          `json:"source"`
	Target        Target          `json:"target"`
	CollectedAt   time.Time       `json:"collected_at"`
	PayloadDigest string          `json:"payload_digest"`
	Payload       json.RawMessage `json:"payload"`
}

type Notice struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Count   int    `json:"count,omitempty"`
}

// Batch is the safe persisted form. It intentionally excludes the original
// payload, raw code excerpts, external policy decisions, and secret material.
type Batch struct {
	SchemaVersion       string                 `json:"schema_version"`
	ImportID            string                 `json:"import_id"`
	AssetID             string                 `json:"asset_id"`
	Format              Format                 `json:"format"`
	Source              Source                 `json:"source"`
	Target              Target                 `json:"target"`
	CollectedAt         time.Time              `json:"collected_at"`
	AcquisitionType     AcquisitionType        `json:"acquisition_type"`
	Trust               Trust                  `json:"trust"`
	Visibility          Visibility             `json:"visibility"`
	ReadinessStatus     model.Status           `json:"readiness_status"`
	ClassicalPosture    model.ClassicalPosture `json:"classical_posture"`
	StandardsPosture    model.StandardsPosture `json:"standards_compliance"`
	SourceClaimedStatus string                 `json:"source_claimed_status,omitempty"`
	Findings            []model.Finding        `json:"findings"`
	CBOM                []model.Component      `json:"cbom"`
	Coverage            model.Coverage         `json:"coverage"`
	Notices             []Notice               `json:"notices,omitempty"`
	PayloadDigest       string                 `json:"payload_digest"`
	NormalizationDigest string                 `json:"normalization_digest,omitempty"`
}

type Record struct {
	Batch     Batch     `json:"batch"`
	State     State     `json:"state"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

type Adapter interface {
	Format() Format
	Normalize(context.Context, Envelope) (adapterResult, error)
}

type adapterResult struct {
	Findings            []model.Finding
	Components          []model.Component
	Coverage            model.Coverage
	Notices             []Notice
	SourceClaimedStatus string
}

type Gateway struct {
	adapters map[Format]Adapter
	policy   classical.Policy
}

func NewDefault() (*Gateway, error) {
	adapters := []Adapter{pqcscanReportAdapter{}, sarifAdapter{}, cycloneDXAdapter{}}
	registry := make(map[Format]Adapter, len(adapters))
	for _, adapter := range adapters {
		registry[adapter.Format()] = adapter
	}
	return &Gateway{adapters: registry, policy: classical.NISTBaseline{}}, nil
}

var (
	idPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	assetIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	tokenPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$`)
)

func Parse(data []byte) (Envelope, error) {
	if len(data) == 0 || len(data) > MaxEnvelopeBytes {
		return Envelope{}, errors.New("evidence envelope must be between 1 byte and 2 MiB")
	}
	if err := validateSchema(data); err != nil {
		return Envelope{}, fmt.Errorf("validate evidence envelope schema: %w", err)
	}
	var envelope Envelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return Envelope{}, fmt.Errorf("decode evidence envelope: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err == nil {
		return Envelope{}, errors.New("decode evidence envelope: multiple JSON values")
	} else if !errors.Is(err, io.EOF) {
		return Envelope{}, errors.New("decode evidence envelope: multiple JSON values")
	}
	if err := ValidateEnvelope(envelope); err != nil {
		return Envelope{}, err
	}
	return envelope, nil
}

func validateSchema(data []byte) error {
	var schema jsonschema.Schema
	if err := json.Unmarshal(envelopeSchema, &schema); err != nil {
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

func ValidateEnvelope(envelope Envelope) error {
	if envelope.SchemaVersion != SchemaVersion {
		return fmt.Errorf("validate evidence envelope: unsupported schema version %q", envelope.SchemaVersion)
	}
	if !idPattern.MatchString(envelope.ImportID) || !assetIDPattern.MatchString(envelope.AssetID) {
		return errors.New("validate evidence envelope: invalid import or asset id")
	}
	if !validFormat(envelope.Format) {
		return fmt.Errorf("validate evidence envelope: unsupported format %q", envelope.Format)
	}
	if !boundedText(envelope.Source.Name, 1, 128) || !tokenPattern.MatchString(envelope.Source.Version) || !idPattern.MatchString(envelope.Source.IntegrationID) {
		return errors.New("validate evidence envelope: invalid source identity")
	}
	if envelope.Target.Kind != "repository" && envelope.Target.Kind != "tls-endpoint" {
		return errors.New("validate evidence envelope: target kind must be repository or tls-endpoint")
	}
	if !boundedText(envelope.Target.Identifier, 1, 2048) || !boundedText(envelope.Target.Revision, 0, 256) {
		return errors.New("validate evidence envelope: invalid target identity")
	}
	if envelope.CollectedAt.IsZero() || !isUTC(envelope.CollectedAt) {
		return errors.New("validate evidence envelope: collected_at must be a UTC timestamp")
	}
	if len(envelope.Payload) == 0 || len(envelope.Payload) > MaxPayloadBytes || !json.Valid(envelope.Payload) {
		return errors.New("validate evidence envelope: payload must be valid JSON within the configured limit")
	}
	if err := contentdigest.Validate(envelope.PayloadDigest); err != nil {
		return errors.New("validate evidence envelope: payload_digest uses an invalid or unsupported digest")
	}
	if err := contentdigest.Verify(envelope.Payload, envelope.PayloadDigest); err != nil {
		return errors.New("validate evidence envelope: payload digest does not match payload")
	}
	return nil
}

func (gateway *Gateway) Normalize(ctx context.Context, envelope Envelope) (Batch, error) {
	if gateway == nil || gateway.policy == nil {
		return Batch{}, errors.New("evidence gateway is not configured")
	}
	if err := ValidateEnvelope(envelope); err != nil {
		return Batch{}, err
	}
	if err := ctx.Err(); err != nil {
		return Batch{}, err
	}
	adapter, ok := gateway.adapters[envelope.Format]
	if !ok {
		return Batch{}, fmt.Errorf("evidence format %q has no reviewed adapter", envelope.Format)
	}
	result, err := adapter.Normalize(ctx, envelope)
	if err != nil {
		return Batch{}, err
	}
	if len(result.Findings) > MaxFindings || len(result.Components) > MaxComponents {
		return Batch{}, errors.New("normalized evidence exceeds the configured record limit")
	}
	if !validCoverage(result.Coverage) {
		return Batch{}, errors.New("normalized evidence contains invalid coverage counters")
	}
	readiness := policy.Evaluate(result.Findings, result.Coverage, 0)
	// Customer-attested imports never establish completeness. Known unsafe
	// observations remain RED/YELLOW, but otherwise the decision fails closed.
	if readiness == model.Green {
		readiness = model.Gray
	}
	classicalResult := gateway.policy.Evaluate(result.Findings, result.Coverage, 0)
	classicalResult.Findings = policy.Annotate(classicalResult.Findings)
	if classicalResult.Classical.Status == model.Green {
		classicalResult.Classical.Status = model.Gray
		classicalResult.Classical.Conclusion = "Imported evidence identified no known classical violation, but partial customer-attested coverage cannot establish a clear posture."
	}
	if classicalResult.Standards.Status == model.Green {
		classicalResult.Standards.Status = model.Gray
		classicalResult.Standards.Conclusion = "Imported evidence identified no known standards violation, but partial customer-attested coverage cannot establish compliance."
	}
	batch := Batch{
		SchemaVersion: BatchSchemaVersion, ImportID: envelope.ImportID, AssetID: envelope.AssetID,
		Format: envelope.Format, Source: envelope.Source, Target: envelope.Target,
		CollectedAt: envelope.CollectedAt.UTC(), AcquisitionType: AcquisitionExternalImport,
		Trust: TrustCustomerAttested, Visibility: VisibilityPartial,
		ReadinessStatus: readiness, ClassicalPosture: classicalResult.Classical, StandardsPosture: classicalResult.Standards,
		SourceClaimedStatus: result.SourceClaimedStatus, Findings: classicalResult.Findings,
		CBOM: result.Components, Coverage: result.Coverage, Notices: result.Notices, PayloadDigest: envelope.PayloadDigest,
	}
	digest, err := DigestBatch(batch)
	if err != nil {
		return Batch{}, err
	}
	batch.NormalizationDigest = digest
	return batch, nil
}

func DigestBatch(batch Batch) (string, error) {
	batch.NormalizationDigest = ""
	encoded, err := json.Marshal(batch)
	if err != nil {
		return "", fmt.Errorf("digest normalized evidence: %w", err)
	}
	return contentdigest.Compute(encoded, contentdigest.DefaultAlgorithm)
}

func VerifyBatchDigest(batch Batch) error {
	expected := batch.NormalizationDigest
	if expected == "" {
		return errors.New("normalized evidence digest is required")
	}
	actual, err := DigestBatch(batch)
	if err != nil {
		return err
	}
	if actual != expected {
		return errors.New("normalized evidence digest does not match content")
	}
	return nil
}

func ValidateBatch(batch Batch) error {
	if batch.SchemaVersion != BatchSchemaVersion || !idPattern.MatchString(batch.ImportID) || !assetIDPattern.MatchString(batch.AssetID) || !validFormat(batch.Format) {
		return errors.New("validate normalized evidence: invalid schema, identity, or format")
	}
	if batch.AcquisitionType != AcquisitionExternalImport || batch.Trust != TrustCustomerAttested || batch.Visibility != VisibilityPartial {
		return errors.New("validate normalized evidence: invalid acquisition, trust, or visibility classification")
	}
	if batch.ReadinessStatus == model.Green || !validStatus(batch.ReadinessStatus) || batch.ClassicalPosture.Status == model.Green || !validStatus(batch.ClassicalPosture.Status) || batch.StandardsPosture.Status == model.Green || !validStatus(batch.StandardsPosture.Status) {
		return errors.New("validate normalized evidence: imported evidence cannot establish GREEN")
	}
	if !boundedText(batch.Source.Name, 1, 128) || !tokenPattern.MatchString(batch.Source.Version) || !idPattern.MatchString(batch.Source.IntegrationID) || batch.CollectedAt.IsZero() || !isUTC(batch.CollectedAt) {
		return errors.New("validate normalized evidence: invalid source or collection time")
	}
	if batch.Target.Kind != "repository" && batch.Target.Kind != "tls-endpoint" || !boundedText(batch.Target.Identifier, 1, 2048) || !boundedText(batch.Target.Revision, 0, 256) {
		return errors.New("validate normalized evidence: invalid target")
	}
	if len(batch.Findings) > MaxFindings || len(batch.CBOM) > MaxComponents || len(batch.Notices) > 64 {
		return errors.New("validate normalized evidence: record limit exceeded")
	}
	if !validCoverage(batch.Coverage) {
		return errors.New("validate normalized evidence: invalid coverage counters")
	}
	if batch.SourceClaimedStatus != "" && batch.SourceClaimedStatus != string(model.Red) && batch.SourceClaimedStatus != string(model.Yellow) && batch.SourceClaimedStatus != string(model.Green) && batch.SourceClaimedStatus != string(model.Gray) {
		return errors.New("validate normalized evidence: invalid source-claimed status")
	}
	if err := contentdigest.Validate(batch.PayloadDigest); err != nil {
		return errors.New("validate normalized evidence: invalid payload digest")
	}
	for _, finding := range batch.Findings {
		if finding.Evidence != "" || finding.EvidenceKind != "external-import" || finding.Scanner != batch.Source.Name || finding.ID == "" || !validStatus(finding.Status) {
			return errors.New("validate normalized evidence: finding contains raw or inconsistent evidence")
		}
		if finding.Parameters != nil && finding.Parameters.Validate() != nil {
			return errors.New("validate normalized evidence: finding contains invalid cryptographic parameters")
		}
	}
	if err := VerifyBatchDigest(batch); err != nil {
		return fmt.Errorf("validate normalized evidence: %w", err)
	}
	return nil
}

func validFormat(value Format) bool {
	return value == FormatPQCScanReport || value == FormatSARIF || value == FormatCycloneDX
}

func validStatus(value model.Status) bool {
	return value == model.Red || value == model.Yellow || value == model.Green || value == model.Gray
}

func validCoverage(value model.Coverage) bool {
	counts := []int{value.FilesDiscovered, value.FilesScanned, value.FilesSkipped, value.FilesIgnored,
		value.ManifestsDiscovered, value.ManifestsAnalyzed, value.ManifestsFailed,
		value.CertificatesDiscovered, value.CertificatesAnalyzed, value.CertificatesIgnored,
		value.CertificatesFailed, value.FilesUnsupported, value.FilesFailed}
	for _, count := range counts {
		if count < 0 || count > 100000000 {
			return false
		}
	}
	return len(value.UnsupportedExtensions) <= 1024
}

func boundedText(value string, minimum, maximum int) bool {
	return len(value) >= minimum && len(value) <= maximum && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n")
}

func isUTC(value time.Time) bool {
	_, offset := value.Zone()
	return offset == 0
}
