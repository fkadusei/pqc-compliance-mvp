package execution

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/jsonbound"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyresult"
	"github.com/example/pqcscan/internal/report"
	"github.com/google/jsonschema-go/jsonschema"
)

//go:embed scan-job.schema.json
var jobSchemaBytes []byte

//go:embed scan-result-envelope.schema.json
var resultSchemaBytes []byte

var commitPattern = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)

// Signed submissions and envelopes share the API/outbox 16-MiB transport
// ceiling. Reject ambiguous JSON before independent schema and typed decoders
// can interpret different claim sets. Report 1.7 remains disabled at hosted
// ingress; its standalone parser has its own tighter depth/token profile.
func validateSignedResultJSON(data []byte) error {
	if jsonbound.Validate(data, 16<<20, 80, 1_000_000) != nil {
		return errors.New("signed result JSON is ambiguous or unbounded")
	}
	return nil
}

func ParseJob(data []byte) (ScanJob, error) {
	if err := jsonbound.Validate(data, 64<<10, 16, 20000); err != nil {
		return ScanJob{}, errors.New("validate scan job: ambiguous or unbounded JSON")
	}
	if err := validateJSONAgainstSchema(jobSchemaBytes, data); err != nil {
		return ScanJob{}, fmt.Errorf("validate scan job: %w", err)
	}
	var job ScanJob
	if err := decodeStrict(data, &job); err != nil {
		return ScanJob{}, fmt.Errorf("decode scan job: %w", err)
	}
	if err := ValidateJob(job); err != nil {
		return ScanJob{}, err
	}
	return job, nil
}

func ParseResult(data []byte) (ScanResultEnvelope, error) {
	if err := validateSignedResultJSON(data); err != nil {
		return ScanResultEnvelope{}, err
	}
	if err := validateJSONAgainstSchema(resultSchemaBytes, data); err != nil {
		return ScanResultEnvelope{}, fmt.Errorf("validate scan result envelope: %w", err)
	}
	var raw struct {
		Report json.RawMessage `json:"report"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return ScanResultEnvelope{}, fmt.Errorf("decode scan result envelope report: %w", err)
	}
	if err := report.ValidateJSON(raw.Report); err != nil {
		return ScanResultEnvelope{}, fmt.Errorf("validate scan result envelope: %w", err)
	}
	var envelope ScanResultEnvelope
	if err := decodeStrict(data, &envelope); err != nil {
		return ScanResultEnvelope{}, fmt.Errorf("decode scan result envelope: %w", err)
	}
	if err := ValidateResult(envelope); err != nil {
		return ScanResultEnvelope{}, err
	}
	return envelope, nil
}

func ValidateJob(job ScanJob) error {
	if job.RequestedAt.IsZero() || job.Deadline.IsZero() || !isUTC(job.RequestedAt) || !isUTC(job.Deadline) {
		return errors.New("validate scan job: requested_at and deadline must be non-zero UTC timestamps")
	}
	if !job.Deadline.After(job.RequestedAt) {
		return errors.New("validate scan job: deadline must be after requested_at")
	}
	if err := validateEvidence(job.Evidence); err != nil {
		return fmt.Errorf("validate scan job: %w", err)
	}
	if job.Target.Repository != nil && !commitPattern.MatchString(job.Target.Repository.CommitSHA) {
		return errors.New("validate scan job: repository commit_sha must be a 40- or 64-character hexadecimal digest")
	}
	if job.Target.TLS != nil {
		host, _, err := net.SplitHostPort(job.Target.TLS.Endpoint)
		if err != nil || host == "" {
			return errors.New("validate scan job: TLS endpoint must be host:port")
		}
		normalizedHost := normalizeHost(host)
		allowed := false
		for _, candidate := range job.Target.TLS.AllowHosts {
			if normalizeHost(candidate) == normalizedHost {
				allowed = true
				break
			}
		}
		if !allowed {
			return errors.New("validate scan job: TLS endpoint host must appear in allow_hosts")
		}
	}
	if job.Asset.Type != job.Target.Kind {
		return errors.New("validate scan job: asset type does not match target kind")
	}
	if (job.SchemaVersion == NPMJobSchemaVersion || job.SchemaVersion == SourceContextJobSchemaVersion) && (job.Target.Kind != "repository" || job.Target.Repository == nil) {
		return errors.New("validate scan job: governed source evidence requires a repository target")
	}
	if err := validateAgainstSchema(jobSchemaBytes, job); err != nil {
		return fmt.Errorf("validate scan job: %w", err)
	}
	return nil
}

func ValidateResult(envelope ScanResultEnvelope) error {
	if envelope.StartedAt.IsZero() || envelope.CompletedAt.IsZero() || !isUTC(envelope.StartedAt) || !isUTC(envelope.CompletedAt) || !isUTC(envelope.Report.GeneratedAt) {
		return errors.New("validate scan result envelope: runner and report timestamps must be non-zero UTC values")
	}
	if err := validateAgainstSchema(resultSchemaBytes, envelope); err != nil {
		return fmt.Errorf("validate scan result envelope: %w", err)
	}
	// Report 1.7 is a receive-first schema contract only. No current job,
	// lease, policy profile or signed result version may authorize it yet.
	// Reject before a legacy envelope can treat a valid standalone report as
	// an accepted result by omission of a policy decision.
	if envelope.Report.SchemaVersion == "1.7.0" {
		return errors.New("validate scan result envelope: report 1.7 capability is not enabled")
	}
	if err := validateNoUngovernedSuppressions(envelope.Report); err != nil {
		return err
	}
	if envelope.SchemaVersion == PolicyResultSchemaVersion {
		if envelope.PolicyDecision == nil || (envelope.Report.SchemaVersion != "1.5.0" && envelope.Report.SchemaVersion != "1.6.0") {
			return errors.New("validate scan result envelope: policy decision and corrected report are required")
		}
		if _, err := policyresult.Marshal(*envelope.PolicyDecision); err != nil || envelope.PolicyDecision.SchemaVersion != "1.3.0" || envelope.PolicyDecision.Mode != "HOSTED_SCAN" || envelope.PolicyDecision.EvidenceTrust != "LEASE_BOUND_NATIVE_SCAN" || envelope.PolicyDecision.SelectionAuthority != "AUTHENTICATED_JOB_LEASE" {
			return errors.New("validate scan result envelope: hosted policy decision is invalid")
		}
	} else if envelope.SchemaVersion != ResultSchemaVersion || envelope.PolicyDecision != nil {
		return errors.New("validate scan result envelope: result schema and policy decision disagree")
	}
	if envelope.Report.SchemaVersion == "1.6.0" && envelope.SchemaVersion != PolicyResultSchemaVersion {
		return errors.New("validate scan result envelope: npm evidence requires a policy-bound result")
	}
	if envelope.CompletedAt.Before(envelope.StartedAt) {
		return errors.New("validate scan result envelope: completed_at cannot precede started_at")
	}
	if err := validateEvidence(envelope.Evidence); err != nil {
		return fmt.Errorf("validate scan result envelope: %w", err)
	}
	if envelope.AssetID != envelope.Report.Asset.ID {
		return errors.New("validate scan result envelope: asset_id does not match report asset")
	}
	if envelope.Runner.Version != envelope.Report.ToolVersion {
		return errors.New("validate scan result envelope: runner version does not match report tool_version")
	}
	if envelope.Target.CommitSHA != "" && !commitPattern.MatchString(envelope.Target.CommitSHA) {
		return errors.New("validate scan result envelope: target commit_sha must be a 40- or 64-character hexadecimal digest")
	}
	if envelope.Report.Asset.Type != envelope.Target.Kind {
		return errors.New("validate scan result envelope: report asset type does not match target kind")
	}
	if envelope.Report.GeneratedAt.Before(envelope.StartedAt) || envelope.Report.GeneratedAt.After(envelope.CompletedAt) {
		return errors.New("validate scan result envelope: report generated_at must be within runner chronology")
	}
	if !envelope.Report.Asset.LastScanned.Equal(envelope.Report.GeneratedAt) {
		return errors.New("validate scan result envelope: report last_scanned must equal generated_at")
	}
	if err := validateReportEvidence(envelope.Report, envelope.Evidence); err != nil {
		return fmt.Errorf("validate scan result envelope: %w", err)
	}
	reportJSON, err := json.Marshal(envelope.Report)
	if err != nil {
		return fmt.Errorf("validate scan result envelope: encode report: %w", err)
	}
	if err := report.ValidateJSON(reportJSON); err != nil {
		return fmt.Errorf("validate scan result envelope: %w", err)
	}
	return nil
}

func ValidateResultForJob(job ScanJob, envelope ScanResultEnvelope) error {
	if err := ValidateJob(job); err != nil {
		return err
	}
	if job.SchemaVersion == SourceContextJobSchemaVersion {
		return errors.New("validate scan result for job: report 1.7 issuance is disabled")
	}
	if err := ValidateResult(envelope); err != nil {
		return err
	}
	if envelope.JobID != job.JobID || envelope.OrganizationID != job.OrganizationID || envelope.AssetID != job.Asset.ID {
		return errors.New("validate scan result for job: job, organization, or asset binding does not match")
	}
	if envelope.Report.Asset.Name != job.Asset.Name || envelope.Report.Asset.Type != job.Asset.Type || envelope.Report.Asset.Platform != job.Asset.Platform {
		return errors.New("validate scan result for job: report asset metadata does not match job")
	}
	if envelope.Report.Asset.Owner == nil || envelope.Report.Asset.Owner.Name != job.Asset.Owner.Name || envelope.Report.Asset.Owner.Email != job.Asset.Owner.Email || envelope.Report.Asset.Owner.Team != job.Asset.Owner.Team {
		return errors.New("validate scan result for job: report owner snapshot does not match job")
	}
	if envelope.Runner.Mode != job.ExecutionMode {
		return errors.New("validate scan result for job: runner execution mode does not match job")
	}
	if envelope.Ruleset != job.Ruleset || envelope.Policy != job.Policy || envelope.Evidence != job.Evidence {
		return errors.New("validate scan result for job: ruleset, policy, or evidence policy does not match job")
	}
	if job.SchemaVersion == PolicyJobSchemaVersion || job.SchemaVersion == NPMJobSchemaVersion {
		if envelope.SchemaVersion != PolicyResultSchemaVersion || envelope.PolicyDecision == nil {
			return errors.New("validate scan result for job: policy-bound result is required")
		}
		if (job.SchemaVersion == NPMJobSchemaVersion && envelope.Report.SchemaVersion != "1.6.0") || (job.SchemaVersion == PolicyJobSchemaVersion && envelope.Report.SchemaVersion != "1.5.0") {
			return errors.New("validate scan result for job: report schema does not match governed job capability")
		}
		decision := envelope.PolicyDecision
		if decision.ProfileID != job.Policy.Name || decision.ProfileVersion != job.Policy.Version || decision.RulesetDigest != job.Ruleset.Digest || decision.RulesetVersion != job.Ruleset.Version || !decision.EvidenceGeneratedAt.Equal(envelope.Report.GeneratedAt) || !decision.EvaluatedAt.Equal(envelope.Report.GeneratedAt) || decision.CoverageComplete != (envelope.Report.Coverage.Complete() && len(envelope.Report.Errors) == 0) {
			return errors.New("validate scan result for job: policy decision identity or chronology does not match")
		}
		body, err := json.Marshal(envelope.Report)
		if err != nil {
			return errors.New("validate scan result for job: report encoding failed")
		}
		digest, err := contentdigest.Compute(body, contentdigest.DefaultAlgorithm)
		if err != nil || decision.EvidenceDigest != digest {
			return errors.New("validate scan result for job: policy evidence digest does not match report")
		}
	} else if job.SchemaVersion != JobSchemaVersion || envelope.SchemaVersion != ResultSchemaVersion || envelope.PolicyDecision != nil {
		return errors.New("validate scan result for job: legacy job/result version mismatch")
	}
	if envelope.Target.Kind != job.Target.Kind {
		return errors.New("validate scan result for job: target kind does not match job")
	}
	switch job.Target.Kind {
	case "repository":
		if job.Target.Repository == nil || envelope.Target.RepositoryID != job.Target.Repository.RepositoryID || envelope.Target.CommitSHA != job.Target.Repository.CommitSHA {
			return errors.New("validate scan result for job: repository identity or commit does not match job")
		}
		if envelope.Report.Target != job.Target.Repository.RepositoryID+"@"+job.Target.Repository.CommitSHA {
			return errors.New("validate scan result for job: report target does not match immutable repository target")
		}
	case "tls-endpoint":
		if job.Target.TLS == nil || envelope.Target.Endpoint != job.Target.TLS.Endpoint {
			return errors.New("validate scan result for job: TLS endpoint does not match job")
		}
		if envelope.Report.Target != job.Target.TLS.Endpoint {
			return errors.New("validate scan result for job: report target does not match TLS endpoint")
		}
	default:
		return errors.New("validate scan result for job: unsupported target kind")
	}
	return nil
}

func validateEvidence(policy EvidencePolicy) error {
	switch policy.Mode {
	case EvidenceMetadataOnly:
		if policy.MaxSnippetBytes != 0 {
			return errors.New("metadata-only evidence requires max_snippet_bytes 0")
		}
	case EvidenceBounded:
		if policy.MaxSnippetBytes < 1 || policy.MaxSnippetBytes > 160 {
			return errors.New("bounded evidence requires max_snippet_bytes between 1 and 160")
		}
	default:
		return fmt.Errorf("unsupported evidence mode %q", policy.Mode)
	}
	return nil
}

func validateReportEvidence(reportValue model.Report, policy EvidencePolicy) error {
	for _, finding := range reportValue.Findings {
		values := append([]string{finding.Evidence}, finding.SemanticFacts...)
		for _, value := range values {
			switch policy.Mode {
			case EvidenceMetadataOnly:
				if value != "" {
					return errors.New("metadata-only result contains source evidence")
				}
			case EvidenceBounded:
				if len([]byte(value)) > policy.MaxSnippetBytes {
					return errors.New("result evidence exceeds max_snippet_bytes")
				}
			}
		}
	}
	return nil
}

func validateAgainstSchema(schemaData []byte, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode instance: %w", err)
	}
	return validateJSONAgainstSchema(schemaData, data)
}

func validateJSONAgainstSchema(schemaData, data []byte) error {
	var schema jsonschema.Schema
	if err := json.Unmarshal(schemaData, &schema); err != nil {
		return fmt.Errorf("decode schema: %w", err)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return fmt.Errorf("resolve schema: %w", err)
	}
	var instance any
	if err := json.Unmarshal(data, &instance); err != nil {
		return fmt.Errorf("decode instance: %w", err)
	}
	if err := resolved.Validate(instance); err != nil {
		return err
	}
	return nil
}

func decodeStrict(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values are not permitted")
		}
		return fmt.Errorf("trailing JSON: %w", err)
	}
	return nil
}

func isUTC(value time.Time) bool {
	_, offset := value.Zone()
	return offset == 0
}

func normalizeHost(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}
