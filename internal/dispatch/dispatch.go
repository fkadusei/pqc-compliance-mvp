// Package dispatch defines the governed boundary between immutable discovery
// scan intents and executable scan jobs. Provider observations are inputs to
// this boundary, never sources of policy, ownership, or execution authority.
package dispatch

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/execution"
)

const (
	ConfigSchemaVersion  = "1.0.0"
	OutcomeSchemaVersion = "1.0.0"
	AttemptSchemaVersion = "1.0.0"
	MaxDeadlineSeconds   = 24 * 60 * 60
)

const SystemActorID = "discovery-dispatcher"

type RepositoryAuthority struct {
	IntegrationID string `json:"integration_id"`
	RepositoryID  string `json:"repository_id"`
	Ref           string `json:"ref"`
}

type PolicySelection struct {
	ProfileID      string `json:"profile_id"`
	ProfileVersion string `json:"profile_version"`
}

// Config is an append-only tenant-administrator decision. The greatest
// version for an asset is the only current version. Enabled=false is an
// explicit revocation and does not erase earlier governance history.
type Config struct {
	SchemaVersion       string                   `json:"schema_version"`
	AssetID             string                   `json:"asset_id"`
	Version             int64                    `json:"version"`
	Enabled             bool                     `json:"enabled"`
	Repository          RepositoryAuthority      `json:"repository"`
	Policy              PolicySelection          `json:"policy"`
	Ruleset             execution.RulesetRef     `json:"ruleset"`
	Evidence            execution.EvidencePolicy `json:"evidence"`
	ExecutionMode       execution.ExecutionMode  `json:"execution_mode"`
	EngineVersion       string                   `json:"engine_version"`
	ReportSchemaVersion string                   `json:"report_schema_version"`
	DeadlineSeconds     int                      `json:"deadline_seconds"`
}

type ConfigRecord struct {
	Config    Config    `json:"config"`
	Digest    string    `json:"digest"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

type OutcomeState string

const (
	OutcomeJobCreated   OutcomeState = "JOB_CREATED"
	OutcomeRejected     OutcomeState = "REJECTED"
	OutcomeDeadLettered OutcomeState = "DEAD_LETTERED"
)

type RejectionCode string

const (
	RejectConfigNotFound         RejectionCode = "CONFIG_NOT_FOUND"
	RejectConfigDisabled         RejectionCode = "CONFIG_DISABLED"
	RejectTargetNotAuthorized    RejectionCode = "TARGET_NOT_AUTHORIZED"
	RejectAssetRetired           RejectionCode = "ASSET_RETIRED"
	RejectPolicyNotFound         RejectionCode = "POLICY_NOT_FOUND"
	RejectPolicyInactive         RejectionCode = "POLICY_INACTIVE"
	RejectPolicyIncompatible     RejectionCode = "POLICY_INCOMPATIBLE"
	RejectDuplicateScanJob       RejectionCode = "DUPLICATE_SCAN_JOB"
	RejectDispatchRetryExhausted RejectionCode = "DISPATCH_RETRY_EXHAUSTED"
)

type FailureCode string

const FailureInternal FailureCode = "DISPATCH_INTERNAL_ERROR"

type AttemptDisposition string

const (
	AttemptRetryScheduled AttemptDisposition = "RETRY_SCHEDULED"
	AttemptDeadLettered   AttemptDisposition = "DEAD_LETTERED"
)

type RecoveryPolicy struct {
	MaxAttempts int
	BaseDelay   time.Duration
	MaxDelay    time.Duration
}

type Attempt struct {
	SchemaVersion     string             `json:"schema_version"`
	OrganizationID    string             `json:"organization_id"`
	ObservationDigest string             `json:"observation_digest"`
	Number            int                `json:"number"`
	FailureCode       FailureCode        `json:"failure_code"`
	Disposition       AttemptDisposition `json:"disposition"`
	NextAttemptAt     *time.Time         `json:"next_attempt_at,omitempty"`
	CreatedAt         time.Time          `json:"created_at"`
}

func ValidateRecoveryPolicy(policy RecoveryPolicy) error {
	if policy.MaxAttempts < 1 || policy.MaxAttempts > 10 || policy.BaseDelay < time.Second ||
		policy.BaseDelay > time.Hour || policy.MaxDelay < policy.BaseDelay || policy.MaxDelay > 24*time.Hour {
		return errors.New("dispatch recovery: policy bounds are invalid")
	}
	return nil
}

func RetryDelay(policy RecoveryPolicy, attempt int) (time.Duration, error) {
	if err := ValidateRecoveryPolicy(policy); err != nil || attempt < 1 || attempt >= policy.MaxAttempts {
		return 0, errors.New("dispatch recovery: retry attempt is invalid")
	}
	delay := policy.BaseDelay
	for index := 1; index < attempt && delay < policy.MaxDelay; index++ {
		if delay > policy.MaxDelay/2 {
			delay = policy.MaxDelay
			break
		}
		delay *= 2
	}
	if delay > policy.MaxDelay {
		delay = policy.MaxDelay
	}
	return delay, nil
}

// Outcome is the immutable disposition of exactly one discovery intent.
// Rejections use a fixed code and never retain raw provider or database data.
type Outcome struct {
	SchemaVersion     string        `json:"schema_version"`
	OrganizationID    string        `json:"organization_id"`
	ObservationDigest string        `json:"observation_digest"`
	AssetID           string        `json:"asset_id"`
	State             OutcomeState  `json:"state"`
	RejectionCode     RejectionCode `json:"rejection_code,omitempty"`
	JobID             string        `json:"job_id,omitempty"`
	DispatchKey       string        `json:"dispatch_key,omitempty"`
	ConfigVersion     int64         `json:"config_version,omitempty"`
	ConfigDigest      string        `json:"config_digest,omitempty"`
	CreatedAt         time.Time     `json:"created_at"`
}

type Identity struct {
	OrganizationID      string                     `json:"organization_id"`
	AssetID             string                     `json:"asset_id"`
	StateDigest         string                     `json:"state_digest"`
	Target              execution.RepositoryTarget `json:"target"`
	Policy              execution.PolicyRef        `json:"policy"`
	Ruleset             execution.RulesetRef       `json:"ruleset"`
	Evidence            execution.EvidencePolicy   `json:"evidence"`
	ExecutionMode       execution.ExecutionMode    `json:"execution_mode"`
	EngineVersion       string                     `json:"engine_version"`
	ReportSchemaVersion string                     `json:"report_schema_version"`
	DeadlineSeconds     int                        `json:"deadline_seconds"`
}

var (
	idPattern         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	assetIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	profilePattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,127}$`)
	versionPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)
	commitPattern     = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

func ValidateConfig(config Config) error {
	if config.SchemaVersion != ConfigSchemaVersion {
		return fmt.Errorf("dispatch config: unsupported schema version %q", config.SchemaVersion)
	}
	if !assetIDPattern.MatchString(config.AssetID) || config.Version < 1 || config.Version > 2147483647 {
		return errors.New("dispatch config: invalid asset identity or version")
	}
	if !idPattern.MatchString(config.Repository.IntegrationID) || !validRepositoryID(config.Repository.RepositoryID) || !validRef(config.Repository.Ref) {
		return errors.New("dispatch config: invalid exact repository authority")
	}
	if !profilePattern.MatchString(config.Policy.ProfileID) || !versionPattern.MatchString(config.Policy.ProfileVersion) {
		return errors.New("dispatch config: invalid policy selection")
	}
	if !bounded(config.Ruleset.Name, 1, 128) || !versionPattern.MatchString(config.Ruleset.Version) {
		return errors.New("dispatch config: invalid ruleset identity")
	}
	algorithm, _, err := contentdigest.Parse(config.Ruleset.Digest)
	if err != nil || algorithm != contentdigest.SHA256 {
		return errors.New("dispatch config: scan-job 1.0.0 requires a lowercase sha256 ruleset digest")
	}
	if err := validateEvidence(config.Evidence); err != nil {
		return err
	}
	if config.ExecutionMode != execution.ExecutionManaged && config.ExecutionMode != execution.ExecutionConnector && config.ExecutionMode != execution.ExecutionCI {
		return errors.New("dispatch config: invalid execution mode")
	}
	if !versionPattern.MatchString(config.EngineVersion) || !versionPattern.MatchString(config.ReportSchemaVersion) {
		return errors.New("dispatch config: invalid engine or report schema version")
	}
	if config.DeadlineSeconds < 60 || config.DeadlineSeconds > MaxDeadlineSeconds {
		return fmt.Errorf("dispatch config: deadline_seconds must be between 60 and %d", MaxDeadlineSeconds)
	}
	return nil
}

func DigestConfig(config Config) (string, error) {
	if err := ValidateConfig(config); err != nil {
		return "", err
	}
	body, err := json.Marshal(config)
	if err != nil {
		return "", fmt.Errorf("digest dispatch config: %w", err)
	}
	return contentdigest.Compute(body, contentdigest.DefaultAlgorithm)
}

func DispatchKey(identity Identity) (string, error) {
	if !idPattern.MatchString(identity.OrganizationID) || !assetIDPattern.MatchString(identity.AssetID) {
		return "", errors.New("dispatch identity has invalid tenant or asset authority")
	}
	algorithm, _, err := contentdigest.Parse(identity.StateDigest)
	if err != nil || algorithm != contentdigest.SHA3_384 {
		return "", errors.New("dispatch identity requires a sha3-384 state digest")
	}
	if !idPattern.MatchString(identity.Target.IntegrationID) || !validRepositoryID(identity.Target.RepositoryID) ||
		!validRef(identity.Target.Ref) || !commitPattern.MatchString(identity.Target.CommitSHA) {
		return "", errors.New("dispatch identity has invalid repository authority")
	}
	if !bounded(identity.Policy.Name, 1, 128) || !versionPattern.MatchString(identity.Policy.Version) {
		return "", errors.New("dispatch identity has invalid policy identity")
	}
	algorithm, _, err = contentdigest.Parse(identity.Policy.Digest)
	if err != nil || algorithm != contentdigest.SHA256 {
		return "", errors.New("dispatch identity requires a scan-job-compatible policy digest")
	}
	if !bounded(identity.Ruleset.Name, 1, 128) || !versionPattern.MatchString(identity.Ruleset.Version) {
		return "", errors.New("dispatch identity has invalid ruleset identity")
	}
	algorithm, _, err = contentdigest.Parse(identity.Ruleset.Digest)
	if err != nil || algorithm != contentdigest.SHA256 {
		return "", errors.New("dispatch identity requires a scan-job-compatible ruleset digest")
	}
	if err := validateEvidence(identity.Evidence); err != nil {
		return "", err
	}
	if identity.ExecutionMode != execution.ExecutionManaged && identity.ExecutionMode != execution.ExecutionConnector && identity.ExecutionMode != execution.ExecutionCI {
		return "", errors.New("dispatch identity has invalid execution mode")
	}
	if !versionPattern.MatchString(identity.EngineVersion) || !versionPattern.MatchString(identity.ReportSchemaVersion) ||
		identity.DeadlineSeconds < 60 || identity.DeadlineSeconds > MaxDeadlineSeconds {
		return "", errors.New("dispatch identity has invalid execution compatibility or deadline")
	}
	body, err := json.Marshal(identity)
	if err != nil {
		return "", fmt.Errorf("encode dispatch identity: %w", err)
	}
	return contentdigest.Compute(body, contentdigest.DefaultAlgorithm)
}

func JobID(dispatchKey string) (string, error) {
	_, value, err := contentdigest.Parse(dispatchKey)
	if err != nil {
		return "", fmt.Errorf("derive dispatch job id: %w", err)
	}
	return "discovery-" + fmt.Sprintf("%x", value[:20]), nil
}

func validateEvidence(policy execution.EvidencePolicy) error {
	switch policy.Mode {
	case execution.EvidenceMetadataOnly:
		if policy.MaxSnippetBytes != 0 {
			return errors.New("dispatch config: metadata-only evidence requires max_snippet_bytes 0")
		}
	case execution.EvidenceBounded:
		if policy.MaxSnippetBytes < 1 || policy.MaxSnippetBytes > 160 {
			return errors.New("dispatch config: bounded evidence requires max_snippet_bytes between 1 and 160")
		}
	default:
		return errors.New("dispatch config: unsupported evidence mode")
	}
	return nil
}

func bounded(value string, minimum, maximum int) bool {
	return strings.TrimSpace(value) == value && len(value) >= minimum && len(value) <= maximum
}

func validRepositoryID(value string) bool {
	return repositoryPattern.MatchString(value) && !strings.Contains(value, "://") && !strings.Contains(value, "//") &&
		!strings.Contains(value, "..") && !strings.HasSuffix(value, "/")
}

func validRef(value string) bool {
	if len(value) < 12 || len(value) > 256 || (!strings.HasPrefix(value, "refs/heads/") && !strings.HasPrefix(value, "refs/tags/")) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return false
		}
	}
	return !strings.ContainsAny(value, `~^:?*[\`) && !strings.Contains(value, "..") && !strings.Contains(value, "//") &&
		!strings.Contains(value, "@{") && !strings.HasSuffix(value, "/") && !strings.HasSuffix(value, ".") && !strings.HasSuffix(value, ".lock")
}
