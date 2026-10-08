package execution

import (
	"time"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyresult"
)

const (
	// JobSchemaVersion and ResultSchemaVersion remain the historical 1.0
	// contract. New governed jobs use the policy-bound versions below.
	JobSchemaVersion              = "1.0.0"
	ResultSchemaVersion           = "1.0.0"
	PolicyJobSchemaVersion        = "1.1.0"
	NPMJobSchemaVersion           = "1.2.0"
	SourceContextJobSchemaVersion = "1.3.0"
	PolicyResultSchemaVersion     = "1.1.0"
)

type JobState string

const (
	JobQueued       JobState = "QUEUED"
	JobRunning      JobState = "RUNNING"
	JobCompleted    JobState = "COMPLETED"
	JobPartial      JobState = "PARTIAL"
	JobFailed       JobState = "FAILED"
	JobCancelled    JobState = "CANCELLED"
	JobDeadLettered JobState = "DEAD_LETTERED"
)

func (state JobState) Terminal() bool {
	switch state {
	case JobCompleted, JobPartial, JobFailed, JobCancelled, JobDeadLettered:
		return true
	default:
		return false
	}
}

func CanTransition(from, to JobState) bool {
	switch from {
	case JobQueued:
		return to == JobRunning || to == JobCancelled
	case JobRunning:
		return to == JobQueued || to == JobCompleted || to == JobPartial || to == JobFailed || to == JobCancelled || to == JobDeadLettered
	default:
		return false
	}
}

type ExecutionMode string

const (
	ExecutionManaged   ExecutionMode = "managed"
	ExecutionConnector ExecutionMode = "connector"
	ExecutionCI        ExecutionMode = "ci"
)

type EvidenceMode string

const (
	EvidenceMetadataOnly EvidenceMode = "metadata-only"
	EvidenceBounded      EvidenceMode = "bounded"
)

type OwnerSnapshot struct {
	DirectoryID string `json:"directory_id"`
	Name        string `json:"name"`
	Email       string `json:"email"`
	Team        string `json:"team,omitempty"`
}

type AssetContext struct {
	ID       string        `json:"id"`
	Name     string        `json:"name"`
	Type     string        `json:"type"`
	Platform string        `json:"platform"`
	Owner    OwnerSnapshot `json:"owner"`
}

type RulesetRef struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type PolicyRef struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type EvidencePolicy struct {
	Mode            EvidenceMode `json:"mode"`
	MaxSnippetBytes int          `json:"max_snippet_bytes"`
}

// SourceContextCapability is a closed, non-issuing report-1.7 job/lease
// contract. It does not grant permission to create, lease, execute, or accept
// the job until later independently reviewed rollout gates are enabled.
type SourceContextCapability struct {
	ReportSchemaVersion        string `json:"report_schema_version"`
	SourceContextSchemaVersion string `json:"source_context_schema_version"`
	ResultSchemaVersion        string `json:"result_schema_version"`
}

type RepositoryTarget struct {
	IntegrationID string `json:"integration_id"`
	RepositoryID  string `json:"repository_id"`
	Ref           string `json:"ref"`
	CommitSHA     string `json:"commit_sha"`
}

type TLSTarget struct {
	Endpoint       string   `json:"endpoint"`
	ServerName     string   `json:"server_name"`
	AllowHosts     []string `json:"allow_hosts"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

type Target struct {
	Kind       string            `json:"kind"`
	Repository *RepositoryTarget `json:"repository,omitempty"`
	TLS        *TLSTarget        `json:"tls,omitempty"`
}

// ScanJob is an immutable control-plane request. It deliberately identifies an
// authorized integration asset rather than carrying a clone URL, credential, or
// worker-local filesystem path.
type ScanJob struct {
	SchemaVersion           string                   `json:"schema_version"`
	JobID                   string                   `json:"job_id"`
	OrganizationID          string                   `json:"organization_id"`
	RequestedAt             time.Time                `json:"requested_at"`
	RequestedBy             string                   `json:"requested_by"`
	Deadline                time.Time                `json:"deadline"`
	ExecutionMode           ExecutionMode            `json:"execution_mode"`
	Asset                   AssetContext             `json:"asset"`
	Target                  Target                   `json:"target"`
	Ruleset                 RulesetRef               `json:"ruleset"`
	Policy                  PolicyRef                `json:"policy"`
	Evidence                EvidencePolicy           `json:"evidence"`
	SourceContextCapability *SourceContextCapability `json:"source_context_capability,omitempty"`
}

type RunnerIdentity struct {
	ID      string        `json:"id"`
	Version string        `json:"version"`
	Mode    ExecutionMode `json:"mode"`
}

type TargetIdentity struct {
	Kind         string `json:"kind"`
	RepositoryID string `json:"repository_id,omitempty"`
	CommitSHA    string `json:"commit_sha,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
}

type ResultOutcome string

const (
	OutcomeCompleted ResultOutcome = "COMPLETED"
	OutcomePartial   ResultOutcome = "PARTIAL"
)

// ScanResultEnvelope binds a portable deterministic report to the tenant,
// immutable target, rules, policy, evidence mode, and runner that produced it.
// The control plane records receipt time and job state independently rather
// than trusting a runner-supplied server timestamp.
type ScanResultEnvelope struct {
	SchemaVersion  string               `json:"schema_version"`
	JobID          string               `json:"job_id"`
	OrganizationID string               `json:"organization_id"`
	AssetID        string               `json:"asset_id"`
	Outcome        ResultOutcome        `json:"outcome"`
	Runner         RunnerIdentity       `json:"runner"`
	StartedAt      time.Time            `json:"started_at"`
	CompletedAt    time.Time            `json:"completed_at"`
	Target         TargetIdentity       `json:"target"`
	Ruleset        RulesetRef           `json:"ruleset"`
	Policy         PolicyRef            `json:"policy"`
	PolicyDecision *policyresult.Result `json:"policy_decision,omitempty"`
	Evidence       EvidencePolicy       `json:"evidence"`
	Report         model.Report         `json:"report"`
}
