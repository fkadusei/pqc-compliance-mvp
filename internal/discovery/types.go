// Package discovery defines the bounded, authenticated observation boundary
// used to trigger future continuous scans. It does not scan targets, discover
// networks, or interpret observations as cryptographic findings.
package discovery

import "time"

const (
	EventSchemaVersion        = "1.0.0"
	ObservationSchemaVersion  = "1.0.0"
	ScanIntentSchemaVersion   = "1.0.0"
	MaxEventBytes             = 64 << 10
	SourceRepositoryWebhook   = "repository-webhook"
	SourceRepositoryCollector = "repository-collector"
)

type RepositoryEvent struct {
	SchemaVersion string    `json:"schema_version"`
	EventID       string    `json:"event_id"`
	AssetID       string    `json:"asset_id"`
	RepositoryID  string    `json:"repository_id"`
	Ref           string    `json:"ref"`
	CommitSHA     string    `json:"commit_sha"`
	ObservedAt    time.Time `json:"observed_at"`
}

type SourceIdentity struct {
	OrganizationID string
	IntegrationID  string
}

type ObservationSource struct {
	Kind          string `json:"kind"`
	IntegrationID string `json:"integration_id"`
	DeliveryID    string `json:"delivery_id"`
}

type RepositoryTarget struct {
	Kind         string `json:"kind"`
	RepositoryID string `json:"repository_id"`
	Ref          string `json:"ref"`
	CommitSHA    string `json:"commit_sha"`
}

// Observation is the normalized tenant-bound record. Organization and source
// identity are stamped only after delivery authentication; they are not
// accepted from the provider event body.
type Observation struct {
	SchemaVersion  string            `json:"schema_version"`
	ObservationID  string            `json:"observation_id"`
	OrganizationID string            `json:"organization_id"`
	AssetID        string            `json:"asset_id"`
	Source         ObservationSource `json:"source"`
	Target         RepositoryTarget  `json:"target"`
	ObservedAt     time.Time         `json:"observed_at"`
}

type LifecycleState string

const (
	LifecycleNew       LifecycleState = "NEW"
	LifecycleChanged   LifecycleState = "CHANGED"
	LifecycleUnchanged LifecycleState = "UNCHANGED"
)

type Record struct {
	Observation       Observation    `json:"observation"`
	ObservationDigest string         `json:"observation_digest"`
	StateDigest       string         `json:"state_digest"`
	Lifecycle         LifecycleState `json:"lifecycle"`
	AcceptedAt        time.Time      `json:"accepted_at"`
}

type Acceptance struct {
	Record Record `json:"record"`
	Replay bool   `json:"replay"`
}

type ScanIntentState string

const ScanIntentPending ScanIntentState = "PENDING"

// ScanIntent is the immutable handoff from discovery to future governed job
// resolution. It deliberately does not choose a policy, ruleset, execution
// mode, owner snapshot, credential, or network location.
type ScanIntent struct {
	SchemaVersion     string          `json:"schema_version"`
	OrganizationID    string          `json:"organization_id"`
	AssetID           string          `json:"asset_id"`
	ObservationDigest string          `json:"observation_digest"`
	StateDigest       string          `json:"state_digest"`
	Reason            LifecycleState  `json:"reason"`
	State             ScanIntentState `json:"state"`
	CreatedAt         time.Time       `json:"created_at"`
}

// DurableAcceptance reports the atomic durable observation decision and the
// scan intent created with it. Intent is nil for unchanged observations and
// exact delivery replays.
type DurableAcceptance struct {
	Acceptance Acceptance  `json:"acceptance"`
	Intent     *ScanIntent `json:"intent,omitempty"`
}

type Delivery struct {
	ID        string
	Signature string
	Body      []byte
}
