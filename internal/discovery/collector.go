package discovery

import (
	"context"
	"errors"
	"time"
)

const CollectorAuthoritySchemaVersion = "1.0.0"

var (
	ErrCollectorAuthority   = errors.New("discovery collector: authority rejected")
	ErrCollectorUnavailable = errors.New("discovery collector: provider unavailable")
	ErrCollectorRejected    = errors.New("discovery collector: provider state rejected")
)

type CollectorAuthority struct {
	SchemaVersion  string    `json:"schema_version"`
	OrganizationID string    `json:"organization_id"`
	CollectorID    string    `json:"collector_id"`
	IntegrationID  string    `json:"integration_id"`
	ScopeID        string    `json:"scope_id"`
	RunID          string    `json:"run_id"`
	AssetID        string    `json:"asset_id"`
	RepositoryID   string    `json:"repository_id"`
	Ref            string    `json:"ref"`
	AuthorizedAt   time.Time `json:"authorized_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type RepositoryState struct {
	RepositoryID string
	Ref          string
	CommitSHA    string
}

type CoverageState string

const (
	CoverageComplete CoverageState = "COMPLETE"
	CoverageFailed   CoverageState = "FAILED"
)

type CollectorCoverage struct {
	ScopeID         string        `json:"scope_id"`
	State           CoverageState `json:"state"`
	ExpectedTargets int           `json:"expected_targets"`
	ObservedTargets int           `json:"observed_targets"`
	FailureCode     string        `json:"failure_code,omitempty"`
}

type CollectorResult struct {
	Coverage   CollectorCoverage  `json:"coverage"`
	Acceptance *DurableAcceptance `json:"acceptance,omitempty"`
}

type RepositoryStateSource interface {
	Resolve(context.Context, CollectorAuthority) (RepositoryState, error)
}

type RepositoryCollector struct {
	source RepositoryStateSource
	store  DurableObservationStore
	clock  func() time.Time
}

func NewRepositoryCollector(source RepositoryStateSource, store DurableObservationStore, clock func() time.Time) (*RepositoryCollector, error) {
	if source == nil || store == nil || clock == nil {
		return nil, errors.New("discovery collector: source, store, and clock are required")
	}
	return &RepositoryCollector{source: source, store: store, clock: clock}, nil
}

func ValidateCollectorAuthority(authority CollectorAuthority, now time.Time) error {
	if authority.SchemaVersion != CollectorAuthoritySchemaVersion || !identityPattern.MatchString(authority.OrganizationID) ||
		!identityPattern.MatchString(authority.CollectorID) || !identityPattern.MatchString(authority.IntegrationID) ||
		!identityPattern.MatchString(authority.ScopeID) || !identityPattern.MatchString(authority.RunID) ||
		!assetIDPattern.MatchString(authority.AssetID) || !validRepositoryID(authority.RepositoryID) || !validRef(authority.Ref) {
		return ErrCollectorAuthority
	}
	if now.IsZero() || !isUTC(now) || authority.AuthorizedAt.IsZero() || authority.ExpiresAt.IsZero() ||
		!isUTC(authority.AuthorizedAt) || !isUTC(authority.ExpiresAt) || authority.ExpiresAt.Before(authority.AuthorizedAt) ||
		now.Before(authority.AuthorizedAt) || !now.Before(authority.ExpiresAt) || authority.ExpiresAt.After(authority.AuthorizedAt.Add(time.Hour)) {
		return ErrCollectorAuthority
	}
	return nil
}

func (collector *RepositoryCollector) Collect(ctx context.Context, authority CollectorAuthority) (CollectorResult, error) {
	now := collector.clock().UTC()
	coverage := CollectorCoverage{ScopeID: authority.ScopeID, State: CoverageFailed, ExpectedTargets: 1}
	if err := ctx.Err(); err != nil {
		coverage.FailureCode = "CANCELLED"
		return CollectorResult{Coverage: coverage}, err
	}
	if err := ValidateCollectorAuthority(authority, now); err != nil {
		coverage.FailureCode = "AUTHORITY_REJECTED"
		return CollectorResult{Coverage: coverage}, ErrCollectorAuthority
	}
	state, err := collector.source.Resolve(ctx, authority)
	if err != nil {
		if ctx.Err() != nil {
			coverage.FailureCode = "CANCELLED"
			return CollectorResult{Coverage: coverage}, ctx.Err()
		}
		coverage.FailureCode = "PROVIDER_UNAVAILABLE"
		return CollectorResult{Coverage: coverage}, ErrCollectorUnavailable
	}
	if state.RepositoryID != authority.RepositoryID || state.Ref != authority.Ref || !commitPattern.MatchString(state.CommitSHA) {
		coverage.FailureCode = "PROVIDER_STATE_REJECTED"
		return CollectorResult{Coverage: coverage}, ErrCollectorRejected
	}
	observedAt := collector.clock().UTC()
	if observedAt.Before(now) || !observedAt.Before(authority.ExpiresAt) {
		coverage.FailureCode = "AUTHORITY_EXPIRED"
		return CollectorResult{Coverage: coverage}, ErrCollectorAuthority
	}
	observation := Observation{SchemaVersion: ObservationSchemaVersion, ObservationID: authority.RunID,
		OrganizationID: authority.OrganizationID, AssetID: authority.AssetID,
		Source:     ObservationSource{Kind: SourceRepositoryCollector, IntegrationID: authority.IntegrationID, DeliveryID: authority.RunID},
		Target:     RepositoryTarget{Kind: "repository", RepositoryID: authority.RepositoryID, Ref: authority.Ref, CommitSHA: state.CommitSHA},
		ObservedAt: observedAt}
	if err := ValidateObservation(observation); err != nil {
		coverage.FailureCode = "OBSERVATION_REJECTED"
		return CollectorResult{Coverage: coverage}, ErrCollectorRejected
	}
	accepted, err := collector.store.AcceptAssetObservation(ctx, authority.OrganizationID, observation, observedAt)
	if err != nil {
		coverage.FailureCode = "INTAKE_UNAVAILABLE"
		return CollectorResult{Coverage: coverage}, ErrCollectorUnavailable
	}
	coverage.State, coverage.ObservedTargets = CoverageComplete, 1
	return CollectorResult{Coverage: coverage, Acceptance: &accepted}, nil
}
