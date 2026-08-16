package discovery

import (
	"context"
	"errors"
	"testing"
	"time"
)

type collectorStateSource struct {
	state RepositoryState
	err   error
}

func (source collectorStateSource) Resolve(context.Context, CollectorAuthority) (RepositoryState, error) {
	return source.state, source.err
}

type collectorObservationStore struct {
	organization string
	observation  Observation
	err          error
}

func (store *collectorObservationStore) AcceptAssetObservation(_ context.Context, organization string, observation Observation, _ time.Time) (DurableAcceptance, error) {
	store.organization, store.observation = organization, observation
	return DurableAcceptance{Acceptance: Acceptance{Record: Record{Observation: observation}}}, store.err
}

func validCollectorAuthority(now time.Time) CollectorAuthority {
	return CollectorAuthority{SchemaVersion: CollectorAuthoritySchemaVersion, OrganizationID: "org-001", CollectorID: "collector-001",
		IntegrationID: "github-001", ScopeID: "payments-main", RunID: "run-001", AssetID: "payments-api",
		RepositoryID: "example/payments", Ref: "refs/heads/main", AuthorizedAt: now.Add(-time.Minute), ExpiresAt: now.Add(10 * time.Minute)}
}

func TestRepositoryCollectorAcceptsExactGovernedStateWithCoverage(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := validCollectorAuthority(now)
	store := &collectorObservationStore{}
	collector, err := NewRepositoryCollector(collectorStateSource{state: RepositoryState{RepositoryID: authority.RepositoryID,
		Ref: authority.Ref, CommitSHA: "0123456789abcdef0123456789abcdef01234567"}}, store, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	result, err := collector.Collect(t.Context(), authority)
	if err != nil || result.Coverage.State != CoverageComplete || result.Coverage.ExpectedTargets != 1 ||
		result.Coverage.ObservedTargets != 1 || result.Acceptance == nil {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	if store.organization != authority.OrganizationID || store.observation.Source.Kind != SourceRepositoryCollector ||
		store.observation.Source.DeliveryID != authority.RunID || store.observation.Target.RepositoryID != authority.RepositoryID {
		t.Fatalf("unexpected normalized observation: %+v", store.observation)
	}
}

func TestRepositoryCollectorFailsClosedForAuthorityAndProviderSubstitution(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		authority CollectorAuthority
		state     RepositoryState
		want      error
		code      string
	}{
		{name: "expired authority", authority: func() CollectorAuthority { value := validCollectorAuthority(now); value.ExpiresAt = now; return value }(),
			state: RepositoryState{}, want: ErrCollectorAuthority, code: "AUTHORITY_REJECTED"},
		{name: "repository substitution", authority: validCollectorAuthority(now),
			state: RepositoryState{RepositoryID: "example/other", Ref: "refs/heads/main", CommitSHA: "0123456789abcdef0123456789abcdef01234567"},
			want:  ErrCollectorRejected, code: "PROVIDER_STATE_REJECTED"},
		{name: "ref substitution", authority: validCollectorAuthority(now),
			state: RepositoryState{RepositoryID: "example/payments", Ref: "refs/heads/other", CommitSHA: "0123456789abcdef0123456789abcdef01234567"},
			want:  ErrCollectorRejected, code: "PROVIDER_STATE_REJECTED"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			collector, err := NewRepositoryCollector(collectorStateSource{state: test.state}, &collectorObservationStore{}, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			result, err := collector.Collect(t.Context(), test.authority)
			if !errors.Is(err, test.want) || result.Coverage.State != CoverageFailed || result.Coverage.FailureCode != test.code || result.Acceptance != nil {
				t.Fatalf("result=%+v error=%v", result, err)
			}
		})
	}
}

func TestRepositoryCollectorDoesNotExposeProviderError(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	secret := "provider-secret-canary"
	collector, err := NewRepositoryCollector(collectorStateSource{err: errors.New(secret)}, &collectorObservationStore{}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	result, err := collector.Collect(t.Context(), validCollectorAuthority(now))
	if !errors.Is(err, ErrCollectorUnavailable) || result.Coverage.FailureCode != "PROVIDER_UNAVAILABLE" || err.Error() == secret {
		t.Fatalf("result=%+v error=%v", result, err)
	}
}
