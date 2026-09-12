//go:build postgres_integration

package postgres

import (
	"context"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
)

// providerRuntimeCapabilityFixture is explicit evaluation deployment metadata.
// It contains no credential, token, listener or provider authority and cannot
// be selected through product configuration.
type providerRuntimeCapabilityFixture struct {
	mu       sync.Mutex
	sourceID string
	calls    []providermanagement.Candidate
	mutate   func(*providermanagement.RuntimeCapability)
}

func (fixture *providerRuntimeCapabilityFixture) ResolveProviderRuntime(_ context.Context,
	candidate providermanagement.Candidate, at time.Time) (providermanagement.RuntimeCapability, error) {
	runtimeProfile, err := providermanagement.RuntimeProfileForIdentityProfile(candidate.Configuration.IdentityProfile)
	if err != nil {
		return providermanagement.RuntimeCapability{}, err
	}
	fixture.mu.Lock()
	fixture.calls = append(fixture.calls, candidate.DefensiveCopy())
	fixture.mu.Unlock()
	sourceID := fixture.sourceID
	if sourceID == "" {
		sourceID = "evaluation-provider-runtime"
	}
	capability := providermanagement.RuntimeCapability{SchemaVersion: providermanagement.RuntimeCapabilitySchemaVersion,
		SourceID: sourceID, OrganizationID: candidate.OrganizationID, ProviderID: candidate.ProviderID,
		ProviderVersion: candidate.Version, ConfigurationDigest: candidate.ConfigurationDigest, Plane: candidate.Plane,
		IdentityProfile: candidate.Configuration.IdentityProfile, RuntimeProfile: runtimeProfile,
		ObservedAt: at, ExpiresAt: at.Add(time.Minute)}
	if fixture.mutate != nil {
		fixture.mutate(&capability)
	}
	return capability, nil
}

func (fixture *providerRuntimeCapabilityFixture) callCount() int {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	return len(fixture.calls)
}

func (fixture *providerRuntimeCapabilityFixture) identityProfiles() []identityprofile.PrimaryIdentityProfile {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	result := make([]identityprofile.PrimaryIdentityProfile, len(fixture.calls))
	for index := range fixture.calls {
		result[index] = fixture.calls[index].Configuration.IdentityProfile
	}
	return result
}
