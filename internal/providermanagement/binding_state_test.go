package providermanagement

import (
	"context"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
)

type bindingStateFixture struct {
	state BindingState
	err   error
}

func (fixture bindingStateFixture) ReadProviderBindingState(context.Context, Authority,
	identityprofile.AccessPlane) (BindingState, error) {
	return fixture.state, fixture.err
}

func TestBindingStateServiceClosesSubstitution(t *testing.T) {
	now := time.Date(2026, 9, 7, 14, 0, 0, 0, time.UTC)
	authority := testAuthority(now)
	baseline := BindingState{SchemaVersion: BindingStateSchemaVersion, OrganizationID: authority.Principal.OrganizationID,
		Plane: identityprofile.PlaneAdministration, ObservedAt: now,
		Current: ProviderReference{Source: RouteInstalledBaseline, ProviderID: InstalledManagedLocalProviderID,
			ProviderVersion: 4, IdentityProfile: identityprofile.IdentityLocalManaged}}
	service, err := NewBindingStateService(bindingStateFixture{state: baseline})
	if err != nil {
		t.Fatal(err)
	}
	if state, err := service.Read(t.Context(), authority, identityprofile.PlaneAdministration); err != nil || state.BindingVersion != 0 {
		t.Fatalf("baseline=%+v error=%v", state, err)
	}
	external := baseline
	external.BindingVersion = 8
	external.Current = ProviderReference{Source: RouteExternalCandidate, ProviderID: "corporate-oidc",
		ProviderVersion: 5, IdentityProfile: identityprofile.IdentityOIDC}
	external.Rollback = &RollbackState{ProviderID: InstalledManagedLocalProviderID, ProviderVersion: 4,
		Source: RouteInstalledBaseline, ExpiresAt: now.Add(5 * time.Minute), Eligible: true}
	for name, mutate := range map[string]func(*BindingState){
		"tenant":       func(state *BindingState) { state.OrganizationID = "another-org" },
		"plane":        func(state *BindingState) { state.Plane = identityprofile.PlaneUser },
		"observation":  func(state *BindingState) { state.ObservedAt = now.Add(time.Second) },
		"current kind": func(state *BindingState) { state.Current.Source = RouteInstalledBaseline },
		"same rollback": func(state *BindingState) {
			state.Rollback.ProviderID = state.Current.ProviderID
		},
		"expired eligible": func(state *BindingState) { state.Rollback.ExpiresAt = now },
	} {
		t.Run(name, func(t *testing.T) {
			value := external
			rollback := *external.Rollback
			value.Rollback = &rollback
			mutate(&value)
			service, _ := NewBindingStateService(bindingStateFixture{state: value})
			if _, err := service.Read(t.Context(), authority, identityprofile.PlaneAdministration); err == nil {
				t.Fatal("substituted state accepted")
			}
		})
	}
	service, _ = NewBindingStateService(bindingStateFixture{state: external})
	state, err := service.Read(t.Context(), authority, identityprofile.PlaneAdministration)
	if err != nil || state.Rollback == nil || !state.Rollback.Eligible {
		t.Fatalf("external=%+v error=%v", state, err)
	}
	state.Rollback.Eligible = false
	again, _ := service.Read(t.Context(), authority, identityprofile.PlaneAdministration)
	if again.Rollback == nil || !again.Rollback.Eligible {
		t.Fatal("returned rollback was not defensively copied")
	}
}
