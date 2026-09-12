package providermanagement

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
)

type routeFixture struct{ selection RouteSelection }

func (fixture routeFixture) ResolveActiveProviderRoute(context.Context, string, identityprofile.AccessPlane) (RouteSelection, error) {
	return fixture.selection, nil
}

type runtimeCapabilitySourceFunc func(context.Context, Candidate, time.Time) (RuntimeCapability, error)

func (function runtimeCapabilitySourceFunc) ResolveProviderRuntime(ctx context.Context, candidate Candidate,
	at time.Time) (RuntimeCapability, error) {
	return function(ctx, candidate, at)
}

func TestRouteResolverReturnsOnlyExactCurrentProvider(t *testing.T) {
	configuration := testCreateRequest().Configuration
	digest, _ := ConfigurationDigest(configuration)
	selection := RouteSelection{SchemaVersion: SchemaVersion, OrganizationID: "org-001",
		Plane: identityprofile.PlaneAdministration, Source: RouteExternalCandidate, ProviderID: "corporate-oidc",
		ProviderVersion: 3, BindingVersion: 1, IdentityProfile: identityprofile.IdentityOIDC,
		Configuration: &configuration, ConfigurationDigest: digest}
	resolver, _ := NewRouteResolver(routeFixture{selection: selection})
	resolved, err := resolver.Resolve(context.Background(), "org-001", identityprofile.PlaneAdministration)
	if err != nil || resolved.ProviderID != selection.ProviderID {
		t.Fatalf("resolved=%+v error=%v", resolved, err)
	}
	resolved.Configuration.RequiredAMR[0] = "changed"
	if selection.Configuration.RequiredAMR[0] != "pwd" {
		t.Fatal("route resolver returned aliased configuration")
	}
	wrongTenant := selection
	wrongTenant.OrganizationID = "org-other"
	resolver, _ = NewRouteResolver(routeFixture{selection: wrongTenant})
	if _, err := resolver.Resolve(context.Background(), "org-001", identityprofile.PlaneAdministration); err == nil {
		t.Fatal("cross-tenant route was accepted")
	}
	wrongDigest := selection
	wrongDigest.ConfigurationDigest = "sha3-384:" + string(make([]byte, 96))
	resolver, _ = NewRouteResolver(routeFixture{selection: wrongDigest})
	if _, err := resolver.Resolve(context.Background(), "org-001", identityprofile.PlaneAdministration); err == nil {
		t.Fatal("substituted route configuration was accepted")
	}
}

func TestProviderRuntimeCapabilityProfilesAreClosedAndVersionBound(t *testing.T) {
	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	for profile, runtimeProfile := range map[identityprofile.PrimaryIdentityProfile]string{
		identityprofile.IdentityOIDC:         OIDCRuntimeProfile,
		identityprofile.IdentitySAMLBrokered: SAMLRuntimeProfile,
		identityprofile.IdentityLDAP:         DirectoryRuntimeProfile,
	} {
		t.Run(string(profile), func(t *testing.T) {
			capability := RuntimeCapability{SchemaVersion: RuntimeCapabilitySchemaVersion, SourceID: "runtime-local-1",
				OrganizationID: "org-001", ProviderID: "provider-001", ProviderVersion: 2,
				ConfigurationDigest: "sha3-384:" + strings.Repeat("a", 96), Plane: identityprofile.PlaneAdministration,
				IdentityProfile: profile, RuntimeProfile: runtimeProfile, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}
			if ValidateRuntimeCapability(capability) != nil {
				t.Fatal("valid provider runtime capability rejected")
			}
			capability.RuntimeProfile = DirectoryRuntimeProfile
			if profile != identityprofile.IdentityLDAP && ValidateRuntimeCapability(capability) == nil {
				t.Fatal("cross-profile runtime capability accepted")
			}
		})
	}
	for _, profile := range []identityprofile.PrimaryIdentityProfile{
		identityprofile.IdentityLocalManaged, identityprofile.IdentityActiveDirectory, "unknown",
	} {
		if _, err := RuntimeProfileForIdentityProfile(profile); err == nil {
			t.Fatalf("unsupported runtime profile %q accepted", profile)
		}
	}

	configuration := ldapProviderConfiguration()
	digest, _ := ConfigurationDigest(configuration)
	candidate := Candidate{SchemaVersion: SchemaVersion, OrganizationID: "org-001", ProviderID: "corporate-ldap",
		DisplayName: "Corporate LDAP", Plane: identityprofile.PlaneAdministration, State: StateTested, Version: 2,
		ConfigurationDigest: digest, Configuration: configuration, LatestTestID: "ldap-test", CreatedAt: now, UpdatedAt: now}
	capability := RuntimeCapability{SchemaVersion: RuntimeCapabilitySchemaVersion, SourceID: "runtime-local-1",
		OrganizationID: candidate.OrganizationID, ProviderID: candidate.ProviderID, ProviderVersion: candidate.Version,
		ConfigurationDigest: candidate.ConfigurationDigest, Plane: candidate.Plane, IdentityProfile: identityprofile.IdentityLDAP,
		RuntimeProfile: DirectoryRuntimeProfile, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}
	if ValidateRuntimeCapabilityForCandidate(capability, candidate, now) != nil {
		t.Fatal("valid runtime capability rejected")
	}
	for name, mutate := range map[string]func(*RuntimeCapability){
		"legacy schema": func(value *RuntimeCapability) { value.SchemaVersion = "1.0.0" },
		"tenant":        func(value *RuntimeCapability) { value.OrganizationID = "org-other" },
		"version":       func(value *RuntimeCapability) { value.ProviderVersion++ },
		"digest":        func(value *RuntimeCapability) { value.ConfigurationDigest = "sha3-384:" + strings.Repeat("f", 96) },
		"plane":         func(value *RuntimeCapability) { value.Plane = identityprofile.PlaneUser },
		"profile":       func(value *RuntimeCapability) { value.IdentityProfile = identityprofile.IdentityOIDC },
		"runtime":       func(value *RuntimeCapability) { value.RuntimeProfile = "unknown" },
		"expired":       func(value *RuntimeCapability) { value.ExpiresAt = now },
	} {
		t.Run(name, func(t *testing.T) {
			changed := capability
			mutate(&changed)
			if ValidateRuntimeCapabilityForCandidate(changed, candidate, now) == nil {
				t.Fatal("substituted runtime capability accepted")
			}
		})
	}
}

func TestRuntimeCapabilityResolutionIsBoundedAndClosesSubstitution(t *testing.T) {
	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	configuration := testCreateRequest().Configuration
	digest, _ := ConfigurationDigest(configuration)
	candidate := Candidate{SchemaVersion: SchemaVersion, OrganizationID: "org-001", ProviderID: "corporate-oidc",
		DisplayName: "Corporate OIDC", Plane: identityprofile.PlaneAdministration, State: StateTested, Version: 2,
		ConfigurationDigest: digest, Configuration: configuration, LatestTestID: "oidc-test", CreatedAt: now, UpdatedAt: now}
	valid := func(_ context.Context, value Candidate, at time.Time) (RuntimeCapability, error) {
		return RuntimeCapability{SchemaVersion: RuntimeCapabilitySchemaVersion, SourceID: "runtime-source",
			OrganizationID: value.OrganizationID, ProviderID: value.ProviderID, ProviderVersion: value.Version,
			ConfigurationDigest: value.ConfigurationDigest, Plane: value.Plane, IdentityProfile: value.Configuration.IdentityProfile,
			RuntimeProfile: OIDCRuntimeProfile, ObservedAt: at, ExpiresAt: at.Add(time.Minute)}, nil
	}
	if capability, err := ResolveRuntimeCapability(t.Context(), runtimeCapabilitySourceFunc(valid), candidate, now); err != nil || capability.ProviderID != candidate.ProviderID {
		t.Fatalf("capability=%+v error=%v", capability, err)
	}
	substituted := runtimeCapabilitySourceFunc(func(ctx context.Context, value Candidate, at time.Time) (RuntimeCapability, error) {
		capability, err := valid(ctx, value, at)
		capability.OrganizationID = "org-other"
		return capability, err
	})
	if _, err := ResolveRuntimeCapability(t.Context(), substituted, candidate, now); err == nil {
		t.Fatal("substituted runtime capability accepted")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	called := false
	if _, err := ResolveRuntimeCapability(cancelled, runtimeCapabilitySourceFunc(func(context.Context, Candidate, time.Time) (RuntimeCapability, error) {
		called = true
		return RuntimeCapability{}, nil
	}), candidate, now); err == nil || called {
		t.Fatal("cancelled runtime resolution reached source")
	}
}

func TestRuntimeCapabilityStatusIsMinimizedAndNeverAuthoritative(t *testing.T) {
	now := time.Date(2026, 9, 12, 14, 0, 0, 0, time.UTC)
	configuration := testCreateRequest().Configuration
	digest, _ := ConfigurationDigest(configuration)
	candidate := Candidate{SchemaVersion: SchemaVersion, OrganizationID: "org-001", ProviderID: "corporate-oidc",
		DisplayName: "Corporate OIDC", Plane: identityprofile.PlaneAdministration, State: StateTested, Version: 2,
		ConfigurationDigest: digest, Configuration: configuration, LatestTestID: "oidc-test", CreatedAt: now, UpdatedAt: now}
	unavailable, err := ReadRuntimeCapabilityStatus(t.Context(), nil, candidate, now)
	if err != nil || unavailable.Availability != RuntimeUnavailable || unavailable.ObservedAt != nil ||
		unavailable.ValidUntil != nil || ValidateRuntimeCapabilityStatusForCandidate(unavailable, candidate, now) != nil {
		t.Fatalf("unavailable status=%+v error=%v", unavailable, err)
	}
	source := runtimeCapabilitySourceFunc(func(_ context.Context, value Candidate, at time.Time) (RuntimeCapability, error) {
		return RuntimeCapability{SchemaVersion: RuntimeCapabilitySchemaVersion, SourceID: "private-runtime-source",
			OrganizationID: value.OrganizationID, ProviderID: value.ProviderID, ProviderVersion: value.Version,
			ConfigurationDigest: value.ConfigurationDigest, Plane: value.Plane, IdentityProfile: value.Configuration.IdentityProfile,
			RuntimeProfile: OIDCRuntimeProfile, ObservedAt: at, ExpiresAt: at.Add(time.Minute)}, nil
	})
	available, err := ReadRuntimeCapabilityStatus(t.Context(), source, candidate, now)
	if err != nil || available.Availability != RuntimeAvailable || available.ObservedAt == nil || available.ValidUntil == nil ||
		ValidateRuntimeCapabilityStatusForCandidate(available, candidate, now) != nil {
		t.Fatalf("available status=%+v error=%v", available, err)
	}
	substituted := runtimeCapabilitySourceFunc(func(ctx context.Context, value Candidate, at time.Time) (RuntimeCapability, error) {
		capability, sourceErr := source.ResolveProviderRuntime(ctx, value, at)
		capability.OrganizationID = "org-other"
		return capability, sourceErr
	})
	closed, err := ReadRuntimeCapabilityStatus(t.Context(), substituted, candidate, now)
	if err != nil || closed.Availability != RuntimeUnavailable || closed.ObservedAt != nil || closed.ValidUntil != nil {
		t.Fatalf("substituted source did not collapse to unavailable: status=%+v error=%v", closed, err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ReadRuntimeCapabilityStatus(cancelled, source, candidate, now); err == nil {
		t.Fatal("cancelled runtime status request was synthesized")
	}
	changed := available
	changed.ProviderVersion++
	if ValidateRuntimeCapabilityStatusForCandidate(changed, candidate, now) == nil {
		t.Fatal("status for substituted candidate version accepted")
	}
	changed = unavailable
	observed := now
	changed.ObservedAt = &observed
	if ValidateRuntimeCapabilityStatusForCandidate(changed, candidate, now) == nil {
		t.Fatal("unavailable status retained capability timing")
	}
}

func TestManagedLocalRouteContainsNoFallbackConfiguration(t *testing.T) {
	selection := RouteSelection{SchemaVersion: SchemaVersion, OrganizationID: "org-001",
		Plane: identityprofile.PlaneUser, Source: RouteInstalledBaseline,
		ProviderID: InstalledManagedLocalProviderID, ProviderVersion: 1,
		IdentityProfile: identityprofile.IdentityLocalManaged}
	if ValidateRouteSelection(selection) != nil {
		t.Fatal("valid installed baseline rejected")
	}
	configuration := testCreateRequest().Configuration
	selection.Configuration = &configuration
	if ValidateRouteSelection(selection) == nil {
		t.Fatal("managed-local route accepted external fallback configuration")
	}
}
