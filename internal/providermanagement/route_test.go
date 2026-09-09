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

func TestDirectoryRuntimeCapabilityIsExactFreshAndVersionBound(t *testing.T) {
	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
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
		"tenant":  func(value *RuntimeCapability) { value.OrganizationID = "org-other" },
		"version": func(value *RuntimeCapability) { value.ProviderVersion++ },
		"digest":  func(value *RuntimeCapability) { value.ConfigurationDigest = "sha3-384:" + strings.Repeat("f", 96) },
		"plane":   func(value *RuntimeCapability) { value.Plane = identityprofile.PlaneUser },
		"profile": func(value *RuntimeCapability) { value.IdentityProfile = identityprofile.IdentityOIDC },
		"runtime": func(value *RuntimeCapability) { value.RuntimeProfile = "unknown" },
		"expired": func(value *RuntimeCapability) { value.ExpiresAt = now },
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
