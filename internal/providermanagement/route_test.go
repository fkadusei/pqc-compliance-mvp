package providermanagement

import (
	"context"
	"testing"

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
