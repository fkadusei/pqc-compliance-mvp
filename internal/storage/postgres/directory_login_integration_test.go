//go:build postgres_integration

package postgres

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/directorylogin"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type postgresDirectoryLoginFixture struct {
	route         providermanagement.RouteSelection
	configuration directory.Configuration
	principal     webaccess.GovernedPrincipal
	now           time.Time
	denySession   bool
}

func (fixture *postgresDirectoryLoginFixture) Resolve(context.Context, string, identityprofile.AccessPlane) (providermanagement.RouteSelection, error) {
	return fixture.route.DefensiveCopy(), nil
}
func (fixture *postgresDirectoryLoginFixture) ResolveDirectoryAuthenticator(context.Context, providermanagement.RouteSelection) (directorylogin.Authenticator, error) {
	return fixture, nil
}
func (fixture *postgresDirectoryLoginFixture) Configuration() directory.Configuration {
	return fixture.configuration
}
func (fixture *postgresDirectoryLoginFixture) Authenticate(_ context.Context, request directory.Request) (directory.Result, error) {
	if request.Password.Use(func(value []byte) error {
		if string(value) != "postgres-directory-password" {
			return directory.ErrInvalidCredential
		}
		return nil
	}) != nil {
		return directory.Result{}, directory.ErrUnauthenticated
	}
	return directory.Result{SchemaVersion: directory.SchemaVersion, ProviderID: fixture.route.ProviderID,
		ConfigurationVersion: fixture.route.ProviderVersion, Profile: identityprofile.IdentityLDAP, Plane: fixture.route.Plane,
		StableIDKind: directory.StableEntryUUID, StableID: fixture.principal.Subject, GroupIDKind: directory.StableEntryUUID,
		GroupStableIDs: []string{fixture.route.Configuration.ExternalGroupID}, AuthenticatedAt: request.RequestedAt,
		Strength: webaccess.StrengthAAL1}, nil
}
func (fixture *postgresDirectoryLoginFixture) ResolveDirectoryPrincipal(_ context.Context, request directorylogin.PrincipalRequest) (webaccess.GovernedPrincipal, error) {
	if directorylogin.ValidatePrincipalRequest(request) != nil {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return fixture.principal, nil
}
func (fixture *postgresDirectoryLoginFixture) ResolveDirectorySession(_ context.Context, request directorylogin.SessionRequest) (webaccess.GovernedPrincipal, error) {
	if fixture.denySession || directorylogin.ValidateSessionRequest(request) != nil {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return fixture.principal, nil
}

func TestPostgresDirectoryLoginSessionLifecycle(t *testing.T) {
	adminDSN, appDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openIntegrationDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := New(app)
	organizationID, _ := randomID("directory-login-")
	defer cleanupIntegrationOrganization(t, admin, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Directory login"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	configuration := providermanagement.Configuration{IdentityProfile: identityprofile.IdentityLDAP, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, ExternalGroupID: "550e8400-e29b-41d4-a716-446655440000",
		PublicTrustReference: "trust:postgres-login:v1", CredentialReference: "custody:postgres-login:v1",
		Directory: &providermanagement.DirectoryConfiguration{SchemaVersion: directory.SchemaVersion,
			Endpoint: "ldaps://ldap.example.test:636", Transport: directory.TransportLDAPS,
			TLSProfile: directory.TLSProfileVersion, ServerName: "ldap.example.test", BaseDN: "dc=example,dc=test",
			LoginAttribute: "uid", UserObjectClass: "inetOrgPerson", StableIDAttribute: "entryUUID",
			StableIDKind: directory.StableEntryUUID, GroupStrategy: directory.GroupsLDAPEntryUUID,
			MaximumGroups: 64, OperationTimeoutSeconds: 5}}
	digest, _ := providermanagement.ConfigurationDigest(configuration)
	route := providermanagement.RouteSelection{SchemaVersion: providermanagement.SchemaVersion, OrganizationID: organizationID,
		Plane: identityprofile.PlaneUser, Source: providermanagement.RouteExternalCandidate, ProviderID: "postgres-ldap",
		ProviderVersion: 3, BindingVersion: 2, IdentityProfile: identityprofile.IdentityLDAP,
		Configuration: &configuration, ConfigurationDigest: digest}
	providerConfiguration, _ := providermanagement.DirectoryProviderConfigurationForRoute(route)
	fixture := &postgresDirectoryLoginFixture{route: route, configuration: providerConfiguration, now: now,
		principal: webaccess.GovernedPrincipal{OrganizationID: organizationID, Subject: "11111111-1111-1111-1111-111111111111",
			Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}}
	policy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: time.Hour}
	runtime, err := directorylogin.New(organizationID, identityprofile.PlaneUser, fixture, fixture, fixture, store, policy,
		func() time.Time { return fixture.now })
	if err != nil {
		t.Fatal(err)
	}
	password, _ := directory.NewPassword([]byte("postgres-directory-password"))
	result, err := runtime.Authenticate(ctx, directorylogin.LoginRequest{SchemaVersion: directorylogin.SchemaVersion,
		RequestID: "postgres-directory-login", ExpectedRoute: route.DefensiveCopy(), Login: "alice",
		Password: password, SourceDigest: strings.Repeat("a", 96)})
	if err != nil {
		t.Fatal(err)
	}
	var persisted string
	if err := admin.QueryRowContext(ctx, `SELECT row_to_json(s)::text FROM web_sessions s WHERE organization_id=$1`, organizationID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"alice", "postgres-directory-password", result.Session.Reveal(), result.CSRF.Reveal()} {
		if strings.Contains(persisted, forbidden) {
			t.Fatalf("directory authentication material persisted: %q", forbidden)
		}
	}
	if _, principal, err := runtime.AuthenticateSession(ctx, result.Session); err != nil || principal.Subject != fixture.principal.Subject {
		t.Fatalf("principal=%+v error=%v", principal, err)
	}
	fixture.denySession = true
	fixture.now = fixture.now.Add(time.Second)
	if _, _, err := runtime.AuthenticateSession(ctx, result.Session); err == nil {
		t.Fatal("removed governance authority retained session")
	}
	key, _ := webaccess.DigestOpaque(result.Session, webaccess.PurposeSession)
	revoked, err := store.Load(ctx, organizationID, key)
	if err != nil || revoked.State != webaccess.SessionRevoked {
		t.Fatalf("revoked=%+v error=%v", revoked, err)
	}
	var visible int
	if err := app.QueryRowContext(ctx, `SELECT count(*) FROM web_sessions`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("session RLS visible=%d error=%v", visible, err)
	}
}
