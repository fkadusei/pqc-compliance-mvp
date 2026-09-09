//go:build openldap_integration

package directorylogin

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type loginOpenLDAPTrust struct{ reference, path string }

func (source loginOpenLDAPTrust) ResolveDirectoryTrust(_ context.Context, reference string) (directory.TrustBundle, error) {
	if reference != source.reference {
		return directory.TrustBundle{}, directory.ErrUnavailable
	}
	body, err := os.ReadFile(source.path)
	return directory.TrustBundle{Reference: reference, CertificatesPEM: body}, err
}

type loginOpenLDAPCredential struct{ reference, path, bindDN string }

func (source loginOpenLDAPCredential) UseDirectoryServiceCredential(ctx context.Context, reference string,
	callback func(string, []byte) error) error {
	if reference != source.reference || ctx.Err() != nil {
		return directory.ErrUnavailable
	}
	password, err := os.ReadFile(source.path)
	if err != nil {
		return directory.ErrUnavailable
	}
	defer clear(password)
	return callback(source.bindDN, password)
}

type loginOpenLDAPAdmission struct{}

func (loginOpenLDAPAdmission) AdmitDirectoryAuthentication(context.Context, directory.Attempt) error {
	return nil
}

type loginOpenLDAPResolver struct{ provider Authenticator }

func (resolver loginOpenLDAPResolver) ResolveDirectoryAuthenticator(context.Context, providermanagement.RouteSelection) (Authenticator, error) {
	return resolver.provider, nil
}

func TestOpenLDAPRouteLoginCreatesAndRevalidatesMinimizedSession(t *testing.T) {
	host := requiredLoginEnvironment(t, "PQC_OPENLDAP_DIAL_HOST")
	port := requiredLoginEnvironment(t, "PQC_OPENLDAP_LDAPS_PORT")
	caPath := requiredLoginEnvironment(t, "PQC_OPENLDAP_CA_FILE")
	servicePasswordPath := requiredLoginEnvironment(t, "PQC_OPENLDAP_SERVICE_PASSWORD_FILE")
	userPasswordPath := requiredLoginEnvironment(t, "PQC_OPENLDAP_USER_PASSWORD_FILE")
	const baseDN = "dc=pqcscan,dc=test"
	now := time.Now().UTC().Truncate(time.Second)
	configuration := providermanagement.Configuration{IdentityProfile: identityprofile.IdentityLDAP, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, ExternalGroupID: "550e8400-e29b-41d4-a716-446655440000",
		PublicTrustReference: "trust:openldap-login:v1", CredentialReference: "custody:openldap-login:v1",
		Directory: &providermanagement.DirectoryConfiguration{SchemaVersion: directory.SchemaVersion,
			Endpoint: "ldaps://" + host + ":" + port, Transport: directory.TransportLDAPS,
			TLSProfile: directory.TLSProfileVersion, ServerName: host, BaseDN: baseDN, LoginAttribute: "uid",
			UserObjectClass: "inetOrgPerson", StableIDAttribute: "entryUUID", StableIDKind: directory.StableEntryUUID,
			GroupStrategy: directory.GroupsLDAPEntryUUID, MaximumGroups: 64, OperationTimeoutSeconds: 5}}
	digest, err := providermanagement.ConfigurationDigest(configuration)
	if err != nil {
		t.Fatal(err)
	}
	route := providermanagement.RouteSelection{SchemaVersion: providermanagement.SchemaVersion, OrganizationID: "org-openldap-login",
		Plane: identityprofile.PlaneUser, Source: providermanagement.RouteExternalCandidate, ProviderID: "openldap-login",
		ProviderVersion: 3, BindingVersion: 2, IdentityProfile: identityprofile.IdentityLDAP,
		Configuration: &configuration, ConfigurationDigest: digest}
	providerConfiguration, _ := providermanagement.DirectoryProviderConfigurationForRoute(route)
	transport, err := directory.NewLDAPTransport(providerConfiguration, loginOpenLDAPTrust{configuration.PublicTrustReference, caPath},
		loginOpenLDAPCredential{configuration.CredentialReference, servicePasswordPath, "uid=pqcscan-service,ou=people," + baseDN})
	if err != nil {
		t.Fatal(err)
	}
	provider, err := directory.New(providerConfiguration, loginOpenLDAPAdmission{}, transport)
	if err != nil {
		t.Fatal(err)
	}
	passwordBytes, err := os.ReadFile(userPasswordPath)
	if err != nil {
		t.Fatal(err)
	}
	discoveryPassword, _ := directory.NewPassword(passwordBytes)
	identity, err := provider.Authenticate(t.Context(), directory.Request{SchemaVersion: directory.SchemaVersion,
		RequestID: "discover-login-group", Login: "alice", Password: discoveryPassword,
		SourceDigest: strings.Repeat("a", 96), RequestedAt: now})
	discoveryPassword.Destroy()
	if err != nil || len(identity.GroupStableIDs) == 0 {
		t.Fatalf("discover stable group: %v", err)
	}
	route.Configuration.ExternalGroupID = identity.GroupStableIDs[0]
	route.ConfigurationDigest, _ = providermanagement.ConfigurationDigest(*route.Configuration)
	fixture := &runtimeFixture{route: route, configuration: providerConfiguration, now: now.Add(time.Second),
		roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, revocation: 1, sessions: map[string]webaccess.SessionRecord{}}
	runtime, err := New(route.OrganizationID, route.Plane, fixture, loginOpenLDAPResolver{provider}, fixture, fixture,
		webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: time.Hour}, func() time.Time { return fixture.now })
	if err != nil {
		t.Fatal(err)
	}
	loginPassword, _ := directory.NewPassword(passwordBytes)
	clear(passwordBytes)
	result, err := runtime.Authenticate(t.Context(), LoginRequest{SchemaVersion: SchemaVersion, RequestID: "openldap-login-request",
		ExpectedRoute: route.DefensiveCopy(), Login: "alice", Password: loginPassword, SourceDigest: strings.Repeat("b", 96)})
	if err != nil || result.Record.Subject != identity.StableID || result.Record.ProviderID != route.ProviderID ||
		result.Record.Roles[0] != webaccess.RoleSecurityAnalyst || result.Record.CustodyReference != routeCustody(route) {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	if loginPassword.Use(func([]byte) error { return nil }) == nil {
		t.Fatal("real LDAP login password survived request")
	}
	record, principal, err := runtime.AuthenticateSession(t.Context(), result.Session)
	if err != nil || record.Subject != identity.StableID || principal.Subject != identity.StableID {
		t.Fatalf("record=%+v principal=%+v error=%v", record, principal, err)
	}
	fixture.denySession = true
	if _, _, err := runtime.AuthenticateSession(t.Context(), result.Session); err == nil {
		t.Fatal("removed stable directory authority retained a session")
	}
}

func requiredLoginEnvironment(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required", name)
	}
	return value
}
