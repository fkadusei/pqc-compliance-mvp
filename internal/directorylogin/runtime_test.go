package directorylogin

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type runtimeFixture struct {
	mu              sync.Mutex
	route           providermanagement.RouteSelection
	configuration   directory.Configuration
	now             time.Time
	roles           []webaccess.Role
	revocation      uint64
	authentications int
	denyCredential  bool
	wrongDescriptor bool
	denySession     bool
	principalErr    error
	sessions        map[string]webaccess.SessionRecord
}

func (fixture *runtimeFixture) Resolve(_ context.Context, organizationID string,
	plane identityprofile.AccessPlane) (providermanagement.RouteSelection, error) {
	if fixture.route.OrganizationID != organizationID || fixture.route.Plane != plane {
		return providermanagement.RouteSelection{}, providermanagement.ErrUnavailable
	}
	return fixture.route.DefensiveCopy(), nil
}
func (fixture *runtimeFixture) ResolveDirectoryAuthenticator(context.Context, providermanagement.RouteSelection) (Authenticator, error) {
	return fixture, nil
}
func (fixture *runtimeFixture) Configuration() directory.Configuration {
	if fixture.wrongDescriptor {
		changed := fixture.configuration
		changed.ServerName = "substituted.example.test"
		return changed
	}
	return fixture.configuration
}
func (fixture *runtimeFixture) Authenticate(_ context.Context, request directory.Request) (directory.Result, error) {
	fixture.authentications++
	if fixture.denyCredential {
		return directory.Result{}, directory.ErrUnauthenticated
	}
	if request.Password.Use(func(value []byte) error {
		if string(value) != "one-time-directory-password" {
			return directory.ErrInvalidCredential
		}
		return nil
	}) != nil {
		return directory.Result{}, directory.ErrUnauthenticated
	}
	return directory.Result{SchemaVersion: directory.SchemaVersion, ProviderID: fixture.route.ProviderID,
		ConfigurationVersion: fixture.route.ProviderVersion, Profile: identityprofile.IdentityLDAP, Plane: fixture.route.Plane,
		StableIDKind: directory.StableEntryUUID, StableID: "11111111-1111-1111-1111-111111111111",
		GroupIDKind: directory.StableEntryUUID, GroupStableIDs: []string{fixture.route.Configuration.ExternalGroupID},
		AuthenticatedAt: request.RequestedAt, Strength: webaccess.StrengthAAL1}, nil
}
func (fixture *runtimeFixture) ResolveDirectoryPrincipal(_ context.Context, request PrincipalRequest) (webaccess.GovernedPrincipal, error) {
	if fixture.principalErr != nil {
		return webaccess.GovernedPrincipal{}, fixture.principalErr
	}
	if ValidatePrincipalRequest(request) != nil {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return webaccess.GovernedPrincipal{OrganizationID: request.OrganizationID, Subject: request.StableID,
		Roles: append([]webaccess.Role(nil), fixture.roles...), RevocationVersion: fixture.revocation}, nil
}

func TestRuntimeKeepsGovernanceOutageDistinctFromCredentialDenial(t *testing.T) {
	fixture, runtime := newRuntimeFixture(t, identityprofile.PlaneUser)
	fixture.principalErr = webaccess.ErrUnavailable
	password, _ := directory.NewPassword([]byte("one-time-directory-password"))
	if _, err := runtime.Authenticate(t.Context(), LoginRequest{SchemaVersion: SchemaVersion, RequestID: "directory-login",
		ExpectedRoute: fixture.route.DefensiveCopy(), Login: "alice", Password: password,
		SourceDigest: strings.Repeat("f", 96)}); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("governance outage error=%v", err)
	}
}
func (fixture *runtimeFixture) ResolveDirectorySession(_ context.Context, request SessionRequest) (webaccess.GovernedPrincipal, error) {
	if fixture.denySession || ValidateSessionRequest(request) != nil {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return webaccess.GovernedPrincipal{OrganizationID: request.Route.OrganizationID, Subject: request.Subject,
		Roles: append([]webaccess.Role(nil), fixture.roles...), RevocationVersion: fixture.revocation}, nil
}
func (fixture *runtimeFixture) Create(_ context.Context, request webaccess.CreateRequest, policy webaccess.SessionPolicy) error {
	if webaccess.ValidateCreateRequest(request, policy) != nil {
		return webaccess.ErrInvalidContract
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if _, exists := fixture.sessions[request.Record.Key.Value]; exists {
		return webaccess.ErrConflict
	}
	fixture.sessions[request.Record.Key.Value] = request.Record.DefensiveCopy()
	return nil
}
func (fixture *runtimeFixture) Load(_ context.Context, organizationID string, key webaccess.CorrelationDigest) (webaccess.SessionRecord, error) {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	record, exists := fixture.sessions[key.Value]
	if !exists || record.OrganizationID != organizationID {
		return webaccess.SessionRecord{}, webaccess.ErrNotFound
	}
	return record.DefensiveCopy(), nil
}
func (fixture *runtimeFixture) Rotate(context.Context, string, webaccess.CorrelationDigest, webaccess.RotationRequest, webaccess.SessionPolicy) error {
	return webaccess.ErrForbidden
}
func (fixture *runtimeFixture) Revoke(_ context.Context, organizationID string, key webaccess.CorrelationDigest,
	request webaccess.RevocationRequest, policy webaccess.SessionPolicy) (webaccess.SessionRecord, error) {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	record, exists := fixture.sessions[key.Value]
	if !exists || record.OrganizationID != organizationID || webaccess.ValidateRevocationRequest(record, request, policy) != nil {
		return webaccess.SessionRecord{}, webaccess.ErrConflict
	}
	revoked := request.RequestedAt
	record.State, record.RevokedAt, record.Version = webaccess.SessionRevoked, &revoked, record.Version+1
	fixture.sessions[key.Value] = record
	return record.DefensiveCopy(), nil
}

func newRuntimeFixture(t *testing.T, plane identityprofile.AccessPlane) (*runtimeFixture, *Runtime) {
	t.Helper()
	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	configuration := providermanagement.Configuration{IdentityProfile: identityprofile.IdentityLDAP, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, ExternalGroupID: "550e8400-e29b-41d4-a716-446655440000",
		PublicTrustReference: "trust:login:v1", CredentialReference: "custody:login:v1",
		Directory: &providermanagement.DirectoryConfiguration{SchemaVersion: directory.SchemaVersion,
			Endpoint: "ldaps://ldap.example.test:636", Transport: directory.TransportLDAPS,
			TLSProfile: directory.TLSProfileVersion, ServerName: "ldap.example.test", BaseDN: "dc=example,dc=test",
			LoginAttribute: "uid", UserObjectClass: "inetOrgPerson", StableIDAttribute: "entryUUID",
			StableIDKind: directory.StableEntryUUID, GroupStrategy: directory.GroupsLDAPEntryUUID,
			MaximumGroups: 64, OperationTimeoutSeconds: 5}}
	digest, err := providermanagement.ConfigurationDigest(configuration)
	if err != nil {
		t.Fatal(err)
	}
	route := providermanagement.RouteSelection{SchemaVersion: providermanagement.SchemaVersion, OrganizationID: "org-directory-login",
		Plane: plane, Source: providermanagement.RouteExternalCandidate, ProviderID: "corporate-ldap", ProviderVersion: 3,
		BindingVersion: 2, IdentityProfile: identityprofile.IdentityLDAP, Configuration: &configuration, ConfigurationDigest: digest}
	providerConfiguration, err := providermanagement.DirectoryProviderConfigurationForRoute(route)
	if err != nil {
		t.Fatal(err)
	}
	roles := []webaccess.Role{webaccess.RoleSecurityAnalyst}
	if plane == identityprofile.PlaneAdministration {
		roles = []webaccess.Role{webaccess.RoleOrganizationAdministrator}
	}
	fixture := &runtimeFixture{route: route, configuration: providerConfiguration, now: now, roles: roles,
		revocation: 1, sessions: map[string]webaccess.SessionRecord{}}
	runtime, err := New(route.OrganizationID, plane, fixture, fixture, fixture, fixture,
		webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: time.Hour}, func() time.Time { return fixture.now })
	if err != nil {
		t.Fatal(err)
	}
	return fixture, runtime
}

func TestRuntimeAuthenticatesBothPlanesAndRevalidatesSession(t *testing.T) {
	for _, plane := range []identityprofile.AccessPlane{identityprofile.PlaneUser, identityprofile.PlaneAdministration} {
		t.Run(string(plane), func(t *testing.T) {
			fixture, runtime := newRuntimeFixture(t, plane)
			password, _ := directory.NewPassword([]byte("one-time-directory-password"))
			result, err := runtime.Authenticate(t.Context(), LoginRequest{SchemaVersion: SchemaVersion, RequestID: "directory-login",
				ExpectedRoute: fixture.route.DefensiveCopy(), Login: "alice", Password: password, SourceDigest: strings.Repeat("a", 96)})
			if err != nil || result.Record.ProviderID != fixture.route.ProviderID || result.Record.CustodyReference != routeCustody(fixture.route) ||
				fixture.authentications != 1 || result.Record.Roles[0] != fixture.roles[0] {
				t.Fatalf("result=%+v auth=%d error=%v", result, fixture.authentications, err)
			}
			if password.Use(func([]byte) error { return nil }) == nil {
				t.Fatal("password survived authentication")
			}
			record, principal, err := runtime.AuthenticateSession(t.Context(), result.Session)
			if err != nil || record.Subject != principal.Subject || principal.Roles[0] != fixture.roles[0] {
				t.Fatalf("record=%+v principal=%+v error=%v", record, principal, err)
			}
			fixture.denySession = true
			if _, _, err := runtime.AuthenticateSession(t.Context(), result.Session); !errors.Is(err, webaccess.ErrUnauthenticated) {
				t.Fatalf("removed authority error=%v", err)
			}
			key, _ := webaccess.DigestOpaque(result.Session, webaccess.PurposeSession)
			revoked, _ := fixture.Load(t.Context(), fixture.route.OrganizationID, key)
			if revoked.State != webaccess.SessionRevoked {
				t.Fatal("authority loss did not revoke the session")
			}
		})
	}
}

func TestRuntimeClosesRouteDescriptorCredentialAndRoleSubstitution(t *testing.T) {
	for _, test := range []struct {
		name  string
		alter func(*runtimeFixture)
	}{
		{"managed local fallback", func(fixture *runtimeFixture) {
			fixture.route.Source, fixture.route.ProviderID, fixture.route.IdentityProfile = providermanagement.RouteInstalledBaseline,
				providermanagement.InstalledManagedLocalProviderID, identityprofile.IdentityLocalManaged
			fixture.route.BindingVersion, fixture.route.Configuration, fixture.route.ConfigurationDigest = 0, nil, ""
		}},
		{"descriptor", func(fixture *runtimeFixture) { fixture.wrongDescriptor = true }},
		{"credential", func(fixture *runtimeFixture) { fixture.denyCredential = true }},
		{"public admin role", func(fixture *runtimeFixture) {
			fixture.roles = []webaccess.Role{webaccess.RoleOrganizationAdministrator}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, runtime := newRuntimeFixture(t, identityprofile.PlaneUser)
			test.alter(fixture)
			password, _ := directory.NewPassword([]byte("one-time-directory-password"))
			if _, err := runtime.Authenticate(t.Context(), LoginRequest{SchemaVersion: SchemaVersion, RequestID: "directory-login",
				ExpectedRoute: fixture.route.DefensiveCopy(), Login: "alice", Password: password, SourceDigest: strings.Repeat("b", 96)}); err == nil {
				t.Fatal("unsafe login accepted")
			}
		})
	}
}

func TestRuntimeRejectsChangedProviderRouteAndLogsOutExactly(t *testing.T) {
	fixture, runtime := newRuntimeFixture(t, identityprofile.PlaneUser)
	password, _ := directory.NewPassword([]byte("one-time-directory-password"))
	result, err := runtime.Authenticate(t.Context(), LoginRequest{SchemaVersion: SchemaVersion, RequestID: "directory-login",
		ExpectedRoute: fixture.route.DefensiveCopy(), Login: "alice", Password: password, SourceDigest: strings.Repeat("c", 96)})
	if err != nil {
		t.Fatal(err)
	}
	fixture.route.ProviderVersion++
	if _, _, err := runtime.AuthenticateSession(t.Context(), result.Session); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("changed route error=%v", err)
	}
	fixture, runtime = newRuntimeFixture(t, identityprofile.PlaneUser)
	password, _ = directory.NewPassword([]byte("one-time-directory-password"))
	result, _ = runtime.Authenticate(t.Context(), LoginRequest{SchemaVersion: SchemaVersion, RequestID: "directory-login-2",
		ExpectedRoute: fixture.route.DefensiveCopy(), Login: "alice", Password: password, SourceDigest: strings.Repeat("d", 96)})
	if err := runtime.Logout(t.Context(), result.Session); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Logout(t.Context(), result.Session); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("logout replay error=%v", err)
	}
}

func TestRuntimeDoesNotRevokeAnotherProviderSession(t *testing.T) {
	fixture, runtime := newRuntimeFixture(t, identityprofile.PlaneUser)
	password, _ := directory.NewPassword([]byte("one-time-directory-password"))
	result, err := runtime.Authenticate(t.Context(), LoginRequest{SchemaVersion: SchemaVersion, RequestID: "directory-login",
		ExpectedRoute: fixture.route.DefensiveCopy(), Login: "alice", Password: password, SourceDigest: strings.Repeat("e", 96)})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := webaccess.DigestOpaque(result.Session, webaccess.PurposeSession)
	fixture.mu.Lock()
	record := fixture.sessions[key.Value]
	record.ProviderID = providermanagement.InstalledManagedLocalProviderID
	record.CustodyReference = webaccess.CustodyReference{Adapter: "local-managed", Value: "production-local-account:other", Version: 1}
	fixture.sessions[key.Value] = record
	fixture.mu.Unlock()
	if _, _, err := runtime.AuthenticateSession(t.Context(), result.Session); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("other-provider session error=%v", err)
	}
	retained, _ := fixture.Load(t.Context(), fixture.route.OrganizationID, key)
	if retained.State != webaccess.SessionActive {
		t.Fatal("directory runtime revoked another provider's session")
	}
}

func TestRuntimeRejectsRouteChangeAfterCredentialFormIssueBeforeAuthentication(t *testing.T) {
	fixture, runtime := newRuntimeFixture(t, identityprofile.PlaneUser)
	expected := fixture.route.DefensiveCopy()
	fixture.route.ProviderVersion++
	password, _ := directory.NewPassword([]byte("one-time-directory-password"))
	if _, err := runtime.Authenticate(t.Context(), LoginRequest{SchemaVersion: SchemaVersion, RequestID: "directory-login",
		ExpectedRoute: expected, Login: "alice", Password: password, SourceDigest: strings.Repeat("1", 96)}); err == nil {
		t.Fatal("changed route accepted")
	}
	if fixture.authentications != 0 {
		t.Fatal("changed route reached LDAP")
	}
}
