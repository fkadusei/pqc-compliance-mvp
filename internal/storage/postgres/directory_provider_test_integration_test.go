//go:build postgres_integration

package postgres

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/directorylogin"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type directoryRuntimeCapabilityFixture struct {
	sourceID string
	calls    int
}

func (fixture *directoryRuntimeCapabilityFixture) ResolveProviderRuntime(_ context.Context,
	candidate providermanagement.Candidate, at time.Time) (providermanagement.RuntimeCapability, error) {
	fixture.calls++
	return providermanagement.RuntimeCapability{SchemaVersion: providermanagement.RuntimeCapabilitySchemaVersion,
		SourceID: fixture.sourceID, OrganizationID: candidate.OrganizationID, ProviderID: candidate.ProviderID,
		ProviderVersion: candidate.Version, ConfigurationDigest: candidate.ConfigurationDigest, Plane: candidate.Plane,
		IdentityProfile: candidate.Configuration.IdentityProfile, RuntimeProfile: providermanagement.DirectoryRuntimeProfile,
		ObservedAt: at, ExpiresAt: at.Add(time.Minute)}, nil
}

func TestPostgresDirectoryProviderTestProofLifecycle(t *testing.T) {
	adminDSN, appDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	var claimInsert, completionInsert bool
	if err := admin.QueryRowContext(ctx, `SELECT has_column_privilege('pqcscan_app','web_directory_provider_test_attempts','claimed_at','INSERT'),
	has_column_privilege('pqcscan_app','web_directory_provider_test_attempts','completed_at','INSERT')`).Scan(&claimInsert, &completionInsert); err != nil || !claimInsert || completionInsert {
		t.Fatalf("directory attempt column privileges claim=%t completion=%t error=%v", claimInsert, completionInsert, err)
	}
	app := openIntegrationDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := New(app)
	org, _ := randomID("directory-browser-")
	defer cleanupIntegrationOrganization(t, admin, org)
	if err := store.UpsertOrganization(ctx, Organization{ID: org, Name: "Directory browser test"}); err != nil {
		t.Fatal(err)
	}
	localProvider, _ := managedUserTestProvider(t, store)
	base := time.Now().UTC().Truncate(time.Second)
	actor, password := activateManagedUserAdministratorFoundation(t, ctx, store, localProvider, org, base)
	defer password.Destroy()
	at := base.Add(10 * time.Second)
	governance := &browserGovernanceFixture{true, true, true, func() time.Time { return at }}
	verifiedGovernance, err := providermanagement.NewBrowserGovernance(governance, governance, governance, governance)
	if err != nil {
		t.Fatal(err)
	}
	workflow, err := NewProviderBrowserStore(store, &postgresProviderTester{}, verifiedGovernance, org)
	if err != nil {
		t.Fatal(err)
	}
	session, sessionKey, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, csrfKey, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	sessionPolicy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: time.Hour}
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionKey, CSRF: csrfKey,
		OrganizationID: org, Subject: actor.ApplicationSubject, ProviderID: localmanaged.AdapterName,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Strength: webaccess.StrengthAAL1,
		State: webaccess.SessionActive, CustodyReference: webaccess.CustodyReference{Adapter: "development-memory", Value: "memory://directory-browser", Version: 1},
		AuthenticatedAt: at, IssuedAt: at, LastSeenAt: at, IdleExpiresAt: at.Add(sessionPolicy.IdleTTL),
		AbsoluteExpiresAt: at.Add(sessionPolicy.AbsoluteTTL), RevocationVersion: actor.RevocationVersion, Version: 1}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "directory-browser-session", Record: record}, sessionPolicy); err != nil {
		t.Fatal(err)
	}
	configuration := providermanagement.Configuration{IdentityProfile: identityprofile.IdentityLDAP, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, ExternalGroupID: "550e8400-e29b-41d4-a716-446655440000",
		PublicTrustReference: "trust:directory-browser:v1", CredentialReference: "custody:directory-browser:v1",
		Directory: &providermanagement.DirectoryConfiguration{SchemaVersion: directory.SchemaVersion,
			Endpoint: "ldaps://ldap.example.test:636", Transport: directory.TransportLDAPS,
			TLSProfile: directory.TLSProfileVersion, ServerName: "ldap.example.test", BaseDN: "dc=example,dc=test",
			LoginAttribute: "uid", UserObjectClass: "inetOrgPerson", StableIDAttribute: "entryUUID",
			StableIDKind: directory.StableEntryUUID, GroupStrategy: directory.GroupsLDAPEntryUUID,
			MaximumGroups: 64, OperationTimeoutSeconds: 5}}
	create := providermanagement.CreateRequest{SchemaVersion: providermanagement.SchemaVersion, RequestID: "directory-create",
		ProviderID: "directory-provider", DisplayName: "Directory Provider", Plane: identityprofile.PlaneAdministration, Configuration: configuration}
	digest, _ := providermanagement.ConfigurationDigest(configuration)
	created, err := store.CreateCandidate(ctx, providerManagementAuthority(actor, at), create, digest)
	if err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Second)
	testRequest := providermanagement.TestRequest{SchemaVersion: providermanagement.SchemaVersion, RequestID: "directory-test-request",
		TestID: "directory-test", ProviderID: create.ProviderID, ExpectedProviderVersion: created.Candidate.Version}
	body, _ := json.Marshal(testRequest)
	command, _ := providermanagement.ParseBrowserCommand("test", body)
	confirmation, expires, err := workflow.IssueProviderConfirmation(ctx, session, csrf, command, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := workflow.ExecuteProviderConfirmation(ctx, session, csrf, confirmation, command, at); err == nil {
		t.Fatal("generic provider-test execution bypassed the LDAP credential ceremony")
	}
	claimed, claimExpiry, err := workflow.ClaimDirectoryProviderTest(ctx, session, csrf, confirmation, command, at)
	if err != nil || claimed.ProviderID != create.ProviderID || claimExpiry != expires {
		t.Fatalf("claim=%+v expiry=%v error=%v", claimed, claimExpiry, err)
	}
	if _, _, err := workflow.ClaimDirectoryProviderTest(ctx, session, csrf, confirmation, command, at); err == nil {
		t.Fatal("one-use directory claim replayed")
	}
	proof := providermanagement.TestProof{SchemaVersion: providermanagement.SchemaVersion, TestID: testRequest.TestID,
		OrganizationID: org, ProviderID: create.ProviderID, ProviderVersion: created.Candidate.Version,
		ConfigurationDigest: digest, Plane: identityprofile.PlaneAdministration, IdentityProfile: identityprofile.IdentityLDAP,
		Subject: "11111111-1111-1111-1111-111111111111", ExternalGroupID: configuration.ExternalGroupID,
		AMR: []string{"pwd"}, DirectoryStableIDKind: directory.StableEntryUUID, DirectoryGroupIDKind: directory.StableEntryUUID,
		Strength: webaccess.StrengthAAL1, AuthenticatedAt: at, TestedAt: at, ExpiresAt: at.Add(providermanagement.MaximumTestProofAge)}
	result, err := workflow.CompleteDirectoryProviderTest(ctx, session, csrf, confirmation, command, proof, at)
	if err != nil || result.Candidate.State != providermanagement.StateTested || result.Candidate.LatestTestID != testRequest.TestID {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	at = at.Add(time.Second)
	replayed, err := workflow.CompleteDirectoryProviderTest(ctx, session, csrf, confirmation, command, proof, at)
	if err != nil || !replayed.Replayed || replayed.Candidate.Version != result.Candidate.Version {
		t.Fatalf("exact committed-result replay=%+v error=%v", replayed, err)
	}
	if _, err := store.EnableCandidate(ctx, providerManagementAuthority(actor, at.Add(time.Second)), providermanagement.EnableRequest{
		SchemaVersion: providermanagement.SchemaVersion, RequestID: "directory-enable-denied", ProviderID: create.ProviderID,
		ExpectedProviderVersion: result.Candidate.Version, TestID: testRequest.TestID,
		ExpectedCurrentProviderID: localmanaged.AdapterName, ExpectedCurrentProviderVersion: 1}); err == nil {
		t.Fatal("LDAP candidate activated before a qualified login/session route existed")
	}
	capability := &directoryRuntimeCapabilityFixture{sourceID: "local-directory-runtime"}
	capableStore, err := NewWithProviderRuntimeCapabilities(app, capability)
	if err != nil {
		t.Fatal(err)
	}
	at = at.Add(2 * time.Second)
	enabled, err := capableStore.EnableCandidate(ctx, providerManagementAuthority(actor, at), providermanagement.EnableRequest{
		SchemaVersion: providermanagement.SchemaVersion, RequestID: "directory-enable-capable", ProviderID: create.ProviderID,
		ExpectedProviderVersion: result.Candidate.Version, TestID: testRequest.TestID,
		ExpectedCurrentProviderID: localmanaged.AdapterName, ExpectedCurrentProviderVersion: 1})
	if err != nil || enabled.Candidate.State != providermanagement.StateActive || capability.calls != 1 {
		t.Fatalf("enabled=%+v capability_calls=%d error=%v", enabled, capability.calls, err)
	}
	var auditSource, auditProfile string
	if err := admin.QueryRowContext(ctx, `SELECT details->>'runtime_capability_source',details->>'runtime_profile'
	FROM audit_events WHERE organization_id=$1 AND action='identity_provider.enabled' AND object_id=$2
	ORDER BY sequence DESC LIMIT 1`, org, create.ProviderID).Scan(&auditSource, &auditProfile); err != nil ||
		auditSource != capability.sourceID || auditProfile != providermanagement.DirectoryRuntimeProfile {
		t.Fatalf("runtime capability audit source=%q profile=%q error=%v", auditSource, auditProfile, err)
	}
	route, err := capableStore.ResolveActiveProviderRoute(ctx, org, identityprofile.PlaneAdministration)
	if err != nil || route.ProviderID != create.ProviderID || route.IdentityProfile != identityprofile.IdentityLDAP || route.ProviderVersion != enabled.Candidate.Version {
		t.Fatalf("route=%+v error=%v", route, err)
	}
	routeResolver, err := providermanagement.NewRouteResolver(capableStore)
	if err != nil {
		t.Fatal(err)
	}
	providerConfiguration, _ := providermanagement.DirectoryProviderConfigurationForRoute(route)
	loginFixture := &postgresDirectoryLoginFixture{route: route, configuration: providerConfiguration, now: at,
		principal: webaccess.GovernedPrincipal{OrganizationID: org, Subject: "11111111-1111-1111-1111-111111111111",
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}}
	loginRuntime, err := directorylogin.New(org, identityprofile.PlaneAdministration, routeResolver, loginFixture,
		loginFixture, capableStore, sessionPolicy, func() time.Time { return loginFixture.now })
	if err != nil {
		t.Fatal(err)
	}
	loginPassword, _ := directory.NewPassword([]byte("postgres-directory-password"))
	loginResult, err := loginRuntime.Authenticate(ctx, directorylogin.LoginRequest{SchemaVersion: directorylogin.SchemaVersion,
		RequestID: "directory-active-route-login", ExpectedRoute: route.DefensiveCopy(), Login: "alice",
		Password: loginPassword, SourceDigest: strings.Repeat("f", 96)})
	if err != nil {
		t.Fatal(err)
	}
	if _, principal, err := loginRuntime.AuthenticateSession(ctx, loginResult.Session); err != nil ||
		principal.Roles[0] != webaccess.RoleOrganizationAdministrator {
		t.Fatalf("active-route principal=%+v error=%v", principal, err)
	}
	var proofRows, attemptRows int
	if err := admin.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM web_identity_provider_tests WHERE organization_id=$1 AND identity_profile='ldap_v1'),
	(SELECT count(*) FROM web_directory_provider_test_attempts WHERE organization_id=$1 AND completed_at IS NOT NULL)`, org).Scan(&proofRows, &attemptRows); err != nil || proofRows != 1 || attemptRows != 1 {
		t.Fatalf("proofs=%d attempts=%d error=%v", proofRows, attemptRows, err)
	}
	var persisted string
	if err := admin.QueryRowContext(ctx, `SELECT row_to_json(value)::text FROM (
	SELECT p.*,a.* FROM web_identity_provider_tests p JOIN web_directory_provider_test_attempts a USING(organization_id,test_id)
	WHERE p.organization_id=$1 AND p.test_id=$2) value`, org, testRequest.TestID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"alice", "credential-canary", session.Reveal(), csrf.Reveal(), confirmation.Reveal()} {
		if strings.Contains(persisted, forbidden) {
			t.Fatalf("forbidden authentication material persisted: %q", forbidden)
		}
	}
	var visible int
	if err := app.QueryRowContext(ctx, `SELECT count(*) FROM web_directory_provider_test_attempts`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("attempt RLS visible=%d error=%v", visible, err)
	}
}
