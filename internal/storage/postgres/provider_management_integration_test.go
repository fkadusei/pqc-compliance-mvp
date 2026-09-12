//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	directoryidentity "github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresIdentityProviderManagementPersistence(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	adminDB := openIntegrationDB(t, ctx, adminDSN)
	defer adminDB.Close()
	if err := ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openIntegrationDB(t, ctx, appDSN)
	defer appDB.Close()
	runtimeCapabilities := &providerRuntimeCapabilityFixture{sourceID: "evaluation-management-runtime"}
	store, err := NewWithProviderRuntimeCapabilities(appDB, runtimeCapabilities)
	if err != nil {
		t.Fatal(err)
	}
	organizationID, _ := randomID("provider-management-")
	otherOrganizationID, _ := randomID("provider-management-other-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	defer cleanupIntegrationOrganization(t, adminDB, otherOrganizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Provider management"}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertOrganization(ctx, Organization{ID: otherOrganizationID, Name: "Other provider management"}); err != nil {
		t.Fatal(err)
	}
	provider, _ := managedUserTestProvider(t, store)
	now := time.Now().UTC().Truncate(time.Second)
	administrator, password := activateManagedUserAdministratorFoundation(t, ctx, store, provider, organizationID, now)
	defer password.Destroy()
	authority := providerManagementAuthority(administrator, now.Add(10*time.Second))
	tester := &postgresProviderTester{testedAt: authority.RequestedAt}
	service, err := providermanagement.NewService(store, tester)
	if err != nil {
		t.Fatal(err)
	}
	routeResolver, err := providermanagement.NewRouteResolver(store)
	if err != nil {
		t.Fatal(err)
	}
	baselineRoute, err := routeResolver.Resolve(ctx, organizationID, identityprofile.PlaneAdministration)
	if err != nil || baselineRoute.Source != providermanagement.RouteInstalledBaseline || baselineRoute.ProviderID != localmanaged.AdapterName {
		t.Fatalf("baseline route=%+v error=%v", baselineRoute, err)
	}
	bindingReader, err := providermanagement.NewBindingStateService(store)
	if err != nil {
		t.Fatal(err)
	}
	baselineBinding, err := bindingReader.Read(ctx, authority, identityprofile.PlaneAdministration)
	if err != nil || baselineBinding.BindingVersion != 0 || baselineBinding.Current.ProviderID != localmanaged.AdapterName ||
		baselineBinding.Current.ProviderVersion != baselineRoute.ProviderVersion || baselineBinding.Rollback != nil {
		t.Fatalf("baseline binding=%+v error=%v", baselineBinding, err)
	}

	create := providerManagementCreateRequest("corporate-oidc", "create-corporate-oidc")
	configurationDigest, digestErr := providermanagement.ConfigurationDigest(create.Configuration)
	if digestErr != nil {
		t.Fatal(digestErr)
	}
	created, err := store.CreateCandidate(ctx, authority, create, configurationDigest)
	if err != nil || created.Replayed || created.Candidate.State != providermanagement.StateDraft {
		t.Fatalf("created=%+v error=%v", created, err)
	}
	runtimeStatus, err := store.ReadProviderRuntimeStatus(ctx, authority, created.Candidate, authority.RequestedAt)
	if err != nil || runtimeStatus.Availability != providermanagement.RuntimeAvailable ||
		providermanagement.ValidateRuntimeCapabilityStatusForCandidate(runtimeStatus, created.Candidate, authority.RequestedAt) != nil {
		t.Fatalf("runtime status=%+v error=%v", runtimeStatus, err)
	}
	withoutRuntime, _ := New(appDB)
	unavailableStatus, err := withoutRuntime.ReadProviderRuntimeStatus(ctx, authority, created.Candidate, authority.RequestedAt)
	if err != nil || unavailableStatus.Availability != providermanagement.RuntimeUnavailable ||
		unavailableStatus.ObservedAt != nil || unavailableStatus.ValidUntil != nil {
		t.Fatalf("unavailable runtime status=%+v error=%v", unavailableStatus, err)
	}
	substitutedCandidate := created.Candidate
	substitutedCandidate.Version++
	if _, err := store.ReadProviderRuntimeStatus(ctx, authority, substitutedCandidate, authority.RequestedAt); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("substituted runtime status candidate error=%v", err)
	}
	replayAuthority := providerManagementAuthority(administrator, authority.RequestedAt.Add(time.Second))
	replay, err := service.Create(ctx, replayAuthority, create)
	if err != nil || !replay.Replayed || replay.Candidate.ProviderID != created.Candidate.ProviderID ||
		replay.Candidate.ConfigurationDigest != created.Candidate.ConfigurationDigest || replay.Candidate.Version != created.Candidate.Version {
		t.Fatalf("create replay=%+v error=%v", replay, err)
	}
	changed := create
	changed.DisplayName = "Changed display"
	if _, err := service.Create(ctx, authority, changed); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("changed create replay error=%v", err)
	}
	listed, err := service.List(ctx, authority, identityprofile.PlaneAdministration)
	if err != nil || len(listed) != 1 || listed[0].ProviderID != create.ProviderID {
		t.Fatalf("listed=%+v error=%v", listed, err)
	}
	ldapCreate := providerManagementLDAPCreateRequest("corporate-ldap", "create-corporate-ldap")
	ldapCreated, err := service.Create(ctx, replayAuthority, ldapCreate)
	if err != nil || ldapCreated.Replayed || ldapCreated.Candidate.State != providermanagement.StateDraft ||
		ldapCreated.Candidate.Configuration.Directory == nil {
		t.Fatalf("LDAP created=%+v error=%v", ldapCreated, err)
	}
	ldapListed, err := service.List(ctx, replayAuthority, identityprofile.PlaneUser)
	if err != nil || len(ldapListed) != 1 || ldapListed[0].ProviderID != ldapCreate.ProviderID ||
		ldapListed[0].Configuration.Directory == nil || ldapListed[0].Configuration.Directory.Endpoint != "ldaps://ldap.example.test:636" {
		t.Fatalf("LDAP listed=%+v error=%v", ldapListed, err)
	}
	badAD := ldapCreate
	badAD.RequestID, badAD.ProviderID = "create-unavailable-ad", "corporate-ad"
	badAD.Configuration.IdentityProfile = identityprofile.IdentityActiveDirectory
	if _, err := service.Create(ctx, replayAuthority, badAD); !errors.Is(err, providermanagement.ErrInvalidContract) {
		t.Fatalf("unavailable AD candidate error=%v", err)
	}

	testRequest := providermanagement.TestRequest{SchemaVersion: providermanagement.SchemaVersion,
		RequestID: "test-corporate-oidc", TestID: "test-corporate-oidc-001", ProviderID: create.ProviderID,
		ExpectedProviderVersion: 1}
	testAuthority := providerManagementAuthority(administrator, authority.RequestedAt.Add(5*time.Second))
	tester.testedAt = testAuthority.RequestedAt
	tested, err := service.Test(ctx, testAuthority, testRequest)
	if err != nil || tested.Candidate.State != providermanagement.StateTested || tested.Candidate.Version != 2 || tester.calls != 1 {
		t.Fatalf("tested=%+v calls=%d error=%v", tested, tester.calls, err)
	}
	testReplayAuthority := providerManagementAuthority(administrator, testAuthority.RequestedAt.Add(time.Second))
	testReplay, err := service.Test(ctx, testReplayAuthority, testRequest)
	if err != nil || !testReplay.Replayed || tester.calls != 1 || testReplay.Candidate.ProviderID != tested.Candidate.ProviderID ||
		testReplay.Candidate.ConfigurationDigest != tested.Candidate.ConfigurationDigest || testReplay.Candidate.Version != tested.Candidate.Version {
		t.Fatalf("test replay=%+v calls=%d error=%v", testReplay, tester.calls, err)
	}
	changedTest := testRequest
	changedTest.TestID = "changed-test-id"
	if _, err := service.Test(ctx, authority, changedTest); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("changed test replay error=%v", err)
	}

	policyTime := testAuthority.RequestedAt.Add(time.Minute)
	policyAuthority := providerManagementAuthority(administrator, policyTime)
	policyDigest, _ := contentdigest.Compute([]byte("provider-policy-v1"), contentdigest.SHA3_384)
	evidence := providermanagement.PolicyEvidence{SchemaVersion: providermanagement.SchemaVersion,
		EvidenceID: "policy-evidence-001", OrganizationID: organizationID, ProviderID: create.ProviderID,
		ProviderVersion: tested.Candidate.Version, TestID: testRequest.TestID, Plane: identityprofile.PlaneAdministration,
		PolicyID: "identity-provider-change", PolicyVersion: 1, PolicyDigest: policyDigest,
		Requirements: []providermanagement.PolicyRequirement{providermanagement.RequirementFreshAssurance},
		EvidenceRefs: []string{"assurance:provider-test:001"}, EvaluatedAt: policyTime, ExpiresAt: policyTime.Add(time.Hour)}
	recorded, err := store.RecordPolicyEvidence(ctx, policyAuthority, evidence)
	if err != nil || recorded.Replayed {
		t.Fatalf("policy evidence=%+v error=%v", recorded, err)
	}
	policyReplayAuthority := providerManagementAuthority(administrator, policyAuthority.RequestedAt.Add(time.Second))
	policyReplay, err := store.RecordPolicyEvidence(ctx, policyReplayAuthority, evidence)
	if err != nil || !policyReplay.Replayed {
		t.Fatalf("policy replay=%+v error=%v", policyReplay, err)
	}
	changedEvidence := evidence.DefensiveCopy()
	changedEvidence.EvidenceRefs[0] = "assurance:changed"
	if _, err := store.RecordPolicyEvidence(ctx, policyAuthority, changedEvidence); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("changed policy replay error=%v", err)
	}
	loadedEvidence, err := store.GetPolicyEvidence(ctx, policyAuthority, evidence.EvidenceID)
	if err != nil || loadedEvidence.EvidenceID != evidence.EvidenceID {
		t.Fatalf("loaded evidence=%+v error=%v", loadedEvidence, err)
	}
	sessionValue, sessionKey, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	_, csrf, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	sessionPolicy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
	session := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionKey, CSRF: csrf,
		OrganizationID: organizationID, Subject: administrator.ApplicationSubject, ProviderID: localmanaged.AdapterName,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Strength: webaccess.StrengthAAL1,
		State: webaccess.SessionActive, CustodyReference: webaccess.CustodyReference{Adapter: "development-memory",
			Value: "memory://provider-cutover-session", Version: 1}, AuthenticatedAt: policyTime,
		IssuedAt: policyTime, LastSeenAt: policyTime, IdleExpiresAt: policyTime.Add(sessionPolicy.IdleTTL),
		AbsoluteExpiresAt: policyTime.Add(sessionPolicy.AbsoluteTTL), RevocationVersion: administrator.RevocationVersion, Version: 1}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "provider-cutover-session", Record: session}, sessionPolicy); err != nil {
		t.Fatal(err)
	}
	if resolved, err := store.AuthorizeProviderRead(ctx, sessionValue, policyTime.Add(time.Second)); err != nil ||
		resolved.Kind != providermanagement.AuthorityManagedLocal || resolved.ActorAccountID != administrator.AccountID {
		t.Fatalf("managed browser authority=%+v error=%v", resolved, err)
	}
	enableTime := policyTime.Add(time.Minute)
	enableAuthority := providerManagementAuthority(administrator, enableTime)
	enableRequest := providermanagement.EnableRequest{SchemaVersion: providermanagement.SchemaVersion,
		RequestID: "enable-corporate-oidc", ProviderID: create.ProviderID, ExpectedProviderVersion: tested.Candidate.Version,
		TestID: testRequest.TestID, ExpectedCurrentProviderID: localmanaged.AdapterName,
		ExpectedCurrentProviderVersion: 1, PolicyEvidenceID: evidence.EvidenceID}
	unreadyStore, _ := New(appDB)
	unreadyService, _ := providermanagement.NewService(unreadyStore, tester)
	if _, err := unreadyService.Enable(ctx, enableAuthority, enableRequest); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("OIDC activated without deployment runtime capability: %v", err)
	}
	substitutedStore, _ := NewWithProviderRuntimeCapabilities(appDB, &providerRuntimeCapabilityFixture{
		sourceID: "substituted-runtime", mutate: func(capability *providermanagement.RuntimeCapability) {
			capability.ProviderID = "substituted-provider"
		}})
	substitutedService, _ := providermanagement.NewService(substitutedStore, tester)
	if _, err := substitutedService.Enable(ctx, enableAuthority, enableRequest); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("OIDC activated with substituted deployment runtime capability: %v", err)
	}
	enabled, err := service.Enable(ctx, enableAuthority, enableRequest)
	if err != nil || enabled.Candidate.State != providermanagement.StateActive || enabled.Binding == nil ||
		enabled.Binding.ProviderID != create.ProviderID || enabled.Binding.Version != 1 {
		t.Fatalf("enabled=%+v error=%v", enabled, err)
	}
	externalRoute, err := routeResolver.Resolve(ctx, organizationID, identityprofile.PlaneAdministration)
	if err != nil || externalRoute.Source != providermanagement.RouteExternalCandidate ||
		externalRoute.ProviderID != create.ProviderID || externalRoute.BindingVersion != enabled.Binding.Version {
		t.Fatalf("external route=%+v error=%v", externalRoute, err)
	}
	_, externalSessionKey, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	_, externalCSRF, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	externalSession := session.DefensiveCopy()
	externalSession.Key, externalSession.CSRF = externalSessionKey, externalCSRF
	externalSession.ProviderID, externalSession.Subject = create.ProviderID, "external-admin-subject"
	externalSession.CustodyReference.Value = "memory://external-provider-session"
	externalSession.AuthenticatedAt, externalSession.IssuedAt, externalSession.LastSeenAt = enableTime, enableTime, enableTime
	externalSession.IdleExpiresAt, externalSession.AbsoluteExpiresAt = enableTime.Add(sessionPolicy.IdleTTL), enableTime.Add(sessionPolicy.AbsoluteTTL)
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "external-provider-session", Record: externalSession}, sessionPolicy); err != nil {
		t.Fatal(err)
	}
	externalAuthority := federatedProviderAuthority(organizationID, create.ProviderID, externalSession.Subject,
		externalSessionKey, externalSession.RevocationVersion, enableTime.Add(10*time.Second))
	externalBinding, err := bindingReader.Read(ctx, externalAuthority, identityprofile.PlaneAdministration)
	if err != nil || externalBinding.Current.ProviderID != create.ProviderID ||
		externalBinding.Current.ProviderVersion != enabled.Candidate.Version ||
		externalBinding.BindingVersion != enabled.Binding.Version || externalBinding.Rollback == nil ||
		externalBinding.Rollback.ProviderID != localmanaged.AdapterName || !externalBinding.Rollback.Eligible {
		t.Fatalf("external binding=%+v error=%v", externalBinding, err)
	}
	if _, err := service.List(ctx, enableAuthority, identityprofile.PlaneAdministration); !errors.Is(err, providermanagement.ErrForbidden) {
		t.Fatalf("old local administrator retained list authority after cutover: %v", err)
	}
	if _, err := service.Create(ctx, enableAuthority, providerManagementCreateRequest("denied-local", "denied-local-create")); !errors.Is(err, providermanagement.ErrForbidden) {
		t.Fatalf("old local administrator retained create authority after cutover: %v", err)
	}
	if listed, err := service.List(ctx, externalAuthority, identityprofile.PlaneAdministration); err != nil || len(listed) != 1 {
		t.Fatalf("external administrator list=%+v error=%v", listed, err)
	}
	second := providerManagementCreateRequest("replacement-oidc", "create-replacement-oidc")
	if created, err := service.Create(ctx, externalAuthority, second); err != nil || created.Candidate.ProviderID != second.ProviderID {
		t.Fatalf("external administrator create=%+v error=%v", created, err)
	}
	wrongExternalAuthority := externalAuthority
	wrongExternalAuthority.ActorProviderID = "substituted-provider"
	if _, err := service.List(ctx, wrongExternalAuthority, identityprofile.PlaneAdministration); !errors.Is(err, providermanagement.ErrForbidden) {
		t.Fatalf("substituted external authority error=%v", err)
	}
	callsBeforeEnableReplay := runtimeCapabilities.callCount()
	if replay, err := service.Enable(ctx, providerManagementAuthority(administrator, enableTime.Add(time.Second)), enableRequest); err != nil || !replay.Replayed {
		t.Fatalf("enable replay=%+v error=%v", replay, err)
	}
	if runtimeCapabilities.callCount() != callsBeforeEnableReplay {
		t.Fatalf("exact enable replay re-resolved runtime capability: calls=%d", runtimeCapabilities.callCount())
	}
	changedEnable := enableRequest
	changedEnable.PolicyEvidenceID = ""
	if _, err := service.Enable(ctx, providerManagementAuthority(administrator, enableTime.Add(2*time.Second)), changedEnable); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("changed enable replay error=%v", err)
	}
	revokedSession, err := store.Load(ctx, organizationID, sessionKey)
	if err != nil || revokedSession.State != webaccess.SessionRevoked || revokedSession.RevocationVersion != session.RevocationVersion+1 {
		t.Fatalf("cutover session=%+v error=%v", revokedSession, err)
	}
	rollbackTime := enableTime.Add(time.Minute)
	rollbackRequest := providermanagement.RollbackRequest{SchemaVersion: providermanagement.SchemaVersion,
		RequestID: "rollback-corporate-oidc", ProviderID: create.ProviderID,
		ExpectedProviderVersion: enabled.Candidate.Version, ExpectedBindingVersion: enabled.Binding.Version,
		ExpectedPreviousProviderID:      enabled.Binding.PreviousProviderID,
		ExpectedPreviousProviderVersion: enabled.Binding.PreviousProviderVersion}
	if _, err := service.Rollback(ctx, providerManagementAuthority(administrator, rollbackTime), rollbackRequest); !errors.Is(err, providermanagement.ErrForbidden) {
		t.Fatalf("old local administrator retained rollback authority: %v", err)
	}
	expiredRollbackAuthority := externalAuthority
	expiredRollbackAuthority.RequestedAt = enabled.Binding.RollbackExpiresAt.Add(time.Second)
	if _, err := service.Rollback(ctx, expiredRollbackAuthority, rollbackRequest); !errors.Is(err, providermanagement.ErrForbidden) {
		t.Fatalf("expired rollback error=%v", err)
	}
	rollbackAuthority := externalAuthority
	rollbackAuthority.RequestedAt = rollbackTime
	rolledBack, err := service.Rollback(ctx, rollbackAuthority, rollbackRequest)
	if err != nil || rolledBack.Candidate.State != providermanagement.StateDisabled || rolledBack.Binding == nil ||
		rolledBack.Binding.ProviderID != localmanaged.AdapterName || rolledBack.Binding.Version != 2 {
		t.Fatalf("rolled back=%+v error=%v", rolledBack, err)
	}
	restoredRoute, err := routeResolver.Resolve(ctx, organizationID, identityprofile.PlaneAdministration)
	if err != nil || restoredRoute.Source != providermanagement.RouteInstalledBaseline ||
		restoredRoute.ProviderID != localmanaged.AdapterName || restoredRoute.BindingVersion != rolledBack.Binding.Version {
		t.Fatalf("restored route=%+v error=%v", restoredRoute, err)
	}
	restoredAuthority := providerManagementAuthority(administrator, rollbackTime.Add(2*time.Second))
	restoredBinding, err := bindingReader.Read(ctx, restoredAuthority, identityprofile.PlaneAdministration)
	if err != nil || restoredBinding.Current.ProviderID != localmanaged.AdapterName ||
		restoredBinding.BindingVersion != rolledBack.Binding.Version || restoredBinding.Rollback == nil ||
		restoredBinding.Rollback.ProviderID != create.ProviderID || !restoredBinding.Rollback.Eligible {
		t.Fatalf("restored binding=%+v error=%v", restoredBinding, err)
	}
	rollbackAuthority.RequestedAt = rollbackTime.Add(time.Second)
	if replay, err := service.Rollback(ctx, rollbackAuthority, rollbackRequest); err != nil || !replay.Replayed {
		t.Fatalf("rollback replay=%+v error=%v", replay, err)
	}
	changedRollback := rollbackRequest
	changedRollback.ExpectedPreviousProviderVersion++
	if _, err := service.Rollback(ctx, rollbackAuthority, changedRollback); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("changed rollback replay error=%v", err)
	}
	// Simulate a corrupt binding as the database administrator, then restore it.
	// The application must not silently route to a different local version.
	if _, err := adminDB.ExecContext(ctx, `UPDATE web_identity_provider_bindings SET provider_version=999
		WHERE organization_id=$1 AND access_plane='ADMINISTRATION'`, organizationID); err != nil {
		t.Fatal(err)
	}
	if route, err := store.ResolveActiveProviderRoute(ctx, organizationID, identityprofile.PlaneAdministration); !errors.Is(err, providermanagement.ErrConflict) || route.ProviderID != "" {
		t.Fatalf("mismatched installed version returned route=%+v error=%v", route, err)
	}
	if state, err := bindingReader.Read(ctx, restoredAuthority, identityprofile.PlaneAdministration); !errors.Is(err, providermanagement.ErrConflict) || state.Current.ProviderID != "" {
		t.Fatalf("mismatched installed version returned binding=%+v error=%v", state, err)
	}
	if _, err := adminDB.ExecContext(ctx, `UPDATE web_identity_provider_bindings SET provider_version=$2
		WHERE organization_id=$1 AND access_plane='ADMINISTRATION'`, organizationID, rolledBack.Binding.ProviderVersion); err != nil {
		t.Fatal(err)
	}
	expiredStateAuthority := providerManagementAuthority(administrator, rolledBack.Binding.RollbackExpiresAt.Add(time.Second))
	expiredState, err := bindingReader.Read(ctx, expiredStateAuthority, identityprofile.PlaneAdministration)
	if err != nil || expiredState.Rollback == nil || expiredState.Rollback.Eligible {
		t.Fatalf("expired binding=%+v error=%v", expiredState, err)
	}

	wrongTenant := policyAuthority
	wrongTenant.Principal.OrganizationID = otherOrganizationID
	if _, err := service.List(ctx, wrongTenant, identityprofile.PlaneAdministration); !errors.Is(err, providermanagement.ErrForbidden) {
		t.Fatalf("cross-tenant list error=%v", err)
	}
	var visible int
	if err := appDB.QueryRowContext(ctx, `SELECT count(*) FROM web_identity_provider_candidates`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("provider candidates visible without tenant=%d error=%v", visible, err)
	}
	assertProviderApplicationMutationDenied(t, ctx, appDB, organizationID, create.ProviderID, testRequest.TestID)
	assertPartialProviderTestCannotCommit(t, ctx, appDB, organizationID, create.ProviderID, policyTime.Add(time.Minute))

	testConcurrentProviderCreate(t, ctx, service, authority)
	assertProviderPersistenceContainsNoSecretColumns(t, ctx, adminDB, organizationID)
	var runtimeSource, runtimeProfile string
	if err := adminDB.QueryRowContext(ctx, `SELECT details->>'runtime_capability_source',details->>'runtime_profile'
		FROM audit_events WHERE organization_id=$1 AND action='identity_provider.enabled' AND object_id=$2
		ORDER BY sequence DESC LIMIT 1`, organizationID, create.ProviderID).Scan(&runtimeSource, &runtimeProfile); err != nil ||
		runtimeSource != runtimeCapabilities.sourceID || runtimeProfile != providermanagement.OIDCRuntimeProfile {
		t.Fatalf("OIDC runtime audit source=%q profile=%q error=%v", runtimeSource, runtimeProfile, err)
	}
}

func TestPostgresIdentityProviderExternalMigration(t *testing.T) {
	adminDSN, appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN")), strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	adminDB := openIntegrationDB(t, ctx, adminDSN)
	defer adminDB.Close()
	if err := ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openIntegrationDB(t, ctx, appDSN)
	defer appDB.Close()
	runtimeCapabilities := &providerRuntimeCapabilityFixture{sourceID: "evaluation-migration-runtime"}
	store, _ := NewWithProviderRuntimeCapabilities(appDB, runtimeCapabilities)
	organizationID, _ := randomID("provider-migration-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "External provider migration"}); err != nil {
		t.Fatal(err)
	}
	provider, _ := managedUserTestProvider(t, store)
	now := time.Now().UTC().Truncate(time.Second)
	administrator, password := activateManagedUserAdministratorFoundation(t, ctx, store, provider, organizationID, now)
	defer password.Destroy()
	tester := &postgresProviderTester{}
	service, _ := providermanagement.NewService(store, tester)
	resolver, _ := providermanagement.NewRouteResolver(store)
	localAuthority := providerManagementAuthority(administrator, now.Add(10*time.Second))

	firstRequest := providerManagementCreateRequest("external-a", "create-external-a")
	first, err := service.Create(ctx, localAuthority, firstRequest)
	if err != nil {
		t.Fatal(err)
	}
	firstTestAuthority := providerManagementAuthority(administrator, now.Add(20*time.Second))
	tester.testedAt = firstTestAuthority.RequestedAt
	firstTest := providermanagement.TestRequest{SchemaVersion: providermanagement.SchemaVersion, RequestID: "test-external-a", TestID: "test-external-a", ProviderID: first.Candidate.ProviderID, ExpectedProviderVersion: 1}
	firstTested, err := service.Test(ctx, firstTestAuthority, firstTest)
	if err != nil {
		t.Fatal(err)
	}
	firstEnableTime := now.Add(30 * time.Second)
	firstEnabled, err := service.Enable(ctx, providerManagementAuthority(administrator, firstEnableTime), providermanagement.EnableRequest{
		SchemaVersion: providermanagement.SchemaVersion, RequestID: "enable-external-a", ProviderID: first.Candidate.ProviderID,
		ExpectedProviderVersion: firstTested.Candidate.Version, TestID: firstTest.TestID,
		ExpectedCurrentProviderID: localmanaged.AdapterName, ExpectedCurrentProviderVersion: 1})
	if err != nil || firstEnabled.Binding == nil {
		t.Fatalf("enable first=%+v error=%v", firstEnabled, err)
	}

	policy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
	firstSession, firstKey, firstOpaque := createExternalAdministratorSession(t, ctx, store, organizationID, first.Candidate.ProviderID,
		"external-a-admin", firstEnableTime, policy)
	if resolved, err := store.AuthorizeProviderRead(ctx, firstOpaque, now.Add(35*time.Second)); err != nil ||
		resolved.Kind != providermanagement.AuthorityFederatedSession || resolved.ActorProviderID != first.Candidate.ProviderID {
		t.Fatalf("federated browser authority=%+v error=%v", resolved, err)
	}
	firstAuthority := federatedProviderAuthority(organizationID, first.Candidate.ProviderID, firstSession.Subject, firstKey, 1, now.Add(40*time.Second))
	secondRequest := providerManagementCreateRequest("external-b", "create-external-b")
	secondRequest.Configuration.IdentityProfile = identityprofile.IdentitySAMLBrokered
	second, err := service.Create(ctx, firstAuthority, secondRequest)
	if err != nil {
		t.Fatal(err)
	}
	secondTestAuthority := firstAuthority
	secondTestAuthority.RequestedAt = now.Add(50 * time.Second)
	tester.testedAt = secondTestAuthority.RequestedAt
	secondTest := providermanagement.TestRequest{SchemaVersion: providermanagement.SchemaVersion, RequestID: "test-external-b", TestID: "test-external-b", ProviderID: second.Candidate.ProviderID, ExpectedProviderVersion: 1}
	secondTested, err := service.Test(ctx, secondTestAuthority, secondTest)
	if err != nil {
		t.Fatal(err)
	}
	migrateTime := now.Add(time.Minute)
	migrateAuthority := firstAuthority
	migrateAuthority.RequestedAt = migrateTime
	migrateRequest := providermanagement.EnableRequest{SchemaVersion: providermanagement.SchemaVersion, RequestID: "migrate-a-to-b",
		ProviderID: second.Candidate.ProviderID, ExpectedProviderVersion: secondTested.Candidate.Version, TestID: secondTest.TestID,
		ExpectedCurrentProviderID: first.Candidate.ProviderID, ExpectedCurrentProviderVersion: firstEnabled.Candidate.Version}
	migrated, err := service.Enable(ctx, migrateAuthority, migrateRequest)
	if err != nil || migrated.Binding == nil || migrated.ReplacedCandidate == nil || migrated.Binding.ProviderID != second.Candidate.ProviderID ||
		migrated.Candidate.Configuration.IdentityProfile != identityprofile.IdentitySAMLBrokered ||
		migrated.ReplacedCandidate.ProviderID != first.Candidate.ProviderID || migrated.ReplacedCandidate.State != providermanagement.StateDisabled {
		t.Fatalf("migrated=%+v error=%v", migrated, err)
	}
	if old, _ := store.Load(ctx, organizationID, firstKey); old.State != webaccess.SessionRevoked {
		t.Fatalf("old external session state=%s", old.State)
	}
	if route, err := resolver.Resolve(ctx, organizationID, identityprofile.PlaneAdministration); err != nil || route.ProviderID != second.Candidate.ProviderID {
		t.Fatalf("migrated route=%+v error=%v", route, err)
	}
	if replay, err := service.Enable(ctx, migrateAuthority, migrateRequest); err != nil || !replay.Replayed {
		t.Fatalf("migration replay=%+v error=%v", replay, err)
	}
	if runtimeCapabilities.callCount() != 2 {
		t.Fatalf("exact migration replay re-resolved runtime capability: calls=%d", runtimeCapabilities.callCount())
	}
	changedMigration := migrateRequest
	changedMigration.PolicyEvidenceID = "substituted-evidence"
	if _, err := service.Enable(ctx, migrateAuthority, changedMigration); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("changed external migration replay error=%v", err)
	}

	secondSession, secondKey, _ := createExternalAdministratorSession(t, ctx, store, organizationID, second.Candidate.ProviderID,
		"external-b-admin", migrateTime, policy)
	rollbackTime := migrateTime.Add(time.Minute)
	rollbackAuthority := federatedProviderAuthority(organizationID, second.Candidate.ProviderID, secondSession.Subject, secondKey, 1, rollbackTime)
	rollbackRequest := providermanagement.RollbackRequest{SchemaVersion: providermanagement.SchemaVersion, RequestID: "rollback-b-to-a",
		ProviderID: second.Candidate.ProviderID, ExpectedProviderVersion: migrated.Candidate.Version,
		ExpectedBindingVersion: migrated.Binding.Version, ExpectedPreviousProviderID: migrated.Binding.PreviousProviderID,
		ExpectedPreviousProviderVersion: migrated.Binding.PreviousProviderVersion}
	unreadyStore, _ := New(appDB)
	unreadyService, _ := providermanagement.NewService(unreadyStore, tester)
	if _, err := unreadyService.Rollback(ctx, rollbackAuthority, rollbackRequest); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("external rollback restored an unavailable runtime: %v", err)
	}
	if route, err := resolver.Resolve(ctx, organizationID, identityprofile.PlaneAdministration); err != nil || route.ProviderID != second.Candidate.ProviderID {
		t.Fatalf("denied rollback altered route=%+v error=%v", route, err)
	}
	rolledBack, err := service.Rollback(ctx, rollbackAuthority, rollbackRequest)
	if err != nil || rolledBack.RestoredCandidate == nil || rolledBack.Binding == nil ||
		rolledBack.Binding.ProviderID != first.Candidate.ProviderID || rolledBack.RestoredCandidate.State != providermanagement.StateActive {
		t.Fatalf("external rollback=%+v error=%v", rolledBack, err)
	}
	if old, _ := store.Load(ctx, organizationID, secondKey); old.State != webaccess.SessionRevoked {
		t.Fatalf("replacement session state=%s", old.State)
	}
	if route, err := resolver.Resolve(ctx, organizationID, identityprofile.PlaneAdministration); err != nil || route.ProviderID != first.Candidate.ProviderID {
		t.Fatalf("restored external route=%+v error=%v", route, err)
	}
	if replay, err := service.Rollback(ctx, rollbackAuthority, rollbackRequest); err != nil || !replay.Replayed {
		t.Fatalf("external rollback replay=%+v error=%v", replay, err)
	}
	if runtimeCapabilities.callCount() != 3 {
		t.Fatalf("external rollback capability calls=%d want=3", runtimeCapabilities.callCount())
	}
	wantProfiles := []identityprofile.PrimaryIdentityProfile{
		identityprofile.IdentityOIDC, identityprofile.IdentitySAMLBrokered, identityprofile.IdentityOIDC,
	}
	if profiles := runtimeCapabilities.identityProfiles(); !reflect.DeepEqual(profiles, wantProfiles) {
		t.Fatalf("runtime capability profile sequence=%v want=%v", profiles, wantProfiles)
	}
	var rollbackProfile string
	if err := adminDB.QueryRowContext(ctx, `SELECT details->>'runtime_profile' FROM audit_events
		WHERE organization_id=$1 AND action='identity_provider.rolled_back' AND object_id=$2
		ORDER BY sequence DESC LIMIT 1`, organizationID, second.Candidate.ProviderID).Scan(&rollbackProfile); err != nil ||
		rollbackProfile != providermanagement.OIDCRuntimeProfile {
		t.Fatalf("external rollback runtime profile=%q error=%v", rollbackProfile, err)
	}
	changedRollback := rollbackRequest
	changedRollback.ExpectedPreviousProviderVersion++
	if _, err := service.Rollback(ctx, rollbackAuthority, changedRollback); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("changed external rollback replay error=%v", err)
	}
}

func createExternalAdministratorSession(t *testing.T, ctx context.Context, store *Store, organizationID, providerID,
	subject string, at time.Time, policy webaccess.SessionPolicy) (webaccess.SessionRecord, webaccess.CorrelationDigest, webaccess.OpaqueValue) {
	t.Helper()
	opaque, key, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	_, csrf, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: key, CSRF: csrf,
		OrganizationID: organizationID, Subject: subject, ProviderID: providerID,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Strength: webaccess.StrengthAAL1,
		State: webaccess.SessionActive, CustodyReference: webaccess.CustodyReference{Adapter: "development-memory", Value: "memory://" + providerID + "-session", Version: 1},
		AuthenticatedAt: at, IssuedAt: at, LastSeenAt: at, IdleExpiresAt: at.Add(policy.IdleTTL), AbsoluteExpiresAt: at.Add(policy.AbsoluteTTL), RevocationVersion: 1, Version: 1}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "session-" + providerID, Record: record}, policy); err != nil {
		t.Fatal(err)
	}
	return record, key, opaque
}

func assertPartialProviderTestCannotCommit(t *testing.T, ctx context.Context, appDB *sql.DB,
	organizationID, providerID string, testedAt time.Time) {
	t.Helper()
	tx, err := appDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO web_identity_provider_tests(
		organization_id,provider_id,test_id,schema_version,request_id,provider_version,configuration_digest,
		access_plane,identity_profile,issuer,immutable_subject,external_group_id,acr,amr_json,
		authentication_strength,authenticated_at,tested_at,expires_at)
		SELECT organization_id,provider_id,'orphan-test','1.0.0','orphan-test-request',version,configuration_digest,
		access_plane,identity_profile,authority_url,'orphan-subject',external_group_id,required_acr,required_amr_json,
		'AAL1',$3,$3,$4 FROM web_identity_provider_candidates WHERE organization_id=$1 AND provider_id=$2`,
		organizationID, providerID, testedAt, testedAt.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); !hasSQLState(err, "23514") {
		t.Fatalf("partial provider test commit error=%v", err)
	}
}

func assertProviderApplicationMutationDenied(t *testing.T, ctx context.Context, appDB *sql.DB,
	organizationID, providerID, testID string) {
	t.Helper()
	for name, statement := range map[string]string{
		"candidate configuration": `UPDATE web_identity_provider_candidates SET authority_url='https://attacker.example.test'
			WHERE organization_id=$1 AND provider_id=$2`,
		"test history": `UPDATE web_identity_provider_tests SET immutable_subject='substituted'
			WHERE organization_id=$1 AND provider_id=$2 AND test_id=$3`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := appDB.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
				t.Fatal(err)
			}
			var execErr error
			if name == "test history" {
				_, execErr = tx.ExecContext(ctx, statement, organizationID, providerID, testID)
			} else {
				_, execErr = tx.ExecContext(ctx, statement, organizationID, providerID)
			}
			if !hasSQLState(execErr, "42501") && !hasSQLState(execErr, "55000") {
				t.Fatalf("application mutation error=%v", execErr)
			}
		})
	}
}

func testConcurrentProviderCreate(t *testing.T, ctx context.Context, service *providermanagement.Service,
	authority providermanagement.Authority) {
	t.Helper()
	requests := []providermanagement.CreateRequest{
		providerManagementCreateRequest("concurrent-oidc", "concurrent-create-one"),
		providerManagementCreateRequest("concurrent-oidc", "concurrent-create-two"),
	}
	type outcome struct{ err error }
	outcomes := make(chan outcome, 2)
	var wait sync.WaitGroup
	for _, request := range requests {
		wait.Add(1)
		go func(value providermanagement.CreateRequest) {
			defer wait.Done()
			_, err := service.Create(ctx, authority, value)
			outcomes <- outcome{err: err}
		}(request)
	}
	wait.Wait()
	close(outcomes)
	successes, conflicts := 0, 0
	for result := range outcomes {
		switch {
		case result.err == nil:
			successes++
		case errors.Is(result.err, providermanagement.ErrConflict):
			conflicts++
		default:
			t.Fatalf("unexpected concurrent create error=%v", result.err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent creates successes=%d conflicts=%d", successes, conflicts)
	}
}

func assertProviderPersistenceContainsNoSecretColumns(t *testing.T, ctx context.Context, adminDB interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, organizationID string) {
	t.Helper()
	var columns string
	err := adminDB.QueryRowContext(ctx, `SELECT string_agg(column_name,',' ORDER BY column_name)
		FROM information_schema.columns WHERE table_schema='public' AND table_name IN (
		'web_identity_provider_candidates','web_identity_provider_tests','web_identity_provider_policy_evidence','web_identity_provider_receipts')`).Scan(&columns)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"client_secret", "password", "private_key", "access_token", "refresh_token", "id_token", "assertion"} {
		if strings.Contains(strings.ToLower(columns), forbidden) {
			t.Fatalf("provider persistence contains forbidden column %q in %s", forbidden, columns)
		}
	}
	var auditCount int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1
		AND action IN ('identity_provider.candidate_created','identity_provider.test_recorded','identity_provider.policy_evidence_recorded',
		'identity_provider.enabled','identity_provider.rolled_back')`,
		organizationID).Scan(&auditCount); err != nil || auditCount != 8 {
		t.Fatalf("provider audit count=%d error=%v", auditCount, err)
	}
}

func providerManagementAuthority(principal localmanaged.Principal, requestedAt time.Time) providermanagement.Authority {
	return providermanagement.Authority{Kind: providermanagement.AuthorityManagedLocal,
		Principal: webaccess.GovernedPrincipal{OrganizationID: principal.OrganizationID,
			Subject: principal.ApplicationSubject, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator},
			RevocationVersion: principal.RevocationVersion}, ActorAccountID: principal.AccountID,
		ExpectedCredentialVersion: principal.CredentialVersion, ExpectedLifecycleVersion: principal.LifecycleVersion,
		RequestedAt: requestedAt}
}

func federatedProviderAuthority(organizationID, providerID, subject string, session webaccess.CorrelationDigest,
	revocationVersion uint64, requestedAt time.Time) providermanagement.Authority {
	return providermanagement.Authority{Kind: providermanagement.AuthorityFederatedSession,
		Principal: webaccess.GovernedPrincipal{OrganizationID: organizationID, Subject: subject,
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: revocationVersion},
		ActorProviderID: providerID, ActorSession: session, RequestedAt: requestedAt}
}

type postgresProviderTester struct {
	testedAt time.Time
	calls    int
}

func (*postgresProviderTester) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-postgres-provider-test", Class: webaccess.ClassEvaluation}
}

func (tester *postgresProviderTester) TestProvider(_ context.Context, candidate providermanagement.Candidate,
	request providermanagement.TestRequest) (providermanagement.TestProof, error) {
	tester.calls++
	return providermanagement.TestProof{SchemaVersion: providermanagement.SchemaVersion, TestID: request.TestID,
		OrganizationID: candidate.OrganizationID, ProviderID: candidate.ProviderID, ProviderVersion: candidate.Version,
		ConfigurationDigest: candidate.ConfigurationDigest, Plane: candidate.Plane,
		IdentityProfile: candidate.Configuration.IdentityProfile, Issuer: candidate.Configuration.AuthorityURL,
		Subject: "immutable-provider-subject-001", ExternalGroupID: candidate.Configuration.ExternalGroupID,
		ACR: candidate.Configuration.RequiredACR, AMR: append([]string(nil), candidate.Configuration.RequiredAMR...),
		Strength: webaccess.StrengthAAL1, AuthenticatedAt: tester.testedAt.Add(-time.Minute),
		TestedAt: tester.testedAt, ExpiresAt: tester.testedAt.Add(10 * time.Minute)}, nil
}

func providerManagementCreateRequest(providerID, requestID string) providermanagement.CreateRequest {
	return providermanagement.CreateRequest{SchemaVersion: providermanagement.SchemaVersion, RequestID: requestID,
		ProviderID: providerID, DisplayName: "Corporate identity", Plane: identityprofile.PlaneAdministration,
		Configuration: providermanagement.Configuration{IdentityProfile: identityprofile.IdentityOIDC,
			MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline,
			AuthorityURL: "https://idp.example.test", RelyingPartyID: "pqcscan-admin",
			CallbackURL: "https://admin.pqcscan.example.test/auth/callback",
			MetadataURL: "https://idp.example.test/.well-known/openid-configuration", GroupClaim: "groups",
			ExternalGroupID: "group-security-admins", RequiredACR: "urn:pqcscan:baseline", RequiredAMR: []string{"pwd"},
			MaximumAuthAgeSecs: 300, PublicTrustReference: "trust:corporate-oidc:v1",
			CredentialReference: "custody:corporate-oidc:v1"}}
}

func providerManagementLDAPCreateRequest(providerID, requestID string) providermanagement.CreateRequest {
	return providermanagement.CreateRequest{SchemaVersion: providermanagement.SchemaVersion, RequestID: requestID,
		ProviderID: providerID, DisplayName: "Corporate LDAP", Plane: identityprofile.PlaneUser,
		Configuration: providermanagement.Configuration{IdentityProfile: identityprofile.IdentityLDAP,
			MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline,
			ExternalGroupID:      "550e8400-e29b-41d4-a716-446655440000",
			PublicTrustReference: "trust:corporate-ldap:v1", CredentialReference: "custody:corporate-ldap:v1",
			Directory: &providermanagement.DirectoryConfiguration{SchemaVersion: directoryidentity.SchemaVersion, Endpoint: "ldaps://ldap.example.test:636",
				Transport: directoryidentity.TransportLDAPS, TLSProfile: directoryidentity.TLSProfileVersion,
				ServerName: "ldap.example.test", BaseDN: "dc=example,dc=test", LoginAttribute: "uid",
				UserObjectClass: "inetOrgPerson", StableIDAttribute: "entryUUID",
				StableIDKind: directoryidentity.StableEntryUUID, GroupStrategy: directoryidentity.GroupsLDAPEntryUUID,
				MaximumGroups: 64, OperationTimeoutSeconds: 5}}}
}
