//go:build postgres_integration

package identityactivationruntime

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/capabilityhandoff"
	"github.com/example/pqcscan/internal/identityactivation"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityproof"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/recoveryruntime"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPrivateActivationRotationAndRecoveryLifecycle(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := openActivationDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := postgres.ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openActivationDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := postgres.New(app)
	organizationID := fmt.Sprintf("browser-activation-%d", time.Now().UnixNano())
	defer cleanupActivationRuntime(t, admin, organizationID)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "Private activation qualification"}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	provider := activationProvider(t, store)
	primaryPassword, _ := localmanaged.NewPassword([]byte("private activation primary password 2026"))
	defer primaryPassword.Destroy()
	recoveryPassword, _ := localmanaged.NewPassword([]byte("private activation recovery password 2026"))
	defer recoveryPassword.Destroy()
	primaryID, primarySubject := organizationID+"-primary", "employee-104982"
	recoveryID, recoverySubject := organizationID+"-recovery", "employee-205781"
	stageActivationAccount(t, ctx, provider, organizationID, primaryID, "104982", primarySubject, primaryPassword, now)
	stageActivationAccount(t, ctx, provider, organizationID, recoveryID, "205781", recoverySubject, recoveryPassword, now.Add(time.Second))

	bootstrapToken, bootstrapDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	bootstrap := identityactivation.ProvisionRequest{SchemaVersion: identityactivation.SchemaVersion,
		RequestID: "provision-private-bootstrap", OrganizationID: organizationID, BootstrapID: "private-bootstrap-v1",
		ActorID: "installer-console", Capability: bootstrapDigest, RequestedAt: now.Add(2 * time.Second),
		ExpiresAt: now.Add(30 * time.Minute)}
	if _, err := store.ProvisionProductionBootstrap(ctx, bootstrap); err != nil {
		t.Fatal(err)
	}
	if _, err := store.StageAdministratorGroup(ctx, adminauthority.StageGroupRequest{SchemaVersion: adminauthority.SchemaVersion,
		RequestID: "stage-private-administrators", OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID,
		DisplayName:           adminauthority.DefaultDisplayName,
		Source:                adminauthority.Source{Kind: adminauthority.SourceLocalMembership, ProviderID: localmanaged.AdapterName},
		InitialLocalAccountID: primaryID, InitialLocalSubject: primarySubject, ActorKind: adminauthority.ActorInstaller,
		ActorID: "installer-console", RequestedAt: now.Add(3 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyAdministratorMembership(ctx, adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion,
		RequestID: "add-private-recovery-administrator", OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID,
		AccountID: recoveryID, Subject: recoverySubject, Action: adminauthority.MembershipAdd,
		ExpectedGroupVersion: 1, ExpectedMembershipVersion: 1, ActorKind: adminauthority.ActorInstaller,
		ActorID: "installer-console", RequestedAt: now.Add(4 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	providerDigest := "sha3-384:" + strings.Repeat("b", 96)
	if _, err := store.StageIdentityConfiguration(ctx, identityproof.StageConfigurationRequest{SchemaVersion: identityproof.SchemaVersion,
		RequestID: "stage-private-identity", OrganizationID: organizationID, IdentityProfile: identityprofile.IdentityLocalManaged,
		ProviderID: localmanaged.AdapterName, ProviderConfigVersion: 1, ProviderConfigDigest: providerDigest,
		MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline, ActorID: "installer-console",
		RequestedAt: now.Add(5 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	proofService, _ := identityproof.NewService(provider, store, store, store)
	primarySource, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.150"))
	recoverySource, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.151"))
	proof, err := proofService.ProveLocalManaged(ctx, identityproof.LocalManagedRequest{SchemaVersion: identityproof.SchemaVersion,
		RequestID: "prove-private-identity", ProofSetID: "private-proof-v1", OrganizationID: organizationID,
		ProviderID: localmanaged.AdapterName, ProviderConfigVersion: 1, ProviderConfigDigest: providerDigest,
		GroupID: adminauthority.BuiltInGroupID, ExpectedGroupVersion: 2, ExpectedMembershipVersion: 2,
		AccountID: primaryID, Username: "104982", Subject: primarySubject, ExpectedCredentialVersion: 1,
		ExpectedLifecycleVersion: 1, ExpectedRevocationVersion: 1, SourceDigest: primarySource, Password: primaryPassword,
		RecoveryAccountID: recoveryID, RecoveryUsername: "205781", RecoverySubject: recoverySubject,
		ExpectedRecoveryCredentialVersion: 1, ExpectedRecoveryLifecycleVersion: 1, ExpectedRecoveryRevocationVersion: 2,
		RecoverySourceDigest: recoverySource, RecoveryPassword: recoveryPassword, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, RequestedAt: now.Add(6 * time.Second), ExpiresAt: now.Add(10 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	authority := identityactivation.PrivateBrowserAuthority{SchemaVersion: identityactivation.SchemaVersion,
		RequestID: "private-browser-activation", OrganizationID: organizationID, BootstrapID: bootstrap.BootstrapID,
		ExpectedBootstrapVersion: 1, Proof: expectationFromSet(proof.Set)}
	clock := now.Add(7 * time.Second)
	composition, err := New(ctx, Config{PrivateOrigin: "https://admin.example.test", Authority: authority, MaximumConcurrent: 2},
		Dependencies{Store: store, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	wrong, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	if response := submitRuntimeActivation(composition.Handler, wrong); response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong bootstrap status=%d", response.Code)
	}
	stale := authority
	stale.Proof.GroupVersion++
	staleComposition, err := New(ctx, Config{PrivateOrigin: "https://admin.example.test", Authority: stale, MaximumConcurrent: 1},
		Dependencies{Store: store, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	if response := submitRuntimeActivation(staleComposition.Handler, bootstrapToken); response.Code != http.StatusUnauthorized {
		t.Fatalf("stale proof status=%d", response.Code)
	}

	statuses := make(chan int, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			statuses <- submitRuntimeActivation(composition.Handler, bootstrapToken).Code
		}()
	}
	wait.Wait()
	close(statuses)
	success, denied := 0, 0
	for status := range statuses {
		switch status {
		case http.StatusNoContent:
			success++
		case http.StatusUnauthorized:
			denied++
		}
	}
	if success != 1 || denied != 1 {
		t.Fatalf("concurrent activation success=%d denied=%d", success, denied)
	}
	bootstrapToken = webaccess.OpaqueValue{}
	if _, err := New(ctx, Config{PrivateOrigin: "https://admin.example.test", Authority: authority, MaximumConcurrent: 1},
		Dependencies{Store: store, Now: func() time.Time { return clock.Add(time.Second) }}); err == nil {
		t.Fatal("restart reopened installer setup after activation")
	}
	var installerAccounts int
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM web_production_local_principals
		WHERE organization_id=$1 AND application_subject='installer-console'`, organizationID).Scan(&installerAccounts); err != nil || installerAccounts != 0 {
		t.Fatalf("installer became account count=%d error=%v", installerAccounts, err)
	}

	recoveryLogin := authenticateActivationAccount(t, ctx, provider, organizationID, "205781", recoveryPassword,
		recoverySubject, clock.Add(2*time.Second))
	authenticateActivationAccount(t, ctx, provider, organizationID, "104982", primaryPassword, primarySubject, clock.Add(2*time.Second))
	removed, err := store.ApplyAdministratorMembership(ctx, adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion,
		RequestID: "rotate-primary-out", OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID,
		AccountID: primaryID, Subject: primarySubject, Action: adminauthority.MembershipRemove,
		ExpectedGroupVersion: proof.Set.GroupVersion + 1, ExpectedMembershipVersion: proof.Set.MembershipVersion,
		ActorKind: adminauthority.ActorAdministrator, ActorID: recoverySubject, RequestedAt: clock.Add(3 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: "104982", Password: primaryPassword, SourceDigest: primarySource,
		RequestedAt: clock.Add(4 * time.Second)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("rotated administrator retained authority: %v", err)
	}
	if _, err := store.ApplyAdministratorMembership(ctx, adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion,
		RequestID: "remove-final-recovery", OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID,
		AccountID: recoveryID, Subject: recoverySubject, Action: adminauthority.MembershipRemove,
		ExpectedGroupVersion: removed.Group.Version, ExpectedMembershipVersion: removed.Group.MembershipVersion,
		ActorKind: adminauthority.ActorAdministrator, ActorID: recoverySubject, RequestedAt: clock.Add(5 * time.Second)}); !errors.Is(err, adminauthority.ErrConflict) {
		t.Fatalf("final administrator removal error=%v", err)
	}
	restored, err := store.ApplyAdministratorMembership(ctx, adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion,
		RequestID: "rotate-primary-back", OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID,
		AccountID: primaryID, Subject: primarySubject, Action: adminauthority.MembershipAdd,
		ExpectedGroupVersion: removed.Group.Version, ExpectedMembershipVersion: removed.Group.MembershipVersion,
		ActorKind: adminauthority.ActorAdministrator, ActorID: recoverySubject, RequestedAt: clock.Add(6 * time.Second)})
	if err != nil || restored.Member.State != adminauthority.MembershipActive {
		t.Fatalf("administrator restore=%+v error=%v", restored, err)
	}

	// The recovery administrator now operates independently of installer state.
	// Create a normal production session and run the already-governed private
	// recovery path for the restored primary account, including composition
	// reconstruction between begin and completion.
	recoveryActor, err := store.ResolveManagedRecoveryActor(ctx, organizationID, recoverySubject)
	if err != nil {
		t.Fatal(err)
	}
	primaryActor, err := store.ResolveManagedRecoveryActor(ctx, organizationID, primarySubject)
	if err != nil {
		t.Fatal(err)
	}
	session, sessionDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, csrfDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	sessionPolicy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
	issuedAt := clock.Add(7 * time.Second)
	sessionRecord := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionDigest, CSRF: csrfDigest,
		OrganizationID: organizationID, Subject: recoverySubject, ProviderID: localmanaged.AdapterName,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Strength: webaccess.StrengthAAL1,
		State: webaccess.SessionActive, CustodyReference: recoveryLogin.CustodyReference,
		AuthenticatedAt: recoveryLogin.AuthenticatedAt, IssuedAt: issuedAt, LastSeenAt: issuedAt,
		IdleExpiresAt: issuedAt.Add(sessionPolicy.IdleTTL), AbsoluteExpiresAt: issuedAt.Add(sessionPolicy.AbsoluteTTL),
		RevocationVersion: recoveryActor.RevocationVersion, Version: 1}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "create-post-activation-recovery-session", Record: sessionRecord}, sessionPolicy); err != nil {
		t.Fatal(err)
	}
	handoffRoot := t.TempDir()
	_ = os.Chmod(handoffRoot, 0o700)
	handoff, _ := capabilityhandoff.New(handoffRoot)
	recoveryClock := clock.Add(8 * time.Second)
	recoveryConfig := activationRecoveryConfig(organizationID, sessionPolicy)
	recoveryComposition, err := recoveryruntime.New(recoveryConfig,
		recoveryruntime.Dependencies{Store: store, Provider: provider, Handoff: handoff, Now: func() time.Time { return recoveryClock }})
	if err != nil {
		t.Fatal(err)
	}
	begin, err := recoveryComposition.Issuer.IssueBegin(ctx, webbff.RecoveryBeginFormAuthority{OrganizationID: organizationID,
		SessionKey: sessionDigest, ExpectedActorCredentialVersion: recoveryActor.CredentialVersion,
		ExpectedActorLifecycleVersion: recoveryActor.LifecycleVersion, ExpectedActorRevocationVersion: recoveryActor.RevocationVersion,
		TargetAccountID: primaryID, ExpectedTargetLifecycleVersion: primaryActor.LifecycleVersion})
	if err != nil {
		t.Fatal(err)
	}
	if response := submitRecoveryForm(recoveryComposition.Handler, begin, session, csrf,
		url.Values{"current_password": {"private activation recovery password 2026"}}); response.Code != http.StatusNoContent {
		t.Fatalf("recovery begin status=%d body=%s", response.Code, response.Body.String())
	}
	formDigest, _ := webaccess.DigestOpaque(begin.FormToken, webaccess.PurposeLocalForm)
	var recoveryRequestID string
	if err := admin.QueryRowContext(ctx, `SELECT request_id FROM web_production_recovery_forms
		WHERE organization_id=$1 AND form_digest=$2`, organizationID, formDigest.Value).Scan(&recoveryRequestID); err != nil {
		t.Fatal(err)
	}
	capabilityPath := filepath.Join(handoffRoot, "recovery-"+recoveryRequestID+".cap")
	capabilityBody, err := os.ReadFile(capabilityPath)
	if err != nil {
		t.Fatal(err)
	}
	recoveryToken, err := webaccess.ParseOpaqueValue(strings.TrimSpace(string(capabilityBody)))
	for index := range capabilityBody {
		capabilityBody[index] = 0
	}
	if err != nil {
		t.Fatal(err)
	}
	restartedRecovery, err := recoveryruntime.New(recoveryConfig,
		recoveryruntime.Dependencies{Store: store, Provider: provider, Handoff: handoff, Now: func() time.Time { return recoveryClock.Add(time.Second) }})
	if err != nil {
		t.Fatal(err)
	}
	pendingPrimary, err := store.ResolveManagedRecoveryActor(ctx, organizationID, primarySubject)
	if err != nil || pendingPrimary.State != localmanaged.AccountRecoveryPending {
		t.Fatalf("pending primary=%+v error=%v", pendingPrimary, err)
	}
	complete, err := restartedRecovery.Issuer.IssueComplete(ctx, webbff.RecoveryCompleteFormAuthority{
		RecoveryRequestID: recoveryRequestID, OrganizationID: organizationID, AccountID: pendingPrimary.AccountID,
		Username: pendingPrimary.Username, ExpectedCredentialVersion: pendingPrimary.CredentialVersion,
		ExpectedLifecycleVersion: pendingPrimary.LifecycleVersion, ExpectedRevocationVersion: pendingPrimary.RevocationVersion})
	if err != nil {
		t.Fatal(err)
	}
	newPasswordText := "post activation recovered password 2026"
	if response := submitRecoveryForm(restartedRecovery.Handler, complete, webaccess.OpaqueValue{}, webaccess.OpaqueValue{},
		url.Values{"recovery_token": {recoveryToken.Reveal()}, "new_password": {newPasswordText},
			"confirm_password": {newPasswordText}}); response.Code != http.StatusNoContent {
		t.Fatalf("recovery complete status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := os.Stat(capabilityPath); !os.IsNotExist(err) {
		t.Fatalf("recovery capability remained: %v", err)
	}
	newPassword, _ := localmanaged.NewPassword([]byte(newPasswordText))
	defer newPassword.Destroy()
	authenticateActivationAccount(t, ctx, provider, organizationID, "104982", newPassword, primarySubject, recoveryClock.Add(2*time.Second))
	if _, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: "104982", Password: primaryPassword, SourceDigest: primarySource,
		RequestedAt: recoveryClock.Add(3 * time.Second)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("old primary password survived recovery: %v", err)
	}

	var persisted string
	if err := admin.QueryRowContext(ctx, `SELECT coalesce(string_agg(value,''),'') FROM (
		SELECT row_to_json(b)::text value FROM web_production_bootstrap_authorities b WHERE organization_id=$1
		UNION ALL SELECT request_json::text || outcome_json::text FROM web_production_identity_activations WHERE organization_id=$1
		UNION ALL SELECT row_to_json(f)::text FROM web_production_recovery_forms f WHERE organization_id=$1
		UNION ALL SELECT row_to_json(r)::text FROM web_production_recovery_authorities r WHERE organization_id=$1
		UNION ALL SELECT row_to_json(r)::text FROM web_production_local_recovery_receipts r WHERE organization_id=$1
		UNION ALL SELECT row_to_json(i)::text FROM recovery_issuances i WHERE organization_id=$1
		UNION ALL SELECT row_to_json(e)::text FROM recovery_issuance_events e WHERE organization_id=$1
		UNION ALL SELECT row_to_json(s)::text FROM web_sessions s WHERE organization_id=$1
		UNION ALL SELECT row_to_json(a)::text FROM web_production_local_accounts a WHERE organization_id=$1
		UNION ALL SELECT row_to_json(p)::text FROM web_production_local_principals p WHERE organization_id=$1
		UNION ALL SELECT details::text FROM audit_events WHERE organization_id=$1) safe`, organizationID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"private activation primary password 2026", "private activation recovery password 2026",
		newPasswordText, recoveryToken.Reveal(), "private_key"} {
		if strings.Contains(strings.ToLower(persisted), strings.ToLower(canary)) {
			t.Fatalf("persisted activation/recovery evidence contains canary %q", canary)
		}
	}
}

func expectationFromSet(set identityproof.Set) identityproof.ActivationExpectation {
	return identityproof.ActivationExpectation{OrganizationID: set.OrganizationID, ProofSetID: set.ProofSetID,
		ProviderID: set.ProviderID, ProviderConfigVersion: set.ProviderConfigVersion,
		ProviderConfigDigest: set.ProviderConfigDigest, GroupID: set.GroupID, GroupVersion: set.GroupVersion,
		MembershipVersion: set.MembershipVersion, AccountID: set.AccountID, Subject: set.Subject,
		CredentialVersion: set.CredentialVersion, LifecycleVersion: set.LifecycleVersion,
		RevocationVersion: set.RevocationVersion, RecoveryAccountID: set.RecoveryAccountID,
		RecoverySubject: set.RecoverySubject, RecoveryCredentialVersion: set.RecoveryCredentialVersion,
		RecoveryLifecycleVersion: set.RecoveryLifecycleVersion, RecoveryRevocationVersion: set.RecoveryRevocationVersion,
		MFA: set.MFA, Assurance: set.Assurance}
}

func activationProvider(t *testing.T, store *postgres.Store) *localmanaged.Provider {
	t.Helper()
	entries := []string{"password password password"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, err := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "activation-browser-test", Version: "v1",
		ContentDigest: digest, EntryCount: len(entries)}, entries)
	if err != nil {
		t.Fatal(err)
	}
	service, err := localmanaged.NewService(blocklist, 2)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := localmanaged.NewProvider(store, service)
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func stageActivationAccount(t *testing.T, ctx context.Context, provider *localmanaged.Provider, organizationID, accountID,
	username, subject string, password *localmanaged.Password, requestedAt time.Time) {
	t.Helper()
	if _, err := provider.StageAccount(ctx, localmanaged.StageAccountRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, AccountID: accountID, Username: username, ApplicationSubject: subject,
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, Password: password, RequestedAt: requestedAt}); err != nil {
		t.Fatal(err)
	}
}

func authenticateActivationAccount(t *testing.T, ctx context.Context, provider *localmanaged.Provider, organizationID,
	username string, password *localmanaged.Password, subject string, requestedAt time.Time) localmanaged.AuthenticationResult {
	t.Helper()
	source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.160"))
	result, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: username, Password: password, SourceDigest: source, RequestedAt: requestedAt})
	if err != nil || result.Principal.Subject != subject || len(result.Principal.Roles) != 1 ||
		result.Principal.Roles[0] != webaccess.RoleOrganizationAdministrator {
		t.Fatalf("authentication=%+v error=%v", result, err)
	}
	return result
}

func activationRecoveryConfig(organizationID string, policy webaccess.SessionPolicy) recoveryruntime.Config {
	binding := identityprofile.PlaneBinding{Plane: identityprofile.PlaneAdministration, Profile: identityprofile.Contract{
		SchemaVersion: identityprofile.SchemaVersion, Deployment: identityprofile.DeploymentProductionAdmin,
		PrimaryIdentity: identityprofile.IdentityLocalManaged, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, Activation: identityprofile.ActivationProductionActive}}
	return recoveryruntime.Config{OrganizationID: organizationID, PublicOrigin: "https://admin.example.test", Binding: binding,
		FormTTL: 5 * time.Minute, MaximumPendingForms: 10, MaximumConcurrent: 2, SessionPolicy: policy,
		PollInterval: time.Second, InitialErrorBackoff: 100 * time.Millisecond, MaximumErrorBackoff: time.Second,
		ShutdownGrace: 100 * time.Millisecond, ShutdownAbortWait: 100 * time.Millisecond, ReadinessFailureThreshold: 2}
}

func submitRecoveryForm(handler http.Handler, presentation webbff.RecoveryFormPresentation, session, csrf webaccess.OpaqueValue,
	values url.Values) *httptest.ResponseRecorder {
	values.Set("form_token", presentation.FormToken.Reveal())
	body := values.Encode()
	request := httptest.NewRequest(http.MethodPost, "https://admin.example.test"+presentation.Action, strings.NewReader(body))
	request.Header.Set("Origin", "https://admin.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "__Host-pqcscan-local-form", Value: presentation.FormBinding.Reveal()})
	if session.Reveal() != "" {
		request.AddCookie(&http.Cookie{Name: "__Host-pqcscan-session", Value: session.Reveal()})
		request.AddCookie(&http.Cookie{Name: "__Host-pqcscan-csrf", Value: csrf.Reveal()})
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func openActivationDB(t *testing.T, ctx context.Context, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	return db
}

func cleanupActivationRuntime(t *testing.T, db *sql.DB, organizationID string) {
	t.Helper()
	for _, table := range []string{"web_production_identity_activations", "web_identity_proof_revocations",
		"web_identity_proof_receipts", "web_identity_proof_sets", "web_staged_identity_configurations",
		"web_production_bootstrap_authorities", "web_administrator_group_receipts", "web_administrator_group_memberships",
		"web_administrator_groups", "web_production_recovery_forms", "recovery_issuance_events", "recovery_issuances",
		"web_production_recovery_authorities", "web_production_local_recovery_receipts", "web_sessions",
		"web_production_local_credential_receipts", "web_production_local_lifecycle_receipts",
		"web_production_local_login_sources", "web_production_local_principals", "web_production_local_accounts",
		"audit_events"} {
		_, _ = db.Exec(`DELETE FROM `+table+` WHERE organization_id=$1`, organizationID)
	}
	_, _ = db.Exec(`DELETE FROM organizations WHERE id=$1`, organizationID)
}
