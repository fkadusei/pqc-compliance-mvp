//go:build postgres_integration

package recoveryruntime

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
	"testing"
	"time"

	"github.com/example/pqcscan/internal/capabilityhandoff"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/recoveryissuance"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestExactRecoveryCompositionSurvivesRestartAndDeletesHandoff(t *testing.T) {
	adminDSN, appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN")), strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	admin := openRecoveryDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := postgres.ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openRecoveryDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := postgres.New(app)
	organizationID := fmt.Sprintf("recovery-runtime-%d", time.Now().UnixNano())
	defer cleanupRecoveryRuntime(t, admin, organizationID)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "Recovery runtime qualification"}); err != nil {
		t.Fatal(err)
	}
	provider, actor, target, actorPassword, targetPassword, now := setupRecoveryRuntimeAccounts(t, ctx, admin, store, organizationID)
	defer actorPassword.Destroy()
	defer targetPassword.Destroy()
	session, sessionDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, csrfDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	policy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
	issuedAt := now.Add(4 * time.Second)
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionDigest, CSRF: csrfDigest,
		OrganizationID: organizationID, Subject: actor.Principal.Subject, ProviderID: localmanaged.AdapterName,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Strength: webaccess.StrengthAAL1,
		State: webaccess.SessionActive, CustodyReference: actor.CustodyReference, AuthenticatedAt: actor.AuthenticatedAt,
		IssuedAt: issuedAt, LastSeenAt: issuedAt, IdleExpiresAt: issuedAt.Add(policy.IdleTTL),
		AbsoluteExpiresAt: issuedAt.Add(policy.AbsoluteTTL), RevocationVersion: actor.Principal.RevocationVersion, Version: 1}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "create-recovery-runtime-session", Record: record}, policy); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	_ = os.Chmod(root, 0o700)
	handoff, _ := capabilityhandoff.New(root)
	clock := now.Add(5 * time.Second)
	config := recoveryRuntimeConfig(organizationID, policy)
	composition, err := New(config, Dependencies{Store: store, Provider: provider, Handoff: handoff, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	presentation, err := composition.Issuer.IssueBegin(ctx, webbff.RecoveryBeginFormAuthority{OrganizationID: organizationID,
		SessionKey: sessionDigest, ExpectedActorCredentialVersion: 1, ExpectedActorLifecycleVersion: 1,
		ExpectedActorRevocationVersion: 1, TargetAccountID: target.AccountID, ExpectedTargetLifecycleVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	response := submitRecoveryRuntime(composition.Handler, presentation, session, csrf,
		url.Values{"current_password": {"runtime actor password canary 2026"}})
	if response.Code != http.StatusNoContent {
		t.Fatalf("begin status=%d body=%s", response.Code, response.Body.String())
	}
	formDigest, _ := webaccess.DigestOpaque(presentation.FormToken, webaccess.PurposeLocalForm)
	var requestID string
	if err := admin.QueryRowContext(ctx, `SELECT request_id FROM web_production_recovery_forms WHERE organization_id=$1 AND form_digest=$2`, organizationID, formDigest.Value).Scan(&requestID); err != nil {
		t.Fatal(err)
	}
	capabilityPath := filepath.Join(root, "recovery-"+requestID+".cap")
	capabilityBody, err := os.ReadFile(capabilityPath)
	if err != nil || len(capabilityBody) < 32 {
		t.Fatalf("handoff unavailable: %v", err)
	}
	capability, err := webaccess.ParseOpaqueValue(strings.TrimSpace(string(capabilityBody)))
	for index := range capabilityBody {
		capabilityBody[index] = 0
	}
	if err != nil {
		t.Fatal(err)
	}
	// Reconstruct every runtime adapter after begin to prove durable restart.
	restarted, err := New(config, Dependencies{Store: store, Provider: provider, Handoff: handoff, Now: func() time.Time { return clock.Add(time.Second) }})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := store.ResolveManagedRecoveryActor(ctx, organizationID, target.ApplicationSubject)
	if err != nil || pending.State != localmanaged.AccountRecoveryPending {
		t.Fatalf("pending=%+v error=%v", pending, err)
	}
	completePresentation, err := restarted.Issuer.IssueComplete(ctx, webbff.RecoveryCompleteFormAuthority{
		RecoveryRequestID: requestID, OrganizationID: organizationID, AccountID: pending.AccountID, Username: pending.Username,
		ExpectedCredentialVersion: pending.CredentialVersion, ExpectedLifecycleVersion: pending.LifecycleVersion,
		ExpectedRevocationVersion: pending.RevocationVersion})
	if err != nil {
		t.Fatal(err)
	}
	response = submitRecoveryRuntime(restarted.Handler, completePresentation, webaccess.OpaqueValue{}, webaccess.OpaqueValue{},
		url.Values{"recovery_token": {capability.Reveal()}, "new_password": {"runtime new password canary 2026"},
			"confirm_password": {"runtime new password canary 2026"}})
	if response.Code != http.StatusNoContent {
		t.Fatalf("complete status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := os.Stat(capabilityPath); !os.IsNotExist(err) {
		t.Fatalf("recovery handoff remained: %v", err)
	}
	issuance, err := store.GetRecoveryIssuance(ctx, organizationID, requestID)
	if err != nil || issuance.State != recoveryissuance.Closed || issuance.Outcome != recoveryissuance.OutcomeSuccess {
		t.Fatalf("issuance=%+v error=%v", issuance, err)
	}
	newPassword, _ := localmanaged.NewPassword([]byte("runtime new password canary 2026"))
	defer newPassword.Destroy()
	source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.102"))
	if _, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: target.Username, Password: newPassword, SourceDigest: source,
		RequestedAt: clock.Add(2 * time.Second)}); err != nil {
		t.Fatalf("new password failed: %v", err)
	}
	if _, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: target.Username, Password: targetPassword, SourceDigest: source,
		RequestedAt: clock.Add(3 * time.Second)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("old password accepted: %v", err)
	}
	qualifyProviderAndFileRecovery(t, ctx, store, provider, handoff, root, organizationID, target.ApplicationSubject, clock.Add(10*time.Second))
}

type faultLedger struct {
	base           postgres.RecoveryIssuanceLedger
	failActivation bool
}

func (ledger *faultLedger) Create(ctx context.Context, record recoveryissuance.Record, expires, at time.Time) error {
	return ledger.base.Create(ctx, record, expires, at)
}
func (ledger *faultLedger) Transition(ctx context.Context, current, next recoveryissuance.Record, at time.Time) error {
	if ledger.failActivation && next.State == recoveryissuance.RecoveryActivated {
		ledger.failActivation = false
		return errors.New("injected activation commit failure")
	}
	return ledger.base.Transition(ctx, current, next, at)
}

type faultProvider struct {
	base       *localmanaged.Provider
	failStatus bool
}

func (provider *faultProvider) BeginRecovery(ctx context.Context, request localmanaged.RecoveryProvisionRequest) (localmanaged.LifecycleResult, error) {
	return provider.base.BeginRecovery(ctx, request)
}
func (provider *faultProvider) RecoveryStatus(ctx context.Context, request localmanaged.RecoveryStatusRequest) (localmanaged.RecoveryActivationStatus, error) {
	if provider.failStatus {
		return localmanaged.RecoveryConflict, errors.New("injected provider outage")
	}
	return provider.base.RecoveryStatus(ctx, request)
}
func (provider *faultProvider) CancelRecovery(ctx context.Context, request localmanaged.RecoveryCancellationRequest) error {
	return provider.base.CancelRecovery(ctx, request)
}

type faultHandoff struct {
	base       *capabilityhandoff.Store
	failDelete bool
}

func (handoff *faultHandoff) Publish(ctx context.Context, id string, value webaccess.OpaqueValue) error {
	return handoff.base.Publish(ctx, id, value)
}
func (handoff *faultHandoff) Exists(ctx context.Context, id string) (bool, error) {
	return handoff.base.Exists(ctx, id)
}
func (handoff *faultHandoff) Delete(ctx context.Context, id string) error {
	if handoff.failDelete {
		return errors.New("injected handoff outage")
	}
	return handoff.base.Delete(ctx, id)
}

func qualifyProviderAndFileRecovery(t *testing.T, ctx context.Context, store *postgres.Store, provider *localmanaged.Provider,
	handoff *capabilityhandoff.Store, root, organizationID, targetSubject string, now time.Time) {
	t.Helper()
	actor, err := store.ResolveManagedRecoveryActor(ctx, organizationID, "runtime-actor")
	if err != nil {
		t.Fatal(err)
	}
	target, err := store.ResolveManagedRecoveryActor(ctx, organizationID, targetSubject)
	if err != nil {
		t.Fatal(err)
	}
	authorities, _ := postgres.NewProductionRecoveryStore(store, organizationID, 10)
	request := recoveryissuance.BeginRequest{SchemaVersion: recoveryissuance.SchemaVersion, RequestID: "fault-recovery-001",
		OrganizationID: organizationID, ActorAccountID: actor.AccountID, ActorSubject: actor.ApplicationSubject,
		ExpectedActorCredentialVersion: actor.CredentialVersion, ExpectedActorLifecycleVersion: actor.LifecycleVersion,
		ExpectedActorRevocationVersion: actor.RevocationVersion, TargetAccountID: target.AccountID,
		ExpectedTargetLifecycleVersion: target.LifecycleVersion, RequestedAt: now}
	if err := authorities.PutRecoveryAuthority(ctx, request); err != nil {
		t.Fatal(err)
	}
	ledger := &faultLedger{base: postgres.RecoveryIssuanceLedger{Store: store}, failActivation: true}
	faultyProvider := &faultProvider{base: provider}
	faultyHandoff := &faultHandoff{base: handoff}
	coordinator, _ := recoveryissuance.NewCoordinator(ledger, faultyHandoff,
		recoveryissuance.ManagedLocalActivator{Provider: faultyProvider, Source: authorities})
	record := recoveryissuance.Record{SchemaVersion: recoveryissuance.SchemaVersion, OrganizationID: organizationID,
		RequestID: request.RequestID, AccountID: target.AccountID, State: recoveryissuance.Authorized, Version: 1}
	if err := coordinator.Start(ctx, record, now.Add(localmanaged.RecoveryTTL), now); err == nil {
		t.Fatal("activation commit failure was not injected")
	}
	reconciler := recoveryissuance.Reconciler{Coordinator: coordinator, Source: store, OrganizationID: organizationID, Limit: 10}
	faultyProvider.failStatus = true
	if err := reconciler.RunOnce(ctx, now.Add(time.Second)); err == nil {
		t.Fatal("provider outage did not hold reconciliation open")
	}
	stored, _ := store.GetRecoveryIssuance(ctx, organizationID, request.RequestID)
	if stored.State != recoveryissuance.FilePublished {
		t.Fatalf("provider outage changed state: %s", stored.State)
	}
	faultyProvider.failStatus = false
	if err := reconciler.RunOnce(ctx, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	stored, _ = store.GetRecoveryIssuance(ctx, organizationID, request.RequestID)
	if stored.State != recoveryissuance.RecoveryActivated {
		t.Fatalf("provider recovery state=%s", stored.State)
	}
	faultyHandoff.failDelete = true
	if err := coordinator.Reconcile(ctx, recoveryissuance.OpenRecord{Record: stored, Expired: true}, now.Add(3*time.Second)); err == nil {
		t.Fatal("handoff deletion failure was not surfaced")
	}
	stored, _ = store.GetRecoveryIssuance(ctx, organizationID, request.RequestID)
	if stored.State != recoveryissuance.CleanupRequired || stored.Outcome != recoveryissuance.OutcomeExpired {
		t.Fatalf("cleanup state=%+v", stored)
	}
	faultyHandoff.failDelete = false
	if err := reconciler.RunOnce(ctx, now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	stored, _ = store.GetRecoveryIssuance(ctx, organizationID, request.RequestID)
	if stored.State != recoveryissuance.Closed || stored.Outcome != recoveryissuance.OutcomeExpired {
		t.Fatalf("restored cleanup state=%+v", stored)
	}
	if _, err := os.Stat(filepath.Join(root, "recovery-"+request.RequestID+".cap")); !os.IsNotExist(err) {
		t.Fatalf("fault recovery handoff remained: %v", err)
	}
}

func recoveryRuntimeConfig(org string, policy webaccess.SessionPolicy) Config {
	binding := identityprofile.PlaneBinding{Plane: identityprofile.PlaneAdministration, Profile: identityprofile.Contract{
		SchemaVersion: identityprofile.SchemaVersion, Deployment: identityprofile.DeploymentProductionAdmin,
		PrimaryIdentity: identityprofile.IdentityLocalManaged, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, Activation: identityprofile.ActivationProductionActive}}
	return Config{OrganizationID: org, PublicOrigin: "https://admin.example.test", Binding: binding, FormTTL: 5 * time.Minute,
		MaximumPendingForms: 10, MaximumConcurrent: 1, SessionPolicy: policy, PollInterval: time.Second,
		InitialErrorBackoff: 100 * time.Millisecond, MaximumErrorBackoff: time.Second, ShutdownGrace: 100 * time.Millisecond,
		ShutdownAbortWait: 100 * time.Millisecond, ReadinessFailureThreshold: 2}
}

func submitRecoveryRuntime(handler http.Handler, presentation webbff.RecoveryFormPresentation, session, csrf webaccess.OpaqueValue, fields url.Values) *httptest.ResponseRecorder {
	fields.Set("form_token", presentation.FormToken.Reveal())
	request := httptest.NewRequest(http.MethodPost, "https://admin.example.test"+presentation.Action, strings.NewReader(fields.Encode()))
	request.RemoteAddr = "127.0.0.1:42000"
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

func setupRecoveryRuntimeAccounts(t *testing.T, ctx context.Context, admin *sql.DB, store *postgres.Store, org string) (*localmanaged.Provider,
	localmanaged.AuthenticationResult, localmanaged.Principal, *localmanaged.Password, *localmanaged.Password, time.Time) {
	t.Helper()
	entries := []string{"password password password"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, _ := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "runtime-test", Version: "v1", ContentDigest: digest, EntryCount: 1}, entries)
	service, _ := localmanaged.NewService(blocklist, 2)
	provider, _ := localmanaged.NewProvider(store, service)
	now := time.Now().UTC().Truncate(time.Microsecond)
	actorPassword, _ := localmanaged.NewPassword([]byte("runtime actor password canary 2026"))
	targetPassword, _ := localmanaged.NewPassword([]byte("runtime target password canary 2026"))
	fixtures := []struct {
		id, username, subject string
		password              *localmanaged.Password
	}{
		{org + "-actor", "actor.admin", "runtime-actor", actorPassword}, {org + "-target", "target.admin", "runtime-target", targetPassword}}
	var target localmanaged.Principal
	for index, fixture := range fixtures {
		principal, err := provider.StageAccount(ctx, localmanaged.StageAccountRequest{SchemaVersion: localmanaged.SchemaVersion,
			OrganizationID: org, AccountID: fixture.id, Username: fixture.username, ApplicationSubject: fixture.subject,
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Password: fixture.password, RequestedAt: now.Add(time.Duration(index) * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = admin.ExecContext(ctx, `UPDATE web_production_local_accounts SET state='ACTIVE',activated_at=$3,updated_at=$3 WHERE organization_id=$1 AND account_id=$2`, org, fixture.id, now.Add(2*time.Second))
		if index == 1 {
			principal.State = localmanaged.AccountActive
			target = principal
		}
	}
	source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.101"))
	actor, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: org, Username: "actor.admin", Password: actorPassword, SourceDigest: source, RequestedAt: now.Add(3 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	return provider, actor, target, actorPassword, targetPassword, now
}

func openRecoveryDB(t *testing.T, ctx context.Context, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	return db
}

func cleanupRecoveryRuntime(t *testing.T, db *sql.DB, org string) {
	t.Helper()
	for _, table := range []string{"recovery_issuance_events", "recovery_issuances", "web_production_recovery_forms",
		"web_production_recovery_authorities", "web_production_local_recovery_receipts", "web_sessions",
		"web_production_local_login_sources", "web_production_local_principals", "web_production_local_accounts", "audit_events"} {
		_, _ = db.Exec(`DELETE FROM `+table+` WHERE organization_id=$1`, org)
	}
	_, _ = db.Exec(`DELETE FROM organizations WHERE id=$1`, org)
}
