//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/recoveryissuance"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
)

func TestPostgresProductionRecoveryHandlerAdapters(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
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
	organizationID, _ := randomID("prod-recovery-handler-")
	otherOrganizationID, _ := randomID("prod-recovery-other-")
	defer cleanupIntegrationOrganization(t, admin, organizationID)
	defer cleanupIntegrationOrganization(t, admin, otherOrganizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Production Recovery Handler"}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertOrganization(ctx, Organization{ID: otherOrganizationID, Name: "Other Production Recovery"}); err != nil {
		t.Fatal(err)
	}

	provider, actor, target, actorPassword, passwordCanary, now := productionRecoveryAccounts(t, ctx, admin, store, organizationID)
	defer actorPassword.Destroy()
	adapter, err := NewProductionRecoveryStore(store, organizationID, 1)
	if err != nil {
		t.Fatal(err)
	}

	session, sessionDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, csrfDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	policy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
	issuedAt := now.Add(4 * time.Second)
	sessionRecord := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionDigest, CSRF: csrfDigest,
		OrganizationID: organizationID, Subject: actor.Principal.Subject, ProviderID: localmanaged.AdapterName,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Strength: webaccess.StrengthAAL1,
		State: webaccess.SessionActive, CustodyReference: actor.CustodyReference, AuthenticatedAt: actor.AuthenticatedAt,
		IssuedAt: issuedAt, LastSeenAt: issuedAt, IdleExpiresAt: issuedAt.Add(policy.IdleTTL),
		AbsoluteExpiresAt: issuedAt.Add(policy.AbsoluteTTL), RevocationVersion: actor.Principal.RevocationVersion, Version: 1}
	if err := webaccess.ValidateCreateRequest(webaccess.CreateRequest{RequestID: "create-production-recovery-session", Record: sessionRecord}, policy); err != nil {
		t.Fatalf("session contract: %v", err)
	}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "create-production-recovery-session", Record: sessionRecord}, policy); err != nil {
		t.Fatal(err)
	}
	sessionAuthority, err := webbff.NewProductionRecoverySessionAuthority(webbff.ProductionRecoverySessionConfig{
		OrganizationID: organizationID, SessionPolicy: policy}, store, store, provider, store)
	if err != nil {
		t.Fatal(err)
	}
	source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.90"))
	authorized, err := sessionAuthority.AuthorizeRecoveryBegin(ctx, webbff.RecoverySessionRequest{Session: session, CSRF: csrf,
		CurrentPassword: actorPassword, SourceDigest: source, RequestedAt: now.Add(5 * time.Second)})
	expectedActorID := strings.TrimPrefix(actor.CustodyReference.Value, "production-local-account:")
	if err != nil || authorized.OrganizationID != organizationID || authorized.AccountID != expectedActorID ||
		authorized.LifecycleVersion != 1 {
		t.Fatalf("authorized=%+v error=%v", authorized, err)
	}
	wrongCSRF, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	if _, err := sessionAuthority.AuthorizeRecoveryBegin(ctx, webbff.RecoverySessionRequest{Session: session, CSRF: wrongCSRF,
		CurrentPassword: actorPassword, SourceDigest: source, RequestedAt: now.Add(6 * time.Second)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong CSRF error=%v", err)
	}
	wrongPassword, _ := localmanaged.NewPassword([]byte("wrong production recovery password 2026"))
	defer wrongPassword.Destroy()
	if _, err := sessionAuthority.AuthorizeRecoveryBegin(ctx, webbff.RecoverySessionRequest{Session: session, CSRF: csrf,
		CurrentPassword: wrongPassword, SourceDigest: source, RequestedAt: now.Add(6 * time.Second)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong current password error=%v", err)
	}
	if _, err := sessionAuthority.AuthorizeRecoveryBegin(ctx, webbff.RecoverySessionRequest{Session: session, CSRF: csrf,
		CurrentPassword: actorPassword, SourceDigest: source, RequestedAt: sessionRecord.AbsoluteExpiresAt.Add(time.Second)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("expired session error=%v", err)
	}

	begin := recoveryissuance.BeginRequest{SchemaVersion: recoveryissuance.SchemaVersion, RequestID: "recovery-request-001",
		OrganizationID: organizationID, ActorAccountID: authorized.AccountID, ActorSubject: authorized.Subject,
		ExpectedActorCredentialVersion: authorized.CredentialVersion, ExpectedActorLifecycleVersion: authorized.LifecycleVersion,
		ExpectedActorRevocationVersion: authorized.RevocationVersion, TargetAccountID: target.AccountID,
		ExpectedTargetLifecycleVersion: target.LifecycleVersion, RequestedAt: now.Add(7 * time.Second)}
	if err := adapter.PutRecoveryAuthority(ctx, begin); err != nil {
		t.Fatal(err)
	}
	if err := adapter.PutRecoveryAuthority(ctx, begin); err != nil {
		t.Fatalf("exact authority replay: %v", err)
	}
	changed := begin
	changed.ExpectedTargetLifecycleVersion++
	if err := adapter.PutRecoveryAuthority(ctx, changed); !errors.Is(err, webaccess.ErrConflict) {
		t.Fatalf("changed authority replay error=%v", err)
	}
	resolved, err := adapter.ResolveRecoveryAuthority(ctx, begin.RequestID)
	if err != nil || resolved != begin {
		t.Fatalf("resolved=%+v error=%v", resolved, err)
	}
	otherAdapter, _ := NewProductionRecoveryStore(store, otherOrganizationID, 1)
	if err := otherAdapter.PutRecoveryAuthority(ctx, begin); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("cross-tenant authority error=%v", err)
	}

	form, formDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	binding, bindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	beginForm := webbff.RecoveryBeginFormRecord{FormToken: formDigest, FormBinding: bindingDigest,
		Intent: webbff.RecoveryBeginFormIntent{SchemaVersion: webbff.ProductionRecoveryHandlerSchemaVersion,
			RequestID: begin.RequestID, OrganizationID: organizationID, SessionKey: sessionDigest,
			ExpectedActorCredentialVersion: begin.ExpectedActorCredentialVersion,
			ExpectedActorLifecycleVersion:  begin.ExpectedActorLifecycleVersion,
			ExpectedActorRevocationVersion: begin.ExpectedActorRevocationVersion, TargetAccountID: begin.TargetAccountID,
			ExpectedTargetLifecycleVersion: begin.ExpectedTargetLifecycleVersion, RequestedAt: begin.RequestedAt,
			ExpiresAt: begin.RequestedAt.Add(5 * time.Minute)}}
	if err := adapter.PutRecoveryBegin(ctx, beginForm); err != nil {
		t.Fatal(err)
	}
	if err := adapter.PutRecoveryBegin(ctx, beginForm); err != nil {
		t.Fatalf("exact form replay: %v", err)
	}
	changedForm := beginForm
	changedForm.Intent.ExpectedTargetLifecycleVersion++
	if err := adapter.PutRecoveryBegin(ctx, changedForm); !errors.Is(err, webaccess.ErrConflict) {
		t.Fatalf("changed form replay error=%v", err)
	}
	wrongBinding, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	if _, err := adapter.ConsumeRecoveryBegin(ctx, form, wrongBinding, begin.RequestedAt.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong binding error=%v", err)
	}
	consumed, err := adapter.ConsumeRecoveryBegin(ctx, form, binding, begin.RequestedAt.Add(time.Minute))
	if err != nil || consumed != beginForm.Intent {
		t.Fatalf("consumed=%+v error=%v", consumed, err)
	}
	if _, err := adapter.ConsumeRecoveryBegin(ctx, form, binding, begin.RequestedAt.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("form replay error=%v", err)
	}

	completionID, _ := recoveryissuance.CompletionRequestID(begin.RequestID)
	completeFormToken, completeFormDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	completeBinding, completeBindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	completeForm := webbff.RecoveryCompleteFormRecord{FormToken: completeFormDigest, FormBinding: completeBindingDigest,
		Intent: webbff.RecoveryCompleteFormIntent{SchemaVersion: webbff.ProductionRecoveryHandlerSchemaVersion,
			RecoveryRequestID: begin.RequestID, CompletionRequestID: completionID, OrganizationID: organizationID,
			AccountID: target.AccountID, Username: target.Username, ExpectedCredentialVersion: target.CredentialVersion,
			ExpectedLifecycleVersion: target.LifecycleVersion, ExpectedRevocationVersion: target.RevocationVersion,
			RequestedAt: now.Add(8 * time.Second), ExpiresAt: now.Add(5*time.Minute + 8*time.Second)}}
	if err := adapter.PutRecoveryComplete(ctx, completeForm); err != nil {
		t.Fatal(err)
	}
	if err := adapter.PutRecoveryComplete(ctx, completeForm); err != nil {
		t.Fatalf("exact completion form replay: %v", err)
	}
	_, secondDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	second := completeForm
	second.FormToken = secondDigest
	if err := adapter.PutRecoveryComplete(ctx, second); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("pending form ceiling error=%v", err)
	}
	restarted, _ := NewProductionRecoveryStore(store, organizationID, 1)
	completeIntent, err := restarted.ConsumeRecoveryComplete(ctx, completeFormToken, completeBinding, now.Add(time.Minute))
	if err != nil || completeIntent != completeForm.Intent {
		t.Fatalf("restart consume=%+v error=%v", completeIntent, err)
	}
	if err := withTenantQuery(ctx, app, organizationID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE web_production_recovery_forms SET consumed_at=NULL
			WHERE organization_id=$1 AND form_profile=$2 AND form_purpose=$3 AND form_digest=$4`, organizationID,
			completeForm.FormToken.ProfileVersion, completeForm.FormToken.Purpose, completeForm.FormToken.Value)
		return err
	}); err == nil {
		t.Fatal("consumed recovery form was reopened")
	}

	issuance := recoveryissuance.Record{SchemaVersion: recoveryissuance.SchemaVersion, OrganizationID: organizationID,
		RequestID: begin.RequestID, AccountID: target.AccountID, CapabilityDigest: strings.Repeat("a", 96),
		State: recoveryissuance.Authorized, Version: 1}
	if err := store.CreateRecoveryIssuance(ctx, issuance, now.Add(30*time.Minute), now.Add(7*time.Second)); err != nil {
		t.Fatal(err)
	}
	loadedIssuance, err := store.GetRecoveryIssuance(ctx, organizationID, begin.RequestID)
	if err != nil || loadedIssuance != issuance {
		t.Fatalf("issuance=%+v error=%v", loadedIssuance, err)
	}

	var visible int
	if err := app.QueryRowContext(ctx, `SELECT count(*) FROM web_production_recovery_forms`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("forced RLS visible=%d error=%v", visible, err)
	}
	if err := withTenantQuery(ctx, app, otherOrganizationID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM web_production_recovery_authorities WHERE organization_id=$1`, organizationID).Scan(&visible)
	}); err != nil || visible != 0 {
		t.Fatalf("cross-tenant visible=%d error=%v", visible, err)
	}
	if err := withTenantQuery(ctx, app, organizationID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE web_production_recovery_authorities SET target_account_id=$3 WHERE organization_id=$1 AND request_id=$2`, organizationID, begin.RequestID, expectedActorID)
		return err
	}); err == nil {
		t.Fatal("application role changed immutable recovery authority")
	}

	var unsafe, prohibitedColumns string
	if err := admin.QueryRowContext(ctx, `SELECT coalesce(string_agg(value,' '),'') FROM (
		SELECT row_to_json(a)::text value FROM web_production_recovery_authorities a WHERE organization_id=$1
		UNION ALL SELECT row_to_json(f)::text FROM web_production_recovery_forms f WHERE organization_id=$1
	) values`, organizationID).Scan(&unsafe); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRowContext(ctx, `SELECT coalesce(string_agg(column_name,','),'') FROM information_schema.columns
		WHERE table_schema='public' AND table_name IN ('web_production_recovery_authorities','web_production_recovery_forms')
		AND column_name ~ '(password|bearer|cookie|path|body)'`).Scan(&prohibitedColumns); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(unsafe, passwordCanary) || strings.Contains(unsafe, form.Reveal()) || strings.Contains(unsafe, binding.Reveal()) || prohibitedColumns != "" {
		t.Fatalf("unsafe persistence columns=%q", prohibitedColumns)
	}
}

func productionRecoveryAccounts(t *testing.T, ctx context.Context, admin *sql.DB, store *Store, organizationID string) (
	*localmanaged.Provider, localmanaged.AuthenticationResult, localmanaged.Principal, *localmanaged.Password, string, time.Time) {
	t.Helper()
	entries := []string{"password password password", "correct horse battery staple"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, _ := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "integration-reviewed", Version: "2026-08-31",
		ContentDigest: digest, EntryCount: len(entries)}, entries)
	service, _ := localmanaged.NewService(blocklist, 2)
	provider, _ := localmanaged.NewProvider(store, service)
	now := time.Now().UTC().Truncate(time.Microsecond)
	passwordCanary := "production recovery actor password canary 2026"
	actorPassword, _ := localmanaged.NewPassword([]byte(passwordCanary))
	targetPassword, _ := localmanaged.NewPassword([]byte("production recovery target password 2026"))
	defer targetPassword.Destroy()
	fixtures := []struct {
		id, username, subject string
		password              *localmanaged.Password
	}{
		{organizationID + "-actor", "actor.admin", "production-recovery-actor", actorPassword},
		{organizationID + "-target", "target.admin", "production-recovery-target", targetPassword},
	}
	var actor localmanaged.AuthenticationResult
	var target localmanaged.Principal
	for index, fixture := range fixtures {
		principal, err := provider.StageAccount(ctx, localmanaged.StageAccountRequest{SchemaVersion: localmanaged.SchemaVersion,
			OrganizationID: organizationID, AccountID: fixture.id, Username: fixture.username,
			ApplicationSubject: fixture.subject, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator},
			Password: fixture.password, RequestedAt: now.Add(time.Duration(index) * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.ExecContext(ctx, `UPDATE web_production_local_accounts SET state='ACTIVE',activated_at=$3,updated_at=$3
			WHERE organization_id=$1 AND account_id=$2`, organizationID, fixture.id, now.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
		if index == 1 {
			principal.State = localmanaged.AccountActive
			target = principal
		}
	}
	source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.89"))
	actor, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: fixtures[0].username, Password: actorPassword, SourceDigest: source,
		RequestedAt: now.Add(3 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	return provider, actor, target, actorPassword, passwordCanary, now
}
