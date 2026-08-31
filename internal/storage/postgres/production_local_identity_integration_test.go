//go:build postgres_integration

package postgres

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresProductionLocalIdentityFoundation(t *testing.T) {
	adminDSN, appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN")), strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	adminDB := openIntegrationDB(t, ctx, adminDSN)
	defer adminDB.Close()
	if err := ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openIntegrationDB(t, ctx, appDSN)
	defer appDB.Close()
	store, err := New(appDB)
	if err != nil {
		t.Fatal(err)
	}
	organizationID, _ := randomID("prod-local-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Production Local Identity Integration"}); err != nil {
		t.Fatal(err)
	}

	entries := []string{"password password password", "correct horse battery staple"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, err := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "integration-reviewed", Version: "2026-08-30",
		ContentDigest: digest, EntryCount: len(entries)}, entries)
	if err != nil {
		t.Fatal(err)
	}
	service, err := localmanaged.NewService(blocklist, 1)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := localmanaged.NewProvider(store, service)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	passwordText := "production local password canary unique 2026"
	password, _ := localmanaged.NewPassword([]byte(passwordText))
	defer password.Destroy()
	request := localmanaged.StageAccountRequest{SchemaVersion: localmanaged.SchemaVersion, OrganizationID: organizationID,
		AccountID: organizationID + "-admin-one", Username: "admin.one", ApplicationSubject: "prod-admin-one",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Password: password, RequestedAt: now}
	principal, err := provider.StageAccount(ctx, request)
	if err != nil || principal.State != localmanaged.AccountStaged {
		t.Fatalf("stage principal=%+v error=%v", principal, err)
	}

	var visible int
	if err := appDB.QueryRowContext(ctx, `SELECT count(*) FROM web_production_local_accounts`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("forced RLS without tenant visible=%d error=%v", visible, err)
	}
	var persisted string
	if err := adminDB.QueryRowContext(ctx, `SELECT row_to_json(a)::text FROM web_production_local_accounts a WHERE organization_id=$1`, organizationID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(persisted, passwordText) || strings.Contains(strings.ToLower(persisted), "evaluation-v1") {
		t.Fatal("production identity persisted password or evaluation verifier material")
	}

	source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.44"))
	auth := localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion, OrganizationID: organizationID,
		Username: "admin.one", Password: password, SourceDigest: source, RequestedAt: now.Add(time.Second)}
	if _, err := provider.Authenticate(ctx, auth); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("staged account authenticated: %v", err)
	}
	if _, err := adminDB.ExecContext(ctx, `UPDATE web_production_local_accounts SET state='ACTIVE',activated_at=$3,updated_at=$3 WHERE organization_id=$1 AND account_id=$2`, organizationID, request.AccountID, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	auth.RequestedAt = now.Add(3 * time.Second)
	result, err := provider.Authenticate(ctx, auth)
	if err != nil || result.ProviderID != localmanaged.AdapterName || result.Principal.Subject != request.ApplicationSubject {
		t.Fatalf("authentication=%+v error=%v", result, err)
	}
	if err := provider.ValidateSession(ctx, webaccess.CustodyAuthority{ProviderID: localmanaged.AdapterName, OrganizationID: organizationID}, result.CustodyReference); err != nil {
		t.Fatal(err)
	}

	wrong, _ := localmanaged.NewPassword([]byte("different production local password 2026"))
	defer wrong.Destroy()
	wrongAuth := auth
	wrongAuth.Password = wrong
	for index := 0; index < managedAccountFailureLimit; index++ {
		wrongAuth.RequestedAt = now.Add(time.Duration(4+index) * time.Second)
		_, _ = provider.Authenticate(ctx, wrongAuth)
	}
	auth.RequestedAt = now.Add(10 * time.Second)
	if _, err := provider.Authenticate(ctx, auth); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("blocked account authenticated: %v", err)
	}
	var stagedAudit, authenticatedAudit int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE action='production_local_identity.staged'),count(*) FILTER (WHERE action='production_local_identity.authenticated') FROM audit_events WHERE organization_id=$1`, organizationID).Scan(&stagedAudit, &authenticatedAudit); err != nil || stagedAudit != 1 || authenticatedAudit != 1 {
		t.Fatalf("audit staged=%d authenticated=%d error=%v", stagedAudit, authenticatedAudit, err)
	}
}

func TestPostgresProductionLocalLifecycle(t *testing.T) {
	adminDSN, appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN")), strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	adminDB := openIntegrationDB(t, ctx, adminDSN)
	defer adminDB.Close()
	if err := ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openIntegrationDB(t, ctx, appDSN)
	defer appDB.Close()
	store, _ := New(appDB)
	organizationID, _ := randomID("prod-lifecycle-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Production Local Lifecycle"}); err != nil {
		t.Fatal(err)
	}
	entries := []string{"password password password", "correct horse battery staple"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, _ := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "integration-reviewed", Version: "2026-08-30",
		ContentDigest: digest, EntryCount: len(entries)}, entries)
	service, _ := localmanaged.NewService(blocklist, 2)
	provider, _ := localmanaged.NewProvider(store, service)
	now := time.Now().UTC().Truncate(time.Microsecond)
	type accountFixture struct {
		id, username, subject, passwordText string
		password                            *localmanaged.Password
		result                              localmanaged.AuthenticationResult
	}
	accounts := []accountFixture{
		{id: organizationID + "-admin-one", username: "admin.one", subject: "prod-admin-one", passwordText: "production lifecycle password one 2026"},
		{id: organizationID + "-admin-two", username: "admin.two", subject: "prod-admin-two", passwordText: "production lifecycle password two 2026"},
		{id: organizationID + "-admin-three", username: "admin.three", subject: "prod-admin-three", passwordText: "production lifecycle password three 2026"},
	}
	for index := range accounts {
		account := &accounts[index]
		account.password, _ = localmanaged.NewPassword([]byte(account.passwordText))
		defer account.password.Destroy()
		request := localmanaged.StageAccountRequest{SchemaVersion: localmanaged.SchemaVersion, OrganizationID: organizationID,
			AccountID: account.id, Username: account.username, ApplicationSubject: account.subject,
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Password: account.password, RequestedAt: now.Add(time.Duration(index) * time.Second)}
		if _, err := provider.StageAccount(ctx, request); err != nil {
			t.Fatal(err)
		}
		if _, err := adminDB.ExecContext(ctx, `UPDATE web_production_local_accounts SET state='ACTIVE',activated_at=$3,updated_at=$3
			WHERE organization_id=$1 AND account_id=$2`, organizationID, account.id, now.Add(4*time.Second)); err != nil {
			t.Fatal(err)
		}
		source, _ := localmanaged.DigestLoginSource(netip.AddrFrom4([4]byte{192, 0, 2, byte(50 + index)}))
		authenticated, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
			OrganizationID: organizationID, Username: account.username, Password: account.password, SourceDigest: source,
			RequestedAt: now.Add(time.Duration(5+index) * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		account.result = authenticated
	}
	oldThirdSession := accounts[2].result.CustodyReference
	newThirdPassword, _ := localmanaged.NewPassword([]byte("production lifecycle replacement password three 2026"))
	defer newThirdPassword.Destroy()
	_, intentDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	change := localmanaged.PasswordChangeRequest{SchemaVersion: localmanaged.SchemaVersion, RequestID: "change-admin-three-password",
		OrganizationID: organizationID, AccountID: accounts[2].id, Username: accounts[2].username,
		ApplicationSubject: accounts[2].subject, IntentDigest: intentDigest,
		SourceDigest: strings.Repeat("7", 96), ExpectedCredentialVersion: 1, ExpectedLifecycleVersion: 1,
		ExpectedRevocationVersion: 1, CurrentPassword: accounts[2].password, NewPassword: newThirdPassword,
		RequestedAt: now.Add(9 * time.Second)}
	changedPasswordResult, err := provider.ChangePassword(ctx, change)
	if err != nil || changedPasswordResult.CustodyReference.Version != 2 || changedPasswordResult.Principal.RevocationVersion != 2 {
		t.Fatalf("password change=%+v error=%v", changedPasswordResult, err)
	}
	if err := provider.ValidateSession(ctx, webaccess.CustodyAuthority{ProviderID: localmanaged.AdapterName, OrganizationID: organizationID},
		oldThirdSession); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("old password-change session remained valid: %v", err)
	}
	replayedPasswordResult, err := provider.ChangePassword(ctx, change)
	if err != nil || replayedPasswordResult.CustodyReference.Version != 2 {
		t.Fatalf("password change replay=%+v error=%v", replayedPasswordResult, err)
	}
	_, changedIntent, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	changedRequest := change
	changedRequest.IntentDigest = changedIntent
	if _, err := provider.ChangePassword(ctx, changedRequest); !errors.Is(err, webaccess.ErrConflict) {
		t.Fatalf("changed password request replay error=%v", err)
	}
	reusedIntent := change
	reusedIntent.RequestID = "different-request-same-intent"
	if _, err := provider.ChangePassword(ctx, reusedIntent); !errors.Is(err, webaccess.ErrConflict) {
		t.Fatalf("reused password intent error=%v", err)
	}
	_, reuseDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	reuse := change
	reuse.RequestID, reuse.IntentDigest = "reuse-current-password", reuseDigest
	reuse.ExpectedCredentialVersion, reuse.ExpectedLifecycleVersion, reuse.ExpectedRevocationVersion = 2, 2, 2
	reuse.CurrentPassword, reuse.NewPassword, reuse.RequestedAt = newThirdPassword, newThirdPassword, now.Add(10*time.Second)
	if _, err := provider.ChangePassword(ctx, reuse); !errors.Is(err, localmanaged.ErrPasswordReused) {
		t.Fatalf("reused current password error=%v", err)
	}
	newSource, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.80"))
	accounts[2].result, err = provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: accounts[2].username, Password: newThirdPassword, SourceDigest: newSource,
		RequestedAt: now.Add(11 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	preRecoverySession := accounts[2].result.CustodyReference
	recoveryBearer, recoveryDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	beginRecovery := localmanaged.RecoveryProvisionRequest{SchemaVersion: localmanaged.SchemaVersion,
		RequestID: "begin-admin-three-recovery", OrganizationID: organizationID, ActorAccountID: accounts[0].id,
		ActorSubject: accounts[0].subject, ExpectedActorCredentialVersion: 1, ExpectedActorLifecycleVersion: 1,
		ExpectedActorRevocationVersion: 1, TargetAccountID: accounts[2].id, ExpectedTargetLifecycleVersion: 2,
		RecoveryDigest: recoveryDigest, RequestedAt: now.Add(20 * time.Second), RecoveryExpiresAt: now.Add(20*time.Second + localmanaged.RecoveryTTL)}
	begun, err := provider.BeginRecovery(ctx, beginRecovery)
	if err != nil || begun.Principal.State != localmanaged.AccountRecoveryPending || begun.Principal.CredentialVersion != 3 {
		t.Fatalf("begin recovery=%+v error=%v", begun, err)
	}
	if replay, err := provider.BeginRecovery(ctx, beginRecovery); err != nil || !replay.Replayed {
		t.Fatalf("begin recovery replay=%+v error=%v", replay, err)
	}
	changedBegin := beginRecovery
	changedBegin.RecoveryExpiresAt = changedBegin.RecoveryExpiresAt.Add(-time.Second)
	if _, err := provider.BeginRecovery(ctx, changedBegin); !errors.Is(err, webaccess.ErrConflict) {
		t.Fatalf("changed recovery begin error=%v", err)
	}
	if err := provider.ValidateSession(ctx, webaccess.CustodyAuthority{ProviderID: localmanaged.AdapterName, OrganizationID: organizationID},
		preRecoverySession); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("pre-recovery session remained valid: %v", err)
	}
	wrongRecovery, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	recoveredPassword, _ := localmanaged.NewPassword([]byte("production recovered password three 2026"))
	defer recoveredPassword.Destroy()
	wrongCompletion := localmanaged.RecoveryCompletionRequest{SchemaVersion: localmanaged.SchemaVersion,
		RequestID: "wrong-admin-three-recovery", OrganizationID: organizationID, AccountID: accounts[2].id,
		Username: accounts[2].username, ExpectedCredentialVersion: 3, ExpectedLifecycleVersion: 3,
		ExpectedRevocationVersion: 3, Recovery: wrongRecovery, NewPassword: recoveredPassword, RequestedAt: now.Add(21 * time.Second)}
	if _, err := provider.CompleteRecovery(ctx, wrongCompletion); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong recovery capability error=%v", err)
	}
	completion := wrongCompletion
	completion.RequestID, completion.Recovery, completion.RequestedAt = "complete-admin-three-recovery", recoveryBearer, now.Add(22*time.Second)
	completed, err := provider.CompleteRecovery(ctx, completion)
	if err != nil || completed.Principal.State != localmanaged.AccountActive || completed.Principal.CredentialVersion != 4 {
		t.Fatalf("complete recovery=%+v error=%v", completed, err)
	}
	if replay, err := provider.CompleteRecovery(ctx, completion); err != nil || !replay.Replayed || replay.Principal.CredentialVersion != 4 {
		t.Fatalf("complete recovery replay=%+v error=%v", replay, err)
	}
	recoveredSource, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.81"))
	accounts[2].result, err = provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: accounts[2].username, Password: recoveredPassword,
		SourceDigest: recoveredSource, RequestedAt: now.Add(23 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	request := localmanaged.LifecycleRequest{SchemaVersion: localmanaged.SchemaVersion, RequestID: "disable-admin-two",
		OrganizationID: organizationID, ActorAccountID: accounts[0].id, ActorSubject: accounts[0].subject,
		ExpectedActorCredentialVersion: 1, ExpectedActorLifecycleVersion: 1, ExpectedActorRevocationVersion: 1,
		TargetAccountID: accounts[1].id, ExpectedTargetLifecycleVersion: 1, Action: localmanaged.LifecycleDisable,
		RequestedAt: now.Add(10 * time.Second)}
	disabled, err := provider.ApplyLifecycle(ctx, request)
	if err != nil || disabled.Principal.State != localmanaged.AccountDisabled || disabled.Principal.CredentialVersion != 2 || disabled.Replayed {
		t.Fatalf("disable=%+v error=%v", disabled, err)
	}
	replayed, err := provider.ApplyLifecycle(ctx, request)
	if err != nil || !replayed.Replayed || replayed.Principal.AccountID != disabled.Principal.AccountID ||
		replayed.Principal.LifecycleVersion != disabled.Principal.LifecycleVersion {
		t.Fatalf("disable replay=%+v error=%v", replayed, err)
	}
	changed := request
	changed.Action = localmanaged.LifecycleRemove
	if _, err := provider.ApplyLifecycle(ctx, changed); !errors.Is(err, webaccess.ErrConflict) {
		t.Fatalf("changed request replay error=%v", err)
	}
	if err := provider.ValidateSession(ctx, webaccess.CustodyAuthority{ProviderID: localmanaged.AdapterName, OrganizationID: organizationID},
		accounts[1].result.CustodyReference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("disabled session remained valid: %v", err)
	}
	disabledRecoveryBearer, disabledRecoveryDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	disabledBegin := localmanaged.RecoveryProvisionRequest{SchemaVersion: localmanaged.SchemaVersion,
		RequestID: "begin-disabled-admin-two-recovery", OrganizationID: organizationID, ActorAccountID: accounts[0].id,
		ActorSubject: accounts[0].subject, ExpectedActorCredentialVersion: 1, ExpectedActorLifecycleVersion: 1,
		ExpectedActorRevocationVersion: 1, TargetAccountID: accounts[1].id, ExpectedTargetLifecycleVersion: 2,
		RecoveryDigest: disabledRecoveryDigest, RequestedAt: now.Add(24 * time.Second),
		RecoveryExpiresAt: now.Add(24*time.Second + localmanaged.RecoveryTTL)}
	if begun, err := provider.BeginRecovery(ctx, disabledBegin); err != nil || begun.Principal.State != localmanaged.AccountRecoveryPending {
		t.Fatalf("disabled recovery begin=%+v error=%v", begun, err)
	}
	disabledRecoveredPassword, _ := localmanaged.NewPassword([]byte("production disabled recovered password two 2026"))
	defer disabledRecoveredPassword.Destroy()
	disabledCompletion := localmanaged.RecoveryCompletionRequest{SchemaVersion: localmanaged.SchemaVersion,
		RequestID: "complete-disabled-admin-two-recovery", OrganizationID: organizationID, AccountID: accounts[1].id,
		Username: accounts[1].username, ExpectedCredentialVersion: 3, ExpectedLifecycleVersion: 3,
		ExpectedRevocationVersion: 3, Recovery: disabledRecoveryBearer, NewPassword: disabledRecoveredPassword,
		RequestedAt: now.Add(25 * time.Second)}
	if completed, err := provider.CompleteRecovery(ctx, disabledCompletion); err != nil || completed.Principal.State != localmanaged.AccountDisabled {
		t.Fatalf("disabled recovery restored wrong state=%+v error=%v", completed, err)
	}
	remove := request
	remove.RequestID, remove.Action, remove.ExpectedTargetLifecycleVersion, remove.RequestedAt =
		"remove-admin-two", localmanaged.LifecycleRemove, 4, now.Add(31*time.Second)
	removed, err := provider.ApplyLifecycle(ctx, remove)
	if err != nil || removed.Principal.State != localmanaged.AccountRemoved || removed.Principal.CredentialVersion != 5 {
		t.Fatalf("remove=%+v error=%v", removed, err)
	}
	var verifierErased bool
	if err := adminDB.QueryRowContext(ctx, `SELECT verifier_digest IS NULL AND verifier_salt IS NULL FROM web_production_local_accounts
		WHERE organization_id=$1 AND account_id=$2`, organizationID, accounts[1].id).Scan(&verifierErased); err != nil || !verifierErased {
		t.Fatalf("removed verifier erased=%v error=%v", verifierErased, err)
	}

	requests := []localmanaged.LifecycleRequest{
		{SchemaVersion: localmanaged.SchemaVersion, RequestID: "concurrent-disable-three", OrganizationID: organizationID,
			ActorAccountID: accounts[0].id, ActorSubject: accounts[0].subject, ExpectedActorCredentialVersion: 1,
			ExpectedActorLifecycleVersion: 1, ExpectedActorRevocationVersion: 1, TargetAccountID: accounts[2].id,
			ExpectedTargetLifecycleVersion: 4, Action: localmanaged.LifecycleDisable, RequestedAt: now.Add(32 * time.Second)},
		{SchemaVersion: localmanaged.SchemaVersion, RequestID: "concurrent-disable-one", OrganizationID: organizationID,
			ActorAccountID: accounts[2].id, ActorSubject: accounts[2].subject, ExpectedActorCredentialVersion: 4,
			ExpectedActorLifecycleVersion: 4, ExpectedActorRevocationVersion: 4, TargetAccountID: accounts[0].id,
			ExpectedTargetLifecycleVersion: 1, Action: localmanaged.LifecycleDisable, RequestedAt: now.Add(12 * time.Second)},
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wait sync.WaitGroup
	for _, candidate := range requests {
		candidate := candidate
		wait.Add(1)
		go func() { defer wait.Done(); <-start; _, err := provider.ApplyLifecycle(ctx, candidate); results <- err }()
	}
	close(start)
	wait.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent final-admin protection successes=%d want=1", successes)
	}
	var active, receipts, recoveryReceipts int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM web_production_local_accounts WHERE organization_id=$1 AND state='ACTIVE'`, organizationID).Scan(&active); err != nil || active != 1 {
		t.Fatalf("active administrators=%d error=%v", active, err)
	}
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM web_production_local_lifecycle_receipts WHERE organization_id=$1`, organizationID).Scan(&receipts); err != nil || receipts != 3 {
		t.Fatalf("lifecycle receipts=%d error=%v", receipts, err)
	}
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM web_production_local_recovery_receipts WHERE organization_id=$1`, organizationID).Scan(&recoveryReceipts); err != nil || recoveryReceipts != 4 {
		t.Fatalf("recovery receipts=%d error=%v", recoveryReceipts, err)
	}
	var unsafeText string
	_ = adminDB.QueryRowContext(ctx, `SELECT coalesce(string_agg(value,' '),'') FROM (
		SELECT request_json::text || outcome_json::text AS value FROM web_production_local_lifecycle_receipts WHERE organization_id=$1
		UNION ALL SELECT request_json::text || outcome_json::text FROM web_production_local_credential_receipts WHERE organization_id=$1
		UNION ALL SELECT request_json::text || outcome_json::text FROM web_production_local_recovery_receipts WHERE organization_id=$1
	) receipts`, organizationID).Scan(&unsafeText)
	for _, account := range accounts {
		if strings.Contains(unsafeText, account.passwordText) {
			t.Fatal("lifecycle receipt contains password material")
		}
	}
}
