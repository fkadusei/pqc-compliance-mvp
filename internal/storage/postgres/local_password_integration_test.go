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

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresLocalEvaluationIdentityLifecycle(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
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
	provider, err := localpassword.New(webaccess.ModeEvaluation, store)
	if err != nil {
		t.Fatal(err)
	}
	organizationID, _ := randomID("local-id-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Local Identity Integration"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	activationOne, digestOne, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	provisionOne := localpassword.ProvisionRequest{SchemaVersion: localpassword.SchemaVersion, OrganizationID: organizationID,
		AccountID: organizationID + "-admin-one", Username: "admin.one", ApplicationSubject: "admin-one",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, ActivationDigest: digestOne, RequestedAt: now,
		ActivationExpiresAt: now.Add(localpassword.ActivationTTL)}
	if principal, err := provider.Provision(ctx, provisionOne); err != nil || principal.State != localpassword.AccountPendingActivation {
		t.Fatalf("principal=%+v error=%v", principal, err)
	}
	if _, err := provider.Provision(ctx, provisionOne); err != nil {
		t.Fatalf("exact provisioning retry error=%v", err)
	}
	changedProvision := provisionOne
	changedProvision.ApplicationSubject = "different-admin"
	if _, err := provider.Provision(ctx, changedProvision); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed provisioning error=%v", err)
	}
	replacementActivation, replacementDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	reissued := provisionOne
	reissued.ActivationDigest = replacementDigest
	reissued.RequestedAt = now.Add(500 * time.Millisecond)
	reissued.ActivationExpiresAt = reissued.RequestedAt.Add(localpassword.ActivationTTL)
	if _, err := provider.Provision(ctx, reissued); err != nil {
		t.Fatalf("activation reissue error=%v", err)
	}
	stalePassword, _ := localpassword.NewPassword([]byte("stale activation password canary 2026"))
	if _, err := provider.Activate(ctx, localpassword.ActivationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.one", Activation: activationOne, NewPassword: stalePassword,
		RequestedAt: now.Add(750 * time.Millisecond)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("stale activation error=%v", err)
	}
	stalePassword.Destroy()

	passwordText := "local-admin-password-canary-2026"
	var successes int
	var mutex sync.Mutex
	var wait sync.WaitGroup
	start := make(chan struct{})
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			password, _ := localpassword.NewPassword([]byte(passwordText))
			defer password.Destroy()
			<-start
			if _, err := provider.Activate(ctx, localpassword.ActivationRequest{SchemaVersion: localpassword.SchemaVersion,
				OrganizationID: organizationID, Username: "admin.one", Activation: replacementActivation, NewPassword: password, RequestedAt: now.Add(time.Second)}); err == nil {
				mutex.Lock()
				successes++
				mutex.Unlock()
			}
		}()
	}
	close(start)
	wait.Wait()
	if successes != 1 {
		t.Fatalf("activation successes=%d want=1", successes)
	}
	replayPassword, _ := localpassword.NewPassword([]byte(passwordText))
	defer replayPassword.Destroy()
	if _, err := provider.Activate(ctx, localpassword.ActivationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.one", Activation: replacementActivation, NewPassword: replayPassword, RequestedAt: now.Add(2 * time.Second)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("activation replay error=%v", err)
	}

	activationTwo, digestTwo, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	provisionTwo := localpassword.ProvisionRequest{SchemaVersion: localpassword.SchemaVersion, OrganizationID: organizationID,
		AccountID: organizationID + "-admin-two", Username: "admin.two", ApplicationSubject: "admin-two",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, ActivationDigest: digestTwo, RequestedAt: now.Add(3 * time.Second),
		ActivationExpiresAt: now.Add(3*time.Second + localpassword.ActivationTTL)}
	if _, err := provider.Provision(ctx, provisionTwo); err != nil {
		t.Fatal(err)
	}
	secondPasswordText := "second-local-admin-passphrase-2026"
	secondPassword, _ := localpassword.NewPassword([]byte(secondPasswordText))
	if _, err := provider.Activate(ctx, localpassword.ActivationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.two", Activation: activationTwo, NewPassword: secondPassword,
		RequestedAt: now.Add(4 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	secondPassword.Destroy()

	source, _ := localpassword.DigestLoginSource(netip.MustParseAddr("127.0.0.1"))
	loginPassword, _ := localpassword.NewPassword([]byte(passwordText))
	defer loginPassword.Destroy()
	result, err := provider.Authenticate(ctx, localpassword.AuthenticationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "ADMIN.ONE", Password: loginPassword, SourceDigest: source, RequestedAt: now.Add(5 * time.Second)})
	if err != nil || localpassword.ValidateAuthenticationResult(result) != nil || result.Principal.Subject != "admin-one" {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	keyValue, keyDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	_ = keyValue
	authority := webaccess.CustodyAuthority{OrganizationID: organizationID, SessionKey: keyDigest, ProviderID: localpassword.AdapterName}
	if err := provider.ValidateSession(ctx, authority, result.CustodyReference); err != nil {
		t.Fatal(err)
	}
	wrongReference := result.CustodyReference
	wrongReference.Version++
	if err := provider.ValidateSession(ctx, authority, wrongReference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong reference error=%v", err)
	}
	resolved, err := provider.ResolveSession(ctx, organizationID, "admin-one")
	if err != nil || resolved.Subject != "admin-one" || len(resolved.Roles) != 1 || resolved.Roles[0] != webaccess.RoleOrganizationAdministrator {
		t.Fatalf("resolved=%+v error=%v", resolved, err)
	}

	wrongPassword, _ := localpassword.NewPassword([]byte("wrong local admin passphrase 2026"))
	defer wrongPassword.Destroy()
	for index := 0; index < 5; index++ {
		_, err = provider.Authenticate(ctx, localpassword.AuthenticationRequest{SchemaVersion: localpassword.SchemaVersion,
			OrganizationID: organizationID, Username: "admin.one", Password: wrongPassword, SourceDigest: source,
			RequestedAt: now.Add(time.Duration(10+index) * time.Second)})
		if !errors.Is(err, webaccess.ErrUnauthenticated) {
			t.Fatalf("failure %d error=%v", index, err)
		}
	}
	_, blockedErr := provider.Authenticate(ctx, localpassword.AuthenticationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.one", Password: loginPassword, SourceDigest: source, RequestedAt: now.Add(time.Minute)})
	if !errors.Is(blockedErr, webaccess.ErrUnauthenticated) {
		t.Fatalf("blocked correct password error=%v", blockedErr)
	}
	if _, err := provider.Authenticate(ctx, localpassword.AuthenticationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.one", Password: loginPassword, SourceDigest: source, RequestedAt: now.Add(6 * time.Minute)}); err != nil {
		t.Fatalf("post-block authentication error=%v", err)
	}
	_, unknownErr := provider.Authenticate(ctx, localpassword.AuthenticationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "unknown.user", Password: wrongPassword, SourceDigest: source, RequestedAt: now.Add(7 * time.Minute)})
	if !errors.Is(unknownErr, webaccess.ErrUnauthenticated) || unknownErr.Error() != blockedErr.Error() {
		t.Fatalf("unknown=%v blocked=%v", unknownErr, blockedErr)
	}

	for _, table := range []string{"web_local_accounts", "web_local_principals", "web_local_login_sources"} {
		var count int
		if err := appDB.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("RLS table=%s count=%d error=%v", table, count, err)
		}
	}
	var storedText string
	if err := adminDB.QueryRowContext(ctx, `SELECT coalesce(string_agg(row_to_json(v)::text,' '),'') FROM (
		SELECT row_to_json(a) FROM web_local_accounts a WHERE organization_id=$1
		UNION ALL SELECT row_to_json(p) FROM web_local_principals p WHERE organization_id=$1
		UNION ALL SELECT row_to_json(s) FROM web_local_login_sources s WHERE organization_id=$1
		UNION ALL SELECT row_to_json(e) FROM audit_events e WHERE organization_id=$1
	) v`, organizationID).Scan(&storedText); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{passwordText, secondPasswordText, activationOne.Reveal(), replacementActivation.Reveal(), activationTwo.Reveal()} {
		if strings.Contains(storedText, forbidden) {
			t.Fatal("local identity persistence contains forbidden bearer material")
		}
	}
	var activeAdmins int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM web_local_accounts WHERE organization_id=$1 AND state='ACTIVE'`, organizationID).Scan(&activeAdmins); err != nil || activeAdmins != 2 {
		t.Fatalf("active administrators=%d error=%v", activeAdmins, err)
	}
}

func TestPostgresLocalAccountLifecycleCore(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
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
	provider, _ := localpassword.New(webaccess.ModeEvaluation, store)
	organizationID, _ := randomID("local-life-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Local Lifecycle Integration"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	activate := func(accountID, username, subject, passwordText string, offset time.Duration) localpassword.AuthenticationResult {
		activation, digest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
		request := localpassword.ProvisionRequest{SchemaVersion: localpassword.SchemaVersion, OrganizationID: organizationID,
			AccountID: accountID, Username: username, ApplicationSubject: subject,
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, ActivationDigest: digest,
			RequestedAt: now.Add(offset), ActivationExpiresAt: now.Add(offset + localpassword.ActivationTTL)}
		if _, err := provider.Provision(ctx, request); err != nil {
			t.Fatal(err)
		}
		password, _ := localpassword.NewPassword([]byte(passwordText))
		defer password.Destroy()
		result, err := provider.Activate(ctx, localpassword.ActivationRequest{SchemaVersion: localpassword.SchemaVersion,
			OrganizationID: organizationID, Username: username, Activation: activation, NewPassword: password,
			RequestedAt: now.Add(offset + time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	accountOne := organizationID + "-one"
	accountTwo := organizationID + "-two"
	passwordOne := "lifecycle-first-password-canary-2026"
	passwordTwo := "lifecycle-second-password-canary-2026"
	resultOne := activate(accountOne, "admin.one", "admin-one", passwordOne, 0)
	_ = activate(accountTwo, "admin.two", "admin-two", passwordTwo, 2*time.Second)
	statusOne, err := provider.AccountStatus(ctx, organizationID, accountOne)
	if err != nil || statusOne.State != localpassword.AccountActive || statusOne.CredentialVersion != 1 || statusOne.LifecycleVersion != 2 {
		t.Fatalf("initial status=%+v error=%v", statusOne, err)
	}
	_, sessionDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	authority := webaccess.CustodyAuthority{OrganizationID: organizationID, SessionKey: sessionDigest, ProviderID: localpassword.AdapterName}
	if err := provider.ValidateSession(ctx, authority, resultOne.CustodyReference); err != nil {
		t.Fatal(err)
	}
	source, _ := localpassword.DigestLoginSource(netip.MustParseAddr("127.0.0.8"))
	reuseCurrent, _ := localpassword.NewPassword([]byte(passwordOne))
	reuseNext, _ := localpassword.NewPassword([]byte(passwordOne))
	if _, err := provider.ChangePassword(ctx, localpassword.PasswordChangeRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, AccountID: accountOne, Username: "admin.one", ApplicationSubject: "admin-one",
		CurrentPassword: reuseCurrent, NewPassword: reuseNext, SourceDigest: source,
		ExpectedCredentialVersion: 1, ExpectedLifecycleVersion: 2, RequestedAt: now.Add(4500 * time.Millisecond)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("password reuse error=%v", err)
	}
	reuseCurrent.Destroy()
	reuseNext.Destroy()
	currentPassword, _ := localpassword.NewPassword([]byte(passwordOne))
	changedPasswordText := "changed-local-password-canary-2026"
	changedPassword, _ := localpassword.NewPassword([]byte(changedPasswordText))
	changed, err := provider.ChangePassword(ctx, localpassword.PasswordChangeRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, AccountID: accountOne, Username: "admin.one", ApplicationSubject: "admin-one",
		CurrentPassword: currentPassword, NewPassword: changedPassword, SourceDigest: source,
		ExpectedCredentialVersion: 1, ExpectedLifecycleVersion: 2, RequestedAt: now.Add(5 * time.Second)})
	currentPassword.Destroy()
	changedPassword.Destroy()
	if err != nil || changed.CustodyReference.Version != 2 {
		t.Fatalf("changed=%+v error=%v", changed, err)
	}
	if err := provider.ValidateSession(ctx, authority, resultOne.CustodyReference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("old password session remains valid: %v", err)
	}

	recovery, recoveryDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	recoveryPrincipal, err := provider.BeginRecovery(ctx, localpassword.RecoveryProvisionRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, AccountID: accountOne, ExpectedLifecycleVersion: 3, RecoveryDigest: recoveryDigest,
		RequestedAt: now.Add(6 * time.Second), RecoveryExpiresAt: now.Add(6*time.Second + localpassword.ActivationTTL)})
	if err != nil || recoveryPrincipal.State != localpassword.AccountRecoveryPending || recoveryPrincipal.RevocationVersion != 3 {
		t.Fatalf("recovery principal=%+v error=%v", recoveryPrincipal, err)
	}
	wrongRecovery, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	recoveryPasswordText := "recovered-local-password-canary-2026"
	wrongRecoveryPassword, _ := localpassword.NewPassword([]byte(recoveryPasswordText))
	if _, err := provider.CompleteRecovery(ctx, localpassword.RecoveryRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.one", Recovery: wrongRecovery, NewPassword: wrongRecoveryPassword,
		RequestedAt: now.Add(7 * time.Second)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong recovery error=%v", err)
	}
	wrongRecoveryPassword.Destroy()
	recoveryPassword, _ := localpassword.NewPassword([]byte(recoveryPasswordText))
	recovered, err := provider.CompleteRecovery(ctx, localpassword.RecoveryRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.one", Recovery: recovery, NewPassword: recoveryPassword,
		RequestedAt: now.Add(8 * time.Second)})
	recoveryPassword.Destroy()
	if err != nil || recovered.CustodyReference.Version != 3 {
		t.Fatalf("recovered=%+v error=%v", recovered, err)
	}
	replayRecoveryPassword, _ := localpassword.NewPassword([]byte("recovery-replay-password-canary-2026"))
	if _, err := provider.CompleteRecovery(ctx, localpassword.RecoveryRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.one", Recovery: recovery, NewPassword: replayRecoveryPassword,
		RequestedAt: now.Add(8500 * time.Millisecond)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("recovery replay error=%v", err)
	}
	replayRecoveryPassword.Destroy()
	statusOne, _ = provider.AccountStatus(ctx, organizationID, accountOne)
	if statusOne.State != localpassword.AccountActive || statusOne.LifecycleVersion != 5 || statusOne.RevocationVersion != 3 {
		t.Fatalf("recovered status=%+v", statusOne)
	}

	disabled, err := provider.ApplyLifecycle(ctx, localpassword.LifecycleRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, AccountID: accountOne, ExpectedLifecycleVersion: 5, Action: localpassword.LifecycleDisable,
		ActorID: "pqcscan-db", RequestedAt: now.Add(9 * time.Second)})
	if err != nil || disabled.State != localpassword.AccountDisabled {
		t.Fatalf("disabled=%+v error=%v", disabled, err)
	}
	if err := provider.ValidateSession(ctx, authority, recovered.CustodyReference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("disabled account session remains valid: %v", err)
	}
	statusTwo, _ := provider.AccountStatus(ctx, organizationID, accountTwo)
	if _, err := provider.ApplyLifecycle(ctx, localpassword.LifecycleRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, AccountID: accountTwo, ExpectedLifecycleVersion: statusTwo.LifecycleVersion,
		Action: localpassword.LifecycleDisable, ActorID: "pqcscan-db", RequestedAt: now.Add(10 * time.Second)}); !errors.Is(err, ErrConflict) {
		t.Fatalf("final active administrator disable error=%v", err)
	}

	recoveryTwo, recoveryDigestTwo, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	started, err := provider.BeginRecovery(ctx, localpassword.RecoveryProvisionRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, AccountID: accountOne, ExpectedLifecycleVersion: disabled.LifecycleVersion,
		RecoveryDigest: recoveryDigestTwo, RequestedAt: now.Add(11 * time.Second), RecoveryExpiresAt: now.Add(11*time.Second + localpassword.ActivationTTL)})
	if err != nil {
		t.Fatal(err)
	}
	secondRecoveryPassword, _ := localpassword.NewPassword([]byte("recovered-again-local-password-2026"))
	recoveredAgain, err := provider.CompleteRecovery(ctx, localpassword.RecoveryRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.one", Recovery: recoveryTwo, NewPassword: secondRecoveryPassword,
		RequestedAt: now.Add(12 * time.Second)})
	secondRecoveryPassword.Destroy()
	if err != nil || started.State != localpassword.AccountRecoveryPending || recoveredAgain.CustodyReference.Version != 5 {
		t.Fatalf("recovered again=%+v started=%+v error=%v", recoveredAgain, started, err)
	}

	statusOne, _ = provider.AccountStatus(ctx, organizationID, accountOne)
	statusTwo, _ = provider.AccountStatus(ctx, organizationID, accountTwo)
	type lifecycleOutcome struct {
		accountID string
		value     localpassword.Principal
		err       error
	}
	startRace := make(chan struct{})
	outcomes := make(chan lifecycleOutcome, 2)
	for _, candidate := range []localpassword.AccountStatus{statusOne, statusTwo} {
		candidate := candidate
		go func() {
			<-startRace
			value, err := provider.ApplyLifecycle(ctx, localpassword.LifecycleRequest{SchemaVersion: localpassword.SchemaVersion,
				OrganizationID: organizationID, AccountID: candidate.AccountID, ExpectedLifecycleVersion: candidate.LifecycleVersion,
				Action: localpassword.LifecycleDisable, ActorID: "pqcscan-db", RequestedAt: now.Add(13 * time.Second)})
			outcomes <- lifecycleOutcome{accountID: candidate.AccountID, value: value, err: err}
		}()
	}
	close(startRace)
	var winner lifecycleOutcome
	var winners int
	for range 2 {
		outcome := <-outcomes
		if outcome.err == nil {
			winner, winners = outcome, winners+1
		} else if !errors.Is(outcome.err, ErrConflict) {
			t.Fatalf("unexpected concurrent lifecycle error=%v", outcome.err)
		}
	}
	if winners != 1 {
		t.Fatalf("concurrent disable winners=%d", winners)
	}
	removed, err := provider.ApplyLifecycle(ctx, localpassword.LifecycleRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, AccountID: winner.accountID, ExpectedLifecycleVersion: winner.value.LifecycleVersion,
		Action: localpassword.LifecycleRemove, ActorID: "pqcscan-db", RequestedAt: now.Add(14 * time.Second)})
	if err != nil || removed.State != localpassword.AccountRemoved {
		t.Fatalf("removed=%+v error=%v", removed, err)
	}
	var verifierRows int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM web_local_accounts WHERE organization_id=$1 AND account_id=$2
		AND verifier_digest IS NOT NULL`, organizationID, winner.accountID).Scan(&verifierRows); err != nil || verifierRows != 0 {
		t.Fatalf("removed verifier rows=%d error=%v", verifierRows, err)
	}
	for _, forbidden := range []string{changedPasswordText, recoveryPasswordText, recovery.Reveal(), recoveryTwo.Reveal()} {
		var count int
		if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1
			AND position($2 in row_to_json(audit_events)::text)>0`, organizationID, forbidden).Scan(&count); err != nil || count != 0 {
			t.Fatal("local lifecycle audit contains forbidden credential material")
		}
	}
}
