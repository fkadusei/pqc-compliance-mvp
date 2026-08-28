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
