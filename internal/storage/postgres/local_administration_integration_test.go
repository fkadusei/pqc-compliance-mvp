//go:build postgres_integration

package postgres

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresGovernedLocalAdministratorMutations(t *testing.T) {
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
	organizationID, _ := randomID("local-admin-ui-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Governed Local Administration"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	activate := func(accountID, username, subject, passwordText string, offset time.Duration) localpassword.AccountStatus {
		activation, digest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
		if _, err := provider.Provision(ctx, localpassword.ProvisionRequest{SchemaVersion: localpassword.SchemaVersion,
			OrganizationID: organizationID, AccountID: accountID, Username: username, ApplicationSubject: subject,
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, ActivationDigest: digest,
			RequestedAt: now.Add(offset), ActivationExpiresAt: now.Add(offset + localpassword.ActivationTTL)}); err != nil {
			t.Fatal(err)
		}
		password, _ := localpassword.NewPassword([]byte(passwordText))
		defer password.Destroy()
		if _, err := provider.Activate(ctx, localpassword.ActivationRequest{SchemaVersion: localpassword.SchemaVersion,
			OrganizationID: organizationID, Username: username, Activation: activation, NewPassword: password,
			RequestedAt: now.Add(offset + time.Second)}); err != nil {
			t.Fatal(err)
		}
		status, _ := provider.AccountStatus(ctx, organizationID, accountID)
		return status
	}
	actorOne := activate(organizationID+"-one", "admin.one", "admin-one", "governed admin one password 2026", 0)
	actorTwo := activate(organizationID+"-two", "admin.two", "admin-two", "governed admin two password 2026", 2*time.Second)
	if values, err := provider.ListAdministrators(ctx, organizationID, 100); err != nil || len(values) != 2 {
		t.Fatalf("list=%+v error=%v", values, err)
	}
	activationThree, digestThree, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	add := localpassword.AdministratorMutationRequest{SchemaVersion: localpassword.SchemaVersion, OrganizationID: organizationID,
		RequestID: "add-admin-three", Action: localpassword.AdministratorAdd, ActorAccountID: actorOne.AccountID,
		ActorSubject: actorOne.ApplicationSubject, ExpectedActorCredentialVersion: actorOne.CredentialVersion,
		ExpectedActorLifecycleVersion: actorOne.LifecycleVersion, ExpectedActorRevocationVersion: actorOne.RevocationVersion,
		TargetAccountID: organizationID + "-three", TargetUsername: "admin.three", TargetSubject: "admin-three",
		ActivationDigest: digestThree, RequestedAt: now.Add(5 * time.Second), ActivationExpiresAt: now.Add(5*time.Second + localpassword.ActivationTTL)}
	added, err := provider.ApplyAdministratorMutation(ctx, add)
	if err != nil || added.Replayed || added.Status.State != localpassword.AccountPendingActivation {
		t.Fatalf("added=%+v error=%v", added, err)
	}
	replay, err := provider.ApplyAdministratorMutation(ctx, add)
	if err != nil || !replay.Replayed || replay.Status != added.Status {
		t.Fatalf("replay=%+v error=%v", replay, err)
	}
	changed := add
	changed.TargetSubject = "changed-subject"
	if _, err := provider.ApplyAdministratorMutation(ctx, changed); !errors.Is(err, webaccess.ErrConflict) {
		t.Fatalf("changed replay error=%v", err)
	}
	passwordThree, _ := localpassword.NewPassword([]byte("governed admin three password 2026"))
	if _, err := provider.Activate(ctx, localpassword.ActivationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.three", Activation: activationThree, NewPassword: passwordThree,
		RequestedAt: now.Add(6 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	passwordThree.Destroy()
	actorThree, _ := provider.AccountStatus(ctx, organizationID, add.TargetAccountID)
	disableTwo := localpassword.AdministratorMutationRequest{SchemaVersion: localpassword.SchemaVersion, OrganizationID: organizationID,
		RequestID: "disable-admin-two", Action: localpassword.AdministratorDisable, ActorAccountID: actorOne.AccountID,
		ActorSubject: actorOne.ApplicationSubject, ExpectedActorCredentialVersion: actorOne.CredentialVersion,
		ExpectedActorLifecycleVersion: actorOne.LifecycleVersion, ExpectedActorRevocationVersion: actorOne.RevocationVersion,
		TargetAccountID: actorTwo.AccountID, ExpectedTargetLifecycleVersion: actorTwo.LifecycleVersion, RequestedAt: now.Add(7 * time.Second)}
	disabled, err := provider.ApplyAdministratorMutation(ctx, disableTwo)
	if err != nil || disabled.Status.State != localpassword.AccountDisabled {
		t.Fatalf("disabled=%+v error=%v", disabled, err)
	}
	removeTwo := disableTwo
	removeTwo.RequestID, removeTwo.Action, removeTwo.ExpectedTargetLifecycleVersion = "remove-admin-two", localpassword.AdministratorRemove, disabled.Status.LifecycleVersion
	removeTwo.RequestedAt = now.Add(8 * time.Second)
	removed, err := provider.ApplyAdministratorMutation(ctx, removeTwo)
	if err != nil || removed.Status.State != localpassword.AccountRemoved {
		t.Fatalf("removed=%+v error=%v", removed, err)
	}
	requests := []localpassword.AdministratorMutationRequest{
		{SchemaVersion: localpassword.SchemaVersion, OrganizationID: organizationID, RequestID: "race-disable-three",
			Action: localpassword.AdministratorDisable, ActorAccountID: actorOne.AccountID, ActorSubject: actorOne.ApplicationSubject,
			ExpectedActorCredentialVersion: actorOne.CredentialVersion, ExpectedActorLifecycleVersion: actorOne.LifecycleVersion,
			ExpectedActorRevocationVersion: actorOne.RevocationVersion, TargetAccountID: actorThree.AccountID,
			ExpectedTargetLifecycleVersion: actorThree.LifecycleVersion, RequestedAt: now.Add(9 * time.Second)},
		{SchemaVersion: localpassword.SchemaVersion, OrganizationID: organizationID, RequestID: "race-disable-one",
			Action: localpassword.AdministratorDisable, ActorAccountID: actorThree.AccountID, ActorSubject: actorThree.ApplicationSubject,
			ExpectedActorCredentialVersion: actorThree.CredentialVersion, ExpectedActorLifecycleVersion: actorThree.LifecycleVersion,
			ExpectedActorRevocationVersion: actorThree.RevocationVersion, TargetAccountID: actorOne.AccountID,
			ExpectedTargetLifecycleVersion: actorOne.LifecycleVersion, RequestedAt: now.Add(9 * time.Second)},
	}
	var successes int
	var mutex sync.Mutex
	var wait sync.WaitGroup
	start := make(chan struct{})
	for _, request := range requests {
		request := request
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			if _, err := provider.ApplyAdministratorMutation(ctx, request); err == nil {
				mutex.Lock()
				successes++
				mutex.Unlock()
			}
		}()
	}
	close(start)
	wait.Wait()
	if successes != 1 {
		t.Fatalf("concurrent peer disable successes=%d want=1", successes)
	}
	var active int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM web_local_accounts WHERE organization_id=$1 AND state='ACTIVE'`, organizationID).Scan(&active); err != nil || active != 1 {
		t.Fatalf("active administrators=%d error=%v", active, err)
	}
	var persisted string
	if err := adminDB.QueryRowContext(ctx, `SELECT coalesce(string_agg(row_to_json(v)::text,' '),'') FROM (
		SELECT row_to_json(m) FROM web_local_administrator_mutations m WHERE organization_id=$1
		UNION ALL SELECT row_to_json(e) FROM audit_events e WHERE organization_id=$1) v`, organizationID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{activationThree.Reveal(), "governed admin one password 2026", "governed admin two password 2026", "governed admin three password 2026"} {
		if strings.Contains(persisted, forbidden) {
			t.Fatal("administrator mutation persistence contains forbidden credential material")
		}
	}
	var direct int
	if err := appDB.QueryRowContext(ctx, `SELECT count(*) FROM web_local_administrator_mutations`).Scan(&direct); err != nil || direct != 0 {
		t.Fatalf("default RLS count=%d error=%v", direct, err)
	}
}
