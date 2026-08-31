//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresAdministratorGroupAuthority(t *testing.T) {
	adminDSN, appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN")), strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	adminDB := openIntegrationDB(t, ctx, adminDSN)
	defer adminDB.Close()
	if err := ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openIntegrationDB(t, ctx, appDSN)
	defer appDB.Close()
	store, _ := New(appDB)
	organizationID, _ := randomID("admin-group-")
	otherOrganizationID, _ := randomID("admin-group-other-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	defer cleanupIntegrationOrganization(t, adminDB, otherOrganizationID)
	for _, organization := range []Organization{{ID: organizationID, Name: "Administrator Group Authority"},
		{ID: otherOrganizationID, Name: "Other Administrator Group Authority"}} {
		if err := store.UpsertOrganization(ctx, organization); err != nil {
			t.Fatal(err)
		}
	}

	provider := administratorGroupTestProvider(t, store)
	now := time.Now().UTC().Truncate(time.Microsecond)
	firstID, firstSubject := organizationID+"-admin-one", "group-admin-one"
	secondID, secondSubject := organizationID+"-admin-two", "group-admin-two"
	stageAdministratorGroupTestAccount(t, ctx, provider, organizationID, firstID, "group.admin.one", firstSubject,
		[]webaccess.Role{webaccess.RoleSecurityAnalyst}, "administrator group password one 2026", now)
	stageAdministratorGroupTestAccount(t, ctx, provider, organizationID, secondID, "group.admin.two", secondSubject,
		[]webaccess.Role{webaccess.RoleAuditor}, "administrator group password two 2026", now.Add(time.Second))

	stage := adminauthority.StageGroupRequest{SchemaVersion: adminauthority.SchemaVersion, RequestID: "stage-organization-admins",
		OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID, DisplayName: adminauthority.DefaultDisplayName,
		Source:                adminauthority.Source{Kind: adminauthority.SourceLocalMembership, ProviderID: adminauthority.LocalProviderID},
		InitialLocalAccountID: firstID, InitialLocalSubject: firstSubject, ActorKind: adminauthority.ActorInstaller,
		ActorID: "installer-console", RequestedAt: now.Add(2 * time.Second)}
	staged, err := store.StageAdministratorGroup(ctx, stage)
	if err != nil || staged.Group.State != adminauthority.GroupStaged || staged.Group.Version != 1 ||
		staged.Group.MembershipVersion != 1 || staged.InitialMember == nil || staged.InitialMember.Subject != firstSubject {
		t.Fatalf("stage=%+v error=%v", staged, err)
	}
	replayedStage, err := store.StageAdministratorGroup(ctx, stage)
	if err != nil || !replayedStage.Replayed {
		t.Fatalf("stage replay=%+v error=%v", replayedStage, err)
	}
	changedStage := stage
	changedStage.DisplayName = "Changed Administrators"
	if _, err := store.StageAdministratorGroup(ctx, changedStage); !errors.Is(err, adminauthority.ErrConflict) {
		t.Fatalf("changed stage replay error=%v", err)
	}

	var visible int
	if err := appDB.QueryRowContext(ctx, `SELECT count(*) FROM web_administrator_groups`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("groups visible without tenant=%d error=%v", visible, err)
	}

	addSecond := adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion, RequestID: "add-second-admin",
		OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID, AccountID: secondID, Subject: secondSubject,
		Action: adminauthority.MembershipAdd, ExpectedGroupVersion: 1, ExpectedMembershipVersion: 1,
		ActorKind: adminauthority.ActorInstaller, ActorID: "installer-console", RequestedAt: now.Add(3 * time.Second)}
	stagedAdministratorActor := addSecond
	stagedAdministratorActor.ActorKind, stagedAdministratorActor.ActorID = adminauthority.ActorAdministrator, firstSubject
	if _, err := store.ApplyAdministratorMembership(ctx, stagedAdministratorActor); !errors.Is(err, adminauthority.ErrConflict) {
		t.Fatalf("administrator mutated staged group error=%v", err)
	}
	added, err := store.ApplyAdministratorMembership(ctx, addSecond)
	if err != nil || added.Group.Version != 2 || added.Group.MembershipVersion != 2 || added.Member.State != adminauthority.MembershipActive {
		t.Fatalf("add member=%+v error=%v", added, err)
	}
	if replay, err := store.ApplyAdministratorMembership(ctx, addSecond); err != nil || !replay.Replayed {
		t.Fatalf("add replay=%+v error=%v", replay, err)
	}
	changedAdd := addSecond
	changedAdd.Subject = firstSubject
	if _, err := store.ApplyAdministratorMembership(ctx, changedAdd); !errors.Is(err, adminauthority.ErrConflict) {
		t.Fatalf("changed add replay error=%v", err)
	}

	activationTime := now.Add(4 * time.Second)
	if _, err := adminDB.ExecContext(ctx, `UPDATE web_production_local_accounts SET state='ACTIVE',activated_at=$3,updated_at=$3
		WHERE organization_id=$1 AND account_id IN ($2,$4)`, organizationID, firstID, activationTime, secondID); err != nil {
		t.Fatal(err)
	}
	if _, err := adminDB.ExecContext(ctx, `UPDATE web_administrator_groups SET state='ACTIVE',version=3,activated_at=$3,updated_at=$3
		WHERE organization_id=$1 AND group_id=$2`, organizationID, adminauthority.BuiltInGroupID, activationTime); err != nil {
		t.Fatal(err)
	}
	firstPrincipal, err := store.ResolveAdministratorGroupPrincipal(ctx, organizationID, firstSubject)
	if err != nil || len(firstPrincipal.Roles) != 1 || firstPrincipal.Roles[0] != webaccess.RoleOrganizationAdministrator {
		t.Fatalf("first group principal=%+v error=%v", firstPrincipal, err)
	}
	secondPrincipal, err := store.ResolveAdministratorGroupPrincipal(ctx, organizationID, secondSubject)
	if err != nil || secondPrincipal.Roles[0] != webaccess.RoleOrganizationAdministrator {
		t.Fatalf("second group principal=%+v error=%v", secondPrincipal, err)
	}
	if firstPrincipal.Roles[0] == webaccess.RoleSecurityAnalyst || secondPrincipal.Roles[0] == webaccess.RoleAuditor {
		t.Fatal("stored account roles became group authority")
	}
	unauthorizedRemoval := adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion, RequestID: "unauthorized-remove-first",
		OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID, AccountID: firstID, Subject: firstSubject,
		Action: adminauthority.MembershipRemove, ExpectedGroupVersion: 3, ExpectedMembershipVersion: 2,
		ActorKind: adminauthority.ActorAdministrator, ActorID: "not-an-administrator", RequestedAt: now.Add(5 * time.Second)}
	if _, err := store.ApplyAdministratorMembership(ctx, unauthorizedRemoval); !errors.Is(err, adminauthority.ErrConflict) {
		t.Fatalf("unauthorized membership mutation error=%v", err)
	}

	removeFirst := adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion, RequestID: "remove-first-admin",
		OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID, AccountID: firstID, Subject: firstSubject,
		Action: adminauthority.MembershipRemove, ExpectedGroupVersion: 3, ExpectedMembershipVersion: 2,
		ActorKind: adminauthority.ActorAdministrator, ActorID: secondSubject, RequestedAt: now.Add(6 * time.Second)}
	removed, err := store.ApplyAdministratorMembership(ctx, removeFirst)
	if err != nil || removed.Group.Version != 4 || removed.Group.MembershipVersion != 3 || removed.Member.State != adminauthority.MembershipRemoved {
		t.Fatalf("remove first=%+v error=%v", removed, err)
	}
	if _, err := store.ResolveAdministratorGroupPrincipal(ctx, organizationID, firstSubject); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("removed member retained group authority: %v", err)
	}
	var firstRevocation uint64
	if err := adminDB.QueryRowContext(ctx, `SELECT revocation_version FROM web_production_local_principals
		WHERE organization_id=$1 AND account_id=$2`, organizationID, firstID).Scan(&firstRevocation); err != nil || firstRevocation != firstPrincipal.RevocationVersion+1 {
		t.Fatalf("removed member revocation=%d previous=%d error=%v", firstRevocation, firstPrincipal.RevocationVersion, err)
	}

	removeLast := adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion, RequestID: "remove-last-admin",
		OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID, AccountID: secondID, Subject: secondSubject,
		Action: adminauthority.MembershipRemove, ExpectedGroupVersion: 4, ExpectedMembershipVersion: 3,
		ActorKind: adminauthority.ActorAdministrator, ActorID: secondSubject, RequestedAt: now.Add(7 * time.Second)}
	if _, err := store.ApplyAdministratorMembership(ctx, removeLast); !errors.Is(err, adminauthority.ErrConflict) {
		t.Fatalf("final administrator removal error=%v", err)
	}
	if _, err := store.ResolveAdministratorGroupPrincipal(ctx, organizationID, secondSubject); err != nil {
		t.Fatalf("final administrator lost authority after denied removal: %v", err)
	}

	restoreFirst := adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion, RequestID: "restore-first-admin",
		OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID, AccountID: firstID, Subject: firstSubject,
		Action: adminauthority.MembershipAdd, ExpectedGroupVersion: 4, ExpectedMembershipVersion: 3,
		ActorKind: adminauthority.ActorAdministrator, ActorID: secondSubject, RequestedAt: now.Add(8 * time.Second)}
	restored, err := store.ApplyAdministratorMembership(ctx, restoreFirst)
	if err != nil || restored.Member.State != adminauthority.MembershipActive || restored.Member.Version != 3 {
		t.Fatalf("restore first=%+v error=%v", restored, err)
	}
	if _, err := store.ResolveAdministratorGroupPrincipal(ctx, organizationID, firstSubject); err != nil {
		t.Fatalf("restored administrator lacks authority: %v", err)
	}

	concurrent := []adminauthority.MembershipRequest{
		{SchemaVersion: adminauthority.SchemaVersion, RequestID: "concurrent-remove-first", OrganizationID: organizationID,
			GroupID: adminauthority.BuiltInGroupID, AccountID: firstID, Subject: firstSubject, Action: adminauthority.MembershipRemove,
			ExpectedGroupVersion: 5, ExpectedMembershipVersion: 4, ActorKind: adminauthority.ActorAdministrator,
			ActorID: secondSubject, RequestedAt: now.Add(9 * time.Second)},
		{SchemaVersion: adminauthority.SchemaVersion, RequestID: "concurrent-remove-second", OrganizationID: organizationID,
			GroupID: adminauthority.BuiltInGroupID, AccountID: secondID, Subject: secondSubject, Action: adminauthority.MembershipRemove,
			ExpectedGroupVersion: 5, ExpectedMembershipVersion: 4, ActorKind: adminauthority.ActorAdministrator,
			ActorID: firstSubject, RequestedAt: now.Add(9 * time.Second)},
	}
	var wait sync.WaitGroup
	errorsSeen := make(chan error, len(concurrent))
	for index := range concurrent {
		wait.Add(1)
		go func(request adminauthority.MembershipRequest) {
			defer wait.Done()
			_, err := store.ApplyAdministratorMembership(ctx, request)
			errorsSeen <- err
		}(concurrent[index])
	}
	wait.Wait()
	close(errorsSeen)
	successes := 0
	for err := range errorsSeen {
		if err == nil {
			successes++
		} else if !errors.Is(err, adminauthority.ErrConflict) {
			t.Fatalf("unexpected concurrent mutation error=%v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent removals successes=%d want=1", successes)
	}
	var activeMembers int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM web_administrator_group_memberships
		WHERE organization_id=$1 AND group_id=$2 AND state='ACTIVE'`, organizationID, adminauthority.BuiltInGroupID).Scan(&activeMembers); err != nil || activeMembers != 1 {
		t.Fatalf("active members=%d error=%v", activeMembers, err)
	}

	external := adminauthority.StageGroupRequest{SchemaVersion: adminauthority.SchemaVersion, RequestID: "stage-external-admins",
		OrganizationID: otherOrganizationID, GroupID: adminauthority.BuiltInGroupID, DisplayName: adminauthority.DefaultDisplayName,
		Source:    adminauthority.Source{Kind: adminauthority.SourceExternalProviderGroup, ProviderID: "oidc-main", ExternalGroupID: "immutable-directory-group-42"},
		ActorKind: adminauthority.ActorInstaller, ActorID: "installer-console", RequestedAt: now.Add(10 * time.Second)}
	externalResult, err := store.StageAdministratorGroup(ctx, external)
	if err != nil || externalResult.InitialMember != nil || externalResult.Group.MembershipVersion != 0 {
		t.Fatalf("external group=%+v error=%v", externalResult, err)
	}
	if _, err := store.ResolveAdministratorGroupPrincipal(ctx, otherOrganizationID, firstSubject); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("external group invented local authority: %v", err)
	}
	if _, err := store.ResolveAdministratorGroupPrincipal(ctx, otherOrganizationID, secondSubject); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("cross-tenant group authority resolved: %v", err)
	}

	var receiptText string
	if err := adminDB.QueryRowContext(ctx, `SELECT string_agg(request_json::text || outcome_json::text,'')
		FROM web_administrator_group_receipts WHERE organization_id=$1`, organizationID).Scan(&receiptText); err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"administrator group password", "verifier_digest", "recovery_token", "private_key"} {
		if strings.Contains(strings.ToLower(receiptText), strings.ToLower(canary)) {
			t.Fatalf("administrator authority receipt contains forbidden canary %q", canary)
		}
	}
	if err := withTenantQuery(ctx, appDB, organizationID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE web_administrator_group_receipts SET action='REMOVE_MEMBER'
			WHERE organization_id=$1 AND request_id=$2`, organizationID, stage.RequestID)
		return err
	}); err == nil {
		t.Fatal("application role mutated administrator authority receipt")
	}
	if err := withTenantQuery(ctx, appDB, organizationID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE web_administrator_groups SET provider_id='browser-selected'
			WHERE organization_id=$1 AND group_id=$2`, organizationID, adminauthority.BuiltInGroupID)
		return err
	}); err == nil {
		t.Fatal("application role mutated administrator group source authority")
	}
	var stagedAudit, addedAudit, removedAudit int
	if err := adminDB.QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE action='administrator_group.staged'),
		count(*) FILTER (WHERE action='administrator_group.member_added'),
		count(*) FILTER (WHERE action='administrator_group.member_removed')
		FROM audit_events WHERE organization_id=$1`, organizationID).Scan(&stagedAudit, &addedAudit, &removedAudit); err != nil || stagedAudit != 1 || addedAudit < 2 || removedAudit != 2 {
		t.Fatalf("audit staged=%d added=%d removed=%d error=%v", stagedAudit, addedAudit, removedAudit, err)
	}
}

func administratorGroupTestProvider(t *testing.T, store *Store) *localmanaged.Provider {
	t.Helper()
	entries := []string{"password password password"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, err := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "administrator-group-test", Version: "v1",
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

func stageAdministratorGroupTestAccount(t *testing.T, ctx context.Context, provider *localmanaged.Provider, organizationID, accountID,
	username, subject string, roles []webaccess.Role, passwordText string, requestedAt time.Time) {
	t.Helper()
	password, err := localmanaged.NewPassword([]byte(passwordText))
	if err != nil {
		t.Fatal(err)
	}
	defer password.Destroy()
	if _, err := provider.StageAccount(ctx, localmanaged.StageAccountRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, AccountID: accountID, Username: username, ApplicationSubject: subject,
		Roles: roles, Password: password, RequestedAt: requestedAt}); err != nil {
		t.Fatal(err)
	}
}
