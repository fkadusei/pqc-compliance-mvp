//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityactivation"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityproof"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresAtomicIdentityActivation(t *testing.T) {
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
	organizationID, _ := randomID("identity-activation-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Atomic Identity Activation"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	bootstrapBearer, bootstrapDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	bootstrapRequest := identityactivation.ProvisionRequest{SchemaVersion: identityactivation.SchemaVersion,
		RequestID: "provision-production-bootstrap", OrganizationID: organizationID, BootstrapID: "bootstrap-v1",
		ActorID: "installer-console", Capability: bootstrapDigest, RequestedAt: now, ExpiresAt: now.Add(30 * time.Minute)}
	bootstrap, err := store.ProvisionProductionBootstrap(ctx, bootstrapRequest)
	if err != nil || bootstrap.Replayed || bootstrap.Authority.State != identityactivation.BootstrapActive {
		t.Fatalf("bootstrap=%+v error=%v", bootstrap, err)
	}
	if replay, err := store.ProvisionProductionBootstrap(ctx, bootstrapRequest); err != nil || !replay.Replayed {
		t.Fatalf("bootstrap replay=%+v error=%v", replay, err)
	}
	otherBootstrap := bootstrapRequest
	otherBootstrap.RequestID, otherBootstrap.BootstrapID = "other-bootstrap-request", "bootstrap-v2"
	if _, err := store.ProvisionProductionBootstrap(ctx, otherBootstrap); !errors.Is(err, identityactivation.ErrConflict) {
		t.Fatalf("second bootstrap error=%v", err)
	}

	provider := administratorGroupTestProvider(t, store)
	primaryPassword, _ := localmanaged.NewPassword([]byte("atomic activation primary password 2026"))
	defer primaryPassword.Destroy()
	recoveryPassword, _ := localmanaged.NewPassword([]byte("atomic activation recovery password 2026"))
	defer recoveryPassword.Destroy()
	unprovenPassword, _ := localmanaged.NewPassword([]byte("atomic activation unproven password 2026"))
	defer unprovenPassword.Destroy()
	primaryID, primarySubject := organizationID+"-104982", "employee-104982"
	recoveryID, recoverySubject := organizationID+"-205781", "employee-205781"
	unprovenID, unprovenSubject := organizationID+"-306442", "employee-306442"
	for index, account := range []struct {
		id, username, subject string
		password              *localmanaged.Password
		role                  webaccess.Role
	}{{primaryID, "104982", primarySubject, primaryPassword, webaccess.RoleSecurityAnalyst},
		{recoveryID, "205781", recoverySubject, recoveryPassword, webaccess.RoleAuditor},
		{unprovenID, "306442", unprovenSubject, unprovenPassword, webaccess.RoleAssetOwner}} {
		if _, err := provider.StageAccount(ctx, localmanaged.StageAccountRequest{SchemaVersion: localmanaged.SchemaVersion,
			OrganizationID: organizationID, AccountID: account.id, Username: account.username, ApplicationSubject: account.subject,
			Roles: []webaccess.Role{account.role}, Password: account.password, RequestedAt: now.Add(time.Duration(index+1) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	stageGroup := adminauthority.StageGroupRequest{SchemaVersion: adminauthority.SchemaVersion, RequestID: "stage-activation-admins",
		OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID, DisplayName: adminauthority.DefaultDisplayName,
		Source:                adminauthority.Source{Kind: adminauthority.SourceLocalMembership, ProviderID: localmanaged.AdapterName},
		InitialLocalAccountID: primaryID, InitialLocalSubject: primarySubject, ActorKind: adminauthority.ActorInstaller,
		ActorID: "installer-console", RequestedAt: now.Add(4 * time.Second)}
	if _, err := store.StageAdministratorGroup(ctx, stageGroup); err != nil {
		t.Fatal(err)
	}
	for index, member := range []struct{ id, subject string }{{recoveryID, recoverySubject}, {unprovenID, unprovenSubject}} {
		if _, err := store.ApplyAdministratorMembership(ctx, adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion,
			RequestID: "add-activation-admin-" + member.id, OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID,
			AccountID: member.id, Subject: member.subject, Action: adminauthority.MembershipAdd,
			ExpectedGroupVersion: uint64(index + 1), ExpectedMembershipVersion: uint64(index + 1),
			ActorKind: adminauthority.ActorInstaller, ActorID: "installer-console", RequestedAt: now.Add(time.Duration(index+5) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	providerDigest := "sha3-384:" + strings.Repeat("a", 96)
	configurationRequest := identityproof.StageConfigurationRequest{SchemaVersion: identityproof.SchemaVersion,
		RequestID: "stage-activation-config", OrganizationID: organizationID,
		IdentityProfile: identityprofile.IdentityLocalManaged, ProviderID: localmanaged.AdapterName,
		ProviderConfigVersion: 1, ProviderConfigDigest: providerDigest, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, ActorID: "installer-console", RequestedAt: now.Add(7 * time.Second)}
	if _, err := store.StageIdentityConfiguration(ctx, configurationRequest); err != nil {
		t.Fatal(err)
	}
	beforeContract, err := store.ResolveProductionIdentityContract(ctx, organizationID)
	if err != nil || beforeContract.Activation != identityprofile.ActivationIdentityStaged {
		t.Fatalf("before contract=%+v error=%v", beforeContract, err)
	}
	beforeRoutes, _ := identityprofile.AllowedRouteClasses(beforeContract)
	if len(beforeRoutes) != 1 || beforeRoutes[0] != identityprofile.RouteSetup {
		t.Fatalf("before routes=%v", beforeRoutes)
	}
	proofService, _ := identityproof.NewService(provider, store, store, store)
	primarySource, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.120"))
	recoverySource, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.121"))
	proofRequest := identityproof.LocalManagedRequest{SchemaVersion: identityproof.SchemaVersion,
		RequestID: "prove-activation-identity", ProofSetID: "activation-proof-v1", OrganizationID: organizationID,
		ProviderID: localmanaged.AdapterName, ProviderConfigVersion: 1, ProviderConfigDigest: providerDigest,
		GroupID: adminauthority.BuiltInGroupID, ExpectedGroupVersion: 3, ExpectedMembershipVersion: 3,
		AccountID: primaryID, Username: "104982", Subject: primarySubject, ExpectedCredentialVersion: 1,
		ExpectedLifecycleVersion: 1, ExpectedRevocationVersion: 1, SourceDigest: primarySource, Password: primaryPassword,
		RecoveryAccountID: recoveryID, RecoveryUsername: "205781", RecoverySubject: recoverySubject,
		ExpectedRecoveryCredentialVersion: 1, ExpectedRecoveryLifecycleVersion: 1, ExpectedRecoveryRevocationVersion: 2,
		RecoverySourceDigest: recoverySource, RecoveryPassword: recoveryPassword,
		MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline,
		RequestedAt: now.Add(8 * time.Second), ExpiresAt: now.Add(18 * time.Second)}
	proof, err := proofService.ProveLocalManaged(ctx, proofRequest)
	if err != nil {
		t.Fatal(err)
	}
	expectation := identityproof.ActivationExpectation{OrganizationID: organizationID, ProofSetID: proof.Set.ProofSetID,
		ProviderID: proof.Set.ProviderID, ProviderConfigVersion: proof.Set.ProviderConfigVersion,
		ProviderConfigDigest: proof.Set.ProviderConfigDigest, GroupID: proof.Set.GroupID,
		GroupVersion: proof.Set.GroupVersion, MembershipVersion: proof.Set.MembershipVersion,
		AccountID: proof.Set.AccountID, Subject: proof.Set.Subject, CredentialVersion: proof.Set.CredentialVersion,
		LifecycleVersion: proof.Set.LifecycleVersion, RevocationVersion: proof.Set.RevocationVersion,
		RecoveryAccountID: proof.Set.RecoveryAccountID, RecoverySubject: proof.Set.RecoverySubject,
		RecoveryCredentialVersion: proof.Set.RecoveryCredentialVersion,
		RecoveryLifecycleVersion:  proof.Set.RecoveryLifecycleVersion,
		RecoveryRevocationVersion: proof.Set.RecoveryRevocationVersion,
		MFA:                       proof.Set.MFA, Assurance: proof.Set.Assurance}
	activation := identityactivation.ActivationRequest{SchemaVersion: identityactivation.SchemaVersion,
		RequestID: "activate-production-identity", OrganizationID: organizationID, BootstrapID: bootstrapRequest.BootstrapID,
		ExpectedBootstrapVersion: 1, Capability: bootstrapBearer, Proof: expectation, RequestedAt: now.Add(9 * time.Second)}
	expiredActivation := activation
	expiredActivation.RequestID, expiredActivation.RequestedAt = "expired-proof-activation", proof.Set.ExpiresAt
	if _, err := store.ActivateProductionIdentity(ctx, expiredActivation); !errors.Is(err, identityactivation.ErrConflict) {
		t.Fatalf("expired proof activation error=%v", err)
	}
	partialConfigTx, err := appDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := partialConfigTx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	if _, err := partialConfigTx.ExecContext(ctx, `UPDATE web_staged_identity_configurations SET state='PRODUCTION_ACTIVE',activated_at=$2
		WHERE organization_id=$1 AND provider_config_version=1`, organizationID, activation.RequestedAt); err != nil {
		t.Fatalf("partial configuration update: %v", err)
	}
	if err := partialConfigTx.Commit(); !hasSQLState(err, "23514") {
		t.Fatalf("partial configuration activation commit error=%v", err)
	}
	partialBootstrapTx, err := appDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := partialBootstrapTx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	if _, err := partialBootstrapTx.ExecContext(ctx, `UPDATE web_production_bootstrap_authorities
		SET state='CONSUMED',version=2,consumed_at=$2 WHERE organization_id=$1`, organizationID, activation.RequestedAt); err != nil {
		t.Fatalf("partial bootstrap update: %v", err)
	}
	if err := partialBootstrapTx.Commit(); !hasSQLState(err, "23514") {
		t.Fatalf("partial bootstrap consumption commit error=%v", err)
	}
	wrongBearer, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	wrongActivation := activation
	wrongActivation.RequestID, wrongActivation.Capability = "wrong-bootstrap-activation", wrongBearer
	if _, err := store.ActivateProductionIdentity(ctx, wrongActivation); !errors.Is(err, identityactivation.ErrConflict) {
		t.Fatalf("wrong bootstrap activation error=%v", err)
	}
	assertActivationStates(t, ctx, adminDB, organizationID, "IDENTITY_STAGED", "STAGED", map[string]string{
		primaryID: "STAGED", recoveryID: "STAGED", unprovenID: "STAGED"}, "ACTIVE", 0)

	type activationOutcome struct {
		result identityactivation.Result
		err    error
	}
	outcomes := make(chan activationOutcome, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			result, err := store.ActivateProductionIdentity(ctx, activation)
			outcomes <- activationOutcome{result: result, err: err}
		}()
	}
	wait.Wait()
	close(outcomes)
	firsts, replays := 0, 0
	for outcome := range outcomes {
		if outcome.err != nil || identityactivation.ValidateResult(outcome.result) != nil {
			t.Fatalf("activation=%+v error=%v", outcome.result, outcome.err)
		}
		if outcome.result.Replayed {
			replays++
		} else {
			firsts++
		}
	}
	if firsts != 1 || replays != 1 {
		t.Fatalf("activation firsts=%d replays=%d", firsts, replays)
	}
	assertActivationStates(t, ctx, adminDB, organizationID, "PRODUCTION_ACTIVE", "ACTIVE", map[string]string{
		primaryID: "ACTIVE", recoveryID: "ACTIVE", unprovenID: "STAGED"}, "CONSUMED", 1)
	afterContract, err := store.ResolveProductionIdentityContract(ctx, organizationID)
	if err != nil || afterContract.Activation != identityprofile.ActivationProductionActive {
		t.Fatalf("after contract=%+v error=%v", afterContract, err)
	}
	afterRoutes, _ := identityprofile.AllowedRouteClasses(afterContract)
	if len(afterRoutes) != 2 || afterRoutes[0] != identityprofile.RouteAdminMutation || afterRoutes[1] != identityprofile.RouteAdminRead {
		t.Fatalf("after routes=%v", afterRoutes)
	}
	for _, login := range []struct {
		username string
		password *localmanaged.Password
		subject  string
	}{{"104982", primaryPassword, primarySubject}, {"205781", recoveryPassword, recoverySubject}} {
		source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.130"))
		result, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
			OrganizationID: organizationID, Username: login.username, Password: login.password, SourceDigest: source,
			RequestedAt: now.Add(10 * time.Second)})
		if err != nil || result.Principal.Subject != login.subject || len(result.Principal.Roles) != 1 ||
			result.Principal.Roles[0] != webaccess.RoleOrganizationAdministrator {
			t.Fatalf("active group login=%+v error=%v", result, err)
		}
	}
	unprovenSource, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.131"))
	if _, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: "306442", Password: unprovenPassword, SourceDigest: unprovenSource,
		RequestedAt: now.Add(10 * time.Second)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("unproven staged member authenticated: %v", err)
	}
	changedReplay := activation
	changedReplay.Proof.GroupVersion++
	if _, err := store.ActivateProductionIdentity(ctx, changedReplay); !errors.Is(err, identityactivation.ErrConflict) {
		t.Fatalf("changed activation replay error=%v", err)
	}
	newRequest := activation
	newRequest.RequestID = "second-activation-request"
	if _, err := store.ActivateProductionIdentity(ctx, newRequest); !errors.Is(err, identityactivation.ErrConflict) {
		t.Fatalf("second activation error=%v", err)
	}
	if _, err := store.ProvisionProductionBootstrap(ctx, bootstrapRequest); !errors.Is(err, identityactivation.ErrConflict) {
		t.Fatalf("consumed bootstrap reprovision error=%v", err)
	}
	var persisted string
	if err := adminDB.QueryRowContext(ctx, `SELECT
		(SELECT row_to_json(b)::text FROM web_production_bootstrap_authorities b WHERE organization_id=$1) ||
		(SELECT request_json::text || outcome_json::text FROM web_production_identity_activations WHERE organization_id=$1)`,
		organizationID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{bootstrapBearer.Reveal(), "password", "token", "cookie", "private_key"} {
		if strings.Contains(strings.ToLower(persisted), strings.ToLower(canary)) {
			t.Fatalf("activation persistence contains forbidden canary %q", canary)
		}
	}
}

func assertActivationStates(t *testing.T, ctx context.Context, db *sql.DB, organizationID, configState, groupState string,
	accounts map[string]string, bootstrapState string, activations int) {
	t.Helper()
	var gotConfig, gotGroup, gotBootstrap string
	if err := db.QueryRowContext(ctx, `SELECT state FROM web_staged_identity_configurations WHERE organization_id=$1
		ORDER BY provider_config_version DESC LIMIT 1`, organizationID).Scan(&gotConfig); err != nil || gotConfig != configState {
		t.Fatalf("configuration state=%s error=%v", gotConfig, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT state FROM web_administrator_groups WHERE organization_id=$1`, organizationID).Scan(&gotGroup); err != nil || gotGroup != groupState {
		t.Fatalf("group state=%s error=%v", gotGroup, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT state FROM web_production_bootstrap_authorities WHERE organization_id=$1`, organizationID).Scan(&gotBootstrap); err != nil || gotBootstrap != bootstrapState {
		t.Fatalf("bootstrap state=%s error=%v", gotBootstrap, err)
	}
	for accountID, want := range accounts {
		var got string
		if err := db.QueryRowContext(ctx, `SELECT state FROM web_production_local_accounts WHERE organization_id=$1 AND account_id=$2`,
			organizationID, accountID).Scan(&got); err != nil || got != want {
			t.Fatalf("account %s state=%s want=%s error=%v", accountID, got, want, err)
		}
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM web_production_identity_activations WHERE organization_id=$1`, organizationID).Scan(&count); err != nil || count != activations {
		t.Fatalf("activation receipts=%d want=%d error=%v", count, activations, err)
	}
}
