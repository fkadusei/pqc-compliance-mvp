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

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityactivation"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityproof"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/manageduser"
	"github.com/example/pqcscan/internal/webaccess"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresManagedLocalOrdinaryUserLifecycle(t *testing.T) {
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
	store, _ := New(appDB)
	organizationID, _ := randomID("managed-user-")
	otherOrganizationID, _ := randomID("managed-user-other-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	defer cleanupIntegrationOrganization(t, adminDB, otherOrganizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Managed ordinary user lifecycle"}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertOrganization(ctx, Organization{ID: otherOrganizationID, Name: "Other managed user lifecycle"}); err != nil {
		t.Fatal(err)
	}
	provider, passwordService := managedUserTestProvider(t, store)
	now := time.Now().UTC().Truncate(time.Microsecond)
	primary, primaryPassword := activateManagedUserAdministratorFoundation(t, ctx, store, provider, organizationID, now)
	defer primaryPassword.Destroy()
	service, err := manageduser.NewService(store, passwordService)
	if err != nil {
		t.Fatal(err)
	}
	request := manageduser.ProvisionRequest{SchemaVersion: manageduser.SchemaVersion, RequestID: "provision-ordinary-user",
		InvitationID: "ordinary-user-invitation", OrganizationID: organizationID, ActorAccountID: primary.AccountID,
		ActorSubject: primary.ApplicationSubject, ExpectedActorCredentialVersion: primary.CredentialVersion,
		ExpectedActorLifecycleVersion: primary.LifecycleVersion, ExpectedActorRevocationVersion: primary.RevocationVersion,
		AccountID: organizationID + "-user", Username: "employee.409612", ApplicationSubject: "ordinary-user-409612",
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RequestedAt: now.Add(10 * time.Second),
		ExpiresAt: now.Add(20 * time.Minute)}
	provision, err := service.Provision(ctx, request)
	if err != nil || provision.Replayed || provision.Capability.Reveal() == "" ||
		provision.Invitation.State != manageduser.InvitationActive {
		t.Fatalf("provision=%+v error=%v", provision, err)
	}
	if replay, err := service.Provision(ctx, request); err != nil || !replay.Replayed || replay.Capability.Reveal() != "" {
		t.Fatalf("provision replay=%+v error=%v", replay, err)
	}
	changedProvision := request
	changedProvision.Username = "employee.changed"
	if _, err := service.Provision(ctx, changedProvision); !errors.Is(err, manageduser.ErrConflict) {
		t.Fatalf("changed provision replay error=%v", err)
	}
	crossTenant := request
	crossTenant.RequestID, crossTenant.InvitationID, crossTenant.OrganizationID = "cross-tenant-user", "cross-tenant-invite", otherOrganizationID
	if _, err := service.Provision(ctx, crossTenant); !errors.Is(err, manageduser.ErrConflict) {
		t.Fatalf("cross-tenant provision error=%v", err)
	}
	var visible int
	if err := appDB.QueryRowContext(ctx, `SELECT count(*) FROM web_production_local_user_invitations`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("invitations visible without tenant=%d error=%v", visible, err)
	}
	passwordCanary := "ordinary managed user password canary 2026"
	password, _ := localmanaged.NewPassword([]byte(passwordCanary))
	defer password.Destroy()
	activation := manageduser.ActivationRequest{SchemaVersion: manageduser.SchemaVersion, RequestID: "activate-ordinary-user",
		OrganizationID: organizationID, InvitationID: request.InvitationID, Capability: provision.Capability,
		NewPassword: password, RequestedAt: now.Add(11 * time.Second)}
	wrong, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalUserActivation)
	wrongActivation := activation
	wrongActivation.Capability = wrong
	if _, err := service.Activate(ctx, wrongActivation); !errors.Is(err, manageduser.ErrConflict) {
		t.Fatalf("wrong invitation capability error=%v", err)
	}
	partial, err := appDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = partial.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID)
	if _, err := partial.ExecContext(ctx, `UPDATE web_production_local_user_invitations
		SET state='CONSUMED',version=2,closed_at=$2 WHERE organization_id=$1 AND invitation_id=$3`,
		organizationID, activation.RequestedAt, request.InvitationID); err != nil {
		t.Fatal(err)
	}
	if err := partial.Commit(); !hasSQLState(err, "23514") {
		t.Fatalf("partial invitation consumption error=%v", err)
	}
	type activationOutcome struct {
		result manageduser.ActivationResult
		err    error
	}
	outcomes := make(chan activationOutcome, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			result, err := service.Activate(ctx, activation)
			outcomes <- activationOutcome{result: result, err: err}
		}()
	}
	wait.Wait()
	close(outcomes)
	firsts, replays := 0, 0
	var activated manageduser.ActivationResult
	for outcome := range outcomes {
		if outcome.err != nil || outcome.result.Principal.State != localmanaged.AccountActive ||
			len(outcome.result.Principal.Roles) != 1 || outcome.result.Principal.Roles[0] != webaccess.RoleSecurityAnalyst {
			t.Fatalf("activation=%+v error=%v", outcome.result, outcome.err)
		}
		activated = outcome.result
		if outcome.result.Replayed {
			replays++
		} else {
			firsts++
		}
	}
	if firsts != 1 || replays != 1 {
		t.Fatalf("concurrent activation firsts=%d replays=%d", firsts, replays)
	}
	if replay, err := service.Activate(ctx, activation); err != nil || !replay.Replayed {
		t.Fatalf("activation replay=%+v error=%v", replay, err)
	}
	changedReplay := activation
	changedReplay.RequestedAt = changedReplay.RequestedAt.Add(time.Second)
	if _, err := service.Activate(ctx, changedReplay); !errors.Is(err, manageduser.ErrConflict) {
		t.Fatalf("changed activation replay error=%v", err)
	}
	source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.170"))
	login, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: request.Username, Password: password, SourceDigest: source,
		RequestedAt: now.Add(12 * time.Second)})
	if err != nil || login.Principal.Subject != request.ApplicationSubject || len(login.Principal.Roles) != 1 ||
		login.Principal.Roles[0] != webaccess.RoleSecurityAnalyst {
		t.Fatalf("ordinary login=%+v error=%v", login, err)
	}
	policy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
	_, sessionDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	_, csrfDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	sessionRecord := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionDigest, CSRF: csrfDigest,
		OrganizationID: organizationID, Subject: request.ApplicationSubject, ProviderID: localmanaged.AdapterName,
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, Strength: webaccess.StrengthAAL1,
		State: webaccess.SessionActive, CustodyReference: login.CustodyReference, AuthenticatedAt: login.AuthenticatedAt,
		IssuedAt: now.Add(12 * time.Second), LastSeenAt: now.Add(12 * time.Second),
		IdleExpiresAt: now.Add(12*time.Second + policy.IdleTTL), AbsoluteExpiresAt: now.Add(12*time.Second + policy.AbsoluteTTL),
		RevocationVersion: login.Principal.RevocationVersion, Version: 1}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "ordinary-user-session", Record: sessionRecord}, policy); err != nil {
		t.Fatal(err)
	}
	reset, resetDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	resetResult, err := provider.BeginRecovery(ctx, localmanaged.RecoveryProvisionRequest{SchemaVersion: localmanaged.SchemaVersion,
		RequestID: "reset-ordinary-user", OrganizationID: organizationID, ActorAccountID: primary.AccountID,
		ActorSubject: primary.ApplicationSubject, ExpectedActorCredentialVersion: primary.CredentialVersion,
		ExpectedActorLifecycleVersion: primary.LifecycleVersion, ExpectedActorRevocationVersion: primary.RevocationVersion,
		TargetAccountID: request.AccountID, ExpectedTargetLifecycleVersion: activated.Principal.LifecycleVersion,
		RecoveryDigest: resetDigest, RecoveryExpiresAt: now.Add(25 * time.Minute), RequestedAt: now.Add(13 * time.Second)})
	if err != nil || resetResult.Principal.State != localmanaged.AccountRecoveryPending {
		t.Fatalf("reset begin=%+v error=%v", resetResult, err)
	}
	if err := provider.ValidateSession(ctx, webaccess.CustodyAuthority{OrganizationID: organizationID,
		SessionKey: sessionDigest, ProviderID: localmanaged.AdapterName}, login.CustodyReference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("old user session survived reset: %v", err)
	}
	newPasswordCanary := "ordinary managed user reset canary 2026"
	newPassword, _ := localmanaged.NewPassword([]byte(newPasswordCanary))
	defer newPassword.Destroy()
	complete := localmanaged.RecoveryCompletionRequest{SchemaVersion: localmanaged.SchemaVersion,
		RequestID: "complete-ordinary-user-reset", OrganizationID: organizationID, AccountID: request.AccountID,
		Username: request.Username, ExpectedCredentialVersion: resetResult.Principal.CredentialVersion,
		ExpectedLifecycleVersion:  resetResult.Principal.LifecycleVersion,
		ExpectedRevocationVersion: resetResult.Principal.RevocationVersion, Recovery: reset,
		NewPassword: newPassword, RequestedAt: now.Add(14 * time.Second)}
	completed, err := provider.CompleteRecovery(ctx, complete)
	if err != nil || completed.Principal.State != localmanaged.AccountActive {
		t.Fatalf("reset complete=%+v error=%v", completed, err)
	}
	if replay, err := provider.CompleteRecovery(ctx, complete); err != nil || !replay.Replayed {
		t.Fatalf("reset replay=%+v error=%v", replay, err)
	}
	if _, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: request.Username, Password: password, SourceDigest: source,
		RequestedAt: now.Add(15 * time.Second)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("old password survived reset: %v", err)
	}
	if result, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: request.Username, Password: newPassword, SourceDigest: source,
		RequestedAt: now.Add(16 * time.Second)}); err != nil || result.Principal.Roles[0] != webaccess.RoleSecurityAnalyst {
		t.Fatalf("new password login=%+v error=%v", result, err)
	}
	competing := []manageduser.ProvisionRequest{
		{SchemaVersion: manageduser.SchemaVersion, RequestID: "competing-user-a", InvitationID: "competing-invite-a",
			OrganizationID: organizationID, ActorAccountID: primary.AccountID, ActorSubject: primary.ApplicationSubject,
			ExpectedActorCredentialVersion: primary.CredentialVersion, ExpectedActorLifecycleVersion: primary.LifecycleVersion,
			ExpectedActorRevocationVersion: primary.RevocationVersion, AccountID: organizationID + "-competing-user",
			Username: "employee.509713", ApplicationSubject: "ordinary-user-509713",
			Roles: []webaccess.Role{webaccess.RoleAuditor}, RequestedAt: now.Add(17 * time.Second), ExpiresAt: now.Add(30 * time.Minute)},
		{SchemaVersion: manageduser.SchemaVersion, RequestID: "competing-user-b", InvitationID: "competing-invite-b",
			OrganizationID: organizationID, ActorAccountID: primary.AccountID, ActorSubject: primary.ApplicationSubject,
			ExpectedActorCredentialVersion: primary.CredentialVersion, ExpectedActorLifecycleVersion: primary.LifecycleVersion,
			ExpectedActorRevocationVersion: primary.RevocationVersion, AccountID: organizationID + "-competing-user",
			Username: "employee.509713", ApplicationSubject: "ordinary-user-509713",
			Roles: []webaccess.Role{webaccess.RoleAuditor}, RequestedAt: now.Add(17 * time.Second), ExpiresAt: now.Add(30 * time.Minute)},
	}
	type provisionOutcome struct {
		result manageduser.ProvisionResult
		err    error
	}
	provisionOutcomes := make(chan provisionOutcome, 2)
	for _, candidate := range competing {
		candidate := candidate
		wait.Add(1)
		go func() {
			defer wait.Done()
			result, err := service.Provision(ctx, candidate)
			provisionOutcomes <- provisionOutcome{result: result, err: err}
		}()
	}
	wait.Wait()
	close(provisionOutcomes)
	provisioned, conflicted := 0, 0
	var competingCapability string
	for outcome := range provisionOutcomes {
		switch {
		case outcome.err == nil:
			provisioned++
			competingCapability = outcome.result.Capability.Reveal()
		case errors.Is(outcome.err, manageduser.ErrConflict):
			conflicted++
		default:
			t.Fatalf("competing provision error=%v", outcome.err)
		}
	}
	if provisioned != 1 || conflicted != 1 || competingCapability == "" {
		t.Fatalf("competing provision success=%d conflict=%d", provisioned, conflicted)
	}
	var activeCompeting manageduser.Invitation
	if err := adminDB.QueryRowContext(ctx, `SELECT invitation_id FROM web_production_local_user_invitations
		WHERE organization_id=$1 AND account_id=$2 AND state='ACTIVE'`, organizationID,
		organizationID+"-competing-user").Scan(&activeCompeting.InvitationID); err != nil {
		t.Fatal(err)
	}
	revoke := manageduser.RevokeRequest{SchemaVersion: manageduser.SchemaVersion, RequestID: "revoke-competing-user",
		OrganizationID: organizationID, InvitationID: activeCompeting.InvitationID, ExpectedInvitationVersion: 1,
		ActorAccountID: primary.AccountID, ActorSubject: primary.ApplicationSubject,
		ExpectedActorCredentialVersion: primary.CredentialVersion, ExpectedActorLifecycleVersion: primary.LifecycleVersion,
		ExpectedActorRevocationVersion: primary.RevocationVersion, RequestedAt: now.Add(18 * time.Second)}
	revoked, err := service.Revoke(ctx, revoke)
	if err != nil || revoked.Replayed || revoked.Invitation.State != manageduser.InvitationRevoked {
		t.Fatalf("invitation revoke=%+v error=%v", revoked, err)
	}
	if replay, err := service.Revoke(ctx, revoke); err != nil || !replay.Replayed {
		t.Fatalf("invitation revoke replay=%+v error=%v", replay, err)
	}
	revokedCapability, _ := webaccess.ParseOpaqueValue(competingCapability)
	if _, err := service.Activate(ctx, manageduser.ActivationRequest{SchemaVersion: manageduser.SchemaVersion,
		RequestID: "activate-revoked-user", OrganizationID: organizationID, InvitationID: activeCompeting.InvitationID,
		Capability: revokedCapability, NewPassword: newPassword, RequestedAt: now.Add(18 * time.Second)}); !errors.Is(err, manageduser.ErrConflict) {
		t.Fatalf("revoked invitation activation error=%v", err)
	}
	changedRevoke := revoke
	changedRevoke.ActorSubject = "other-administrator-subject"
	if _, err := service.Revoke(ctx, changedRevoke); !errors.Is(err, manageduser.ErrConflict) {
		t.Fatalf("changed revoke replay error=%v", err)
	}
	reissue := competing[0]
	reissue.RequestID, reissue.InvitationID, reissue.RequestedAt = "reissue-competing-user", "reissued-competing-invite", now.Add(19*time.Second)
	reissued, err := service.Provision(ctx, reissue)
	if err != nil || reissued.Replayed || reissued.Capability.Reveal() == "" {
		t.Fatalf("reissued invitation=%+v error=%v", reissued, err)
	}
	var persisted string
	if err := adminDB.QueryRowContext(ctx, `SELECT coalesce(string_agg(value,''),'') FROM (
		SELECT row_to_json(i)::text value FROM web_production_local_user_invitations i WHERE organization_id=$1
		UNION ALL SELECT row_to_json(r)::text FROM web_production_local_user_activation_receipts r WHERE organization_id=$1
		UNION ALL SELECT row_to_json(r)::text FROM web_production_local_user_invitation_receipts r WHERE organization_id=$1
		UNION ALL SELECT row_to_json(a)::text FROM web_production_local_accounts a WHERE organization_id=$1
		UNION ALL SELECT row_to_json(p)::text FROM web_production_local_principals p WHERE organization_id=$1
		UNION ALL SELECT row_to_json(r)::text FROM web_production_local_recovery_receipts r WHERE organization_id=$1
		UNION ALL SELECT row_to_json(s)::text FROM web_sessions s WHERE organization_id=$1
		UNION ALL SELECT row_to_json(e)::text FROM audit_events e WHERE organization_id=$1) safe`, organizationID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{provision.Capability.Reveal(), competingCapability, reissued.Capability.Reveal(), passwordCanary, reset.Reveal(), newPasswordCanary,
		"security_question", "private_key"} {
		if strings.Contains(strings.ToLower(persisted), strings.ToLower(canary)) {
			t.Fatalf("ordinary-user persistence contains canary %q", canary)
		}
	}
}

func activateManagedUserAdministratorFoundation(t *testing.T, ctx context.Context, store *Store,
	provider *localmanaged.Provider, organizationID string, now time.Time) (localmanaged.Principal, *localmanaged.Password) {
	t.Helper()
	primaryPassword, _ := localmanaged.NewPassword([]byte("managed user primary administrator password 2026"))
	recoveryPassword, _ := localmanaged.NewPassword([]byte("managed user recovery administrator password 2026"))
	defer recoveryPassword.Destroy()
	primaryID, primarySubject := organizationID+"-primary", "managed-user-primary"
	recoveryID, recoverySubject := organizationID+"-recovery", "managed-user-recovery"
	for index, account := range []struct {
		id, username, subject string
		password              *localmanaged.Password
	}{{primaryID, "admin.104982", primarySubject, primaryPassword},
		{recoveryID, "admin.205781", recoverySubject, recoveryPassword}} {
		if _, err := provider.StageAccount(ctx, localmanaged.StageAccountRequest{SchemaVersion: localmanaged.SchemaVersion,
			OrganizationID: organizationID, AccountID: account.id, Username: account.username,
			ApplicationSubject: account.subject, Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst},
			Password: account.password, RequestedAt: now.Add(time.Duration(index) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.StageAdministratorGroup(ctx, adminauthority.StageGroupRequest{SchemaVersion: adminauthority.SchemaVersion,
		RequestID: "stage-managed-user-admins", OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID,
		DisplayName:           adminauthority.DefaultDisplayName,
		Source:                adminauthority.Source{Kind: adminauthority.SourceLocalMembership, ProviderID: localmanaged.AdapterName},
		InitialLocalAccountID: primaryID, InitialLocalSubject: primarySubject, ActorKind: adminauthority.ActorInstaller,
		ActorID: "installer-console", RequestedAt: now.Add(2 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyAdministratorMembership(ctx, adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion,
		RequestID: "add-managed-user-recovery-admin", OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID,
		AccountID: recoveryID, Subject: recoverySubject, Action: adminauthority.MembershipAdd,
		ExpectedGroupVersion: 1, ExpectedMembershipVersion: 1, ActorKind: adminauthority.ActorInstaller,
		ActorID: "installer-console", RequestedAt: now.Add(3 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	providerDigest := "sha3-384:" + strings.Repeat("c", 96)
	if _, err := store.StageIdentityConfiguration(ctx, identityproof.StageConfigurationRequest{SchemaVersion: identityproof.SchemaVersion,
		RequestID: "stage-managed-user-config", OrganizationID: organizationID, IdentityProfile: identityprofile.IdentityLocalManaged,
		ProviderID: localmanaged.AdapterName, ProviderConfigVersion: 1, ProviderConfigDigest: providerDigest,
		MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline, ActorID: "installer-console",
		RequestedAt: now.Add(4 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	proofService, _ := identityproof.NewService(provider, store, store, store)
	primarySource, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.180"))
	recoverySource, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.181"))
	proof, err := proofService.ProveLocalManaged(ctx, identityproof.LocalManagedRequest{SchemaVersion: identityproof.SchemaVersion,
		RequestID: "prove-managed-user-admins", ProofSetID: "managed-user-proof", OrganizationID: organizationID,
		ProviderID: localmanaged.AdapterName, ProviderConfigVersion: 1, ProviderConfigDigest: providerDigest,
		GroupID: adminauthority.BuiltInGroupID, ExpectedGroupVersion: 2, ExpectedMembershipVersion: 2,
		AccountID: primaryID, Username: "admin.104982", Subject: primarySubject, ExpectedCredentialVersion: 1,
		ExpectedLifecycleVersion: 1, ExpectedRevocationVersion: 1, SourceDigest: primarySource, Password: primaryPassword,
		RecoveryAccountID: recoveryID, RecoveryUsername: "admin.205781", RecoverySubject: recoverySubject,
		ExpectedRecoveryCredentialVersion: 1, ExpectedRecoveryLifecycleVersion: 1, ExpectedRecoveryRevocationVersion: 2,
		RecoverySourceDigest: recoverySource, RecoveryPassword: recoveryPassword, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, RequestedAt: now.Add(5 * time.Second), ExpiresAt: now.Add(10 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, bootstrapDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	if _, err := store.ProvisionProductionBootstrap(ctx, identityactivation.ProvisionRequest{SchemaVersion: identityactivation.SchemaVersion,
		RequestID: "provision-managed-user-bootstrap", OrganizationID: organizationID, BootstrapID: "managed-user-bootstrap",
		ActorID: "installer-console", Capability: bootstrapDigest, RequestedAt: now.Add(6 * time.Second),
		ExpiresAt: now.Add(30 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	expectation := identityproof.ActivationExpectation{OrganizationID: organizationID, ProofSetID: proof.Set.ProofSetID,
		ProviderID: proof.Set.ProviderID, ProviderConfigVersion: proof.Set.ProviderConfigVersion,
		ProviderConfigDigest: proof.Set.ProviderConfigDigest, GroupID: proof.Set.GroupID, GroupVersion: proof.Set.GroupVersion,
		MembershipVersion: proof.Set.MembershipVersion, AccountID: proof.Set.AccountID, Subject: proof.Set.Subject,
		CredentialVersion: proof.Set.CredentialVersion, LifecycleVersion: proof.Set.LifecycleVersion,
		RevocationVersion: proof.Set.RevocationVersion, RecoveryAccountID: proof.Set.RecoveryAccountID,
		RecoverySubject: proof.Set.RecoverySubject, RecoveryCredentialVersion: proof.Set.RecoveryCredentialVersion,
		RecoveryLifecycleVersion: proof.Set.RecoveryLifecycleVersion, RecoveryRevocationVersion: proof.Set.RecoveryRevocationVersion,
		MFA: proof.Set.MFA, Assurance: proof.Set.Assurance}
	if _, err := store.ActivateProductionIdentity(ctx, identityactivation.ActivationRequest{SchemaVersion: identityactivation.SchemaVersion,
		RequestID: "activate-managed-user-foundation", OrganizationID: organizationID, BootstrapID: "managed-user-bootstrap",
		ExpectedBootstrapVersion: 1, Capability: bootstrap, Proof: expectation, RequestedAt: now.Add(7 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	principal, err := store.ResolveManagedRecoveryActor(ctx, organizationID, primarySubject)
	if err != nil {
		t.Fatal(err)
	}
	return principal, primaryPassword
}

func managedUserTestProvider(t *testing.T, store *Store) (*localmanaged.Provider, *localmanaged.Service) {
	t.Helper()
	entries := []string{"password password password"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, _ := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "managed-user-test", Version: "v1",
		ContentDigest: digest, EntryCount: len(entries)}, entries)
	service, _ := localmanaged.NewService(blocklist, 2)
	provider, _ := localmanaged.NewProvider(store, service)
	return provider, service
}

var _ manageduser.Store = (*Store)(nil)
var _ manageduser.PasswordService = (*localmanaged.Service)(nil)
