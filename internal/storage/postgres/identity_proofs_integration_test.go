//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityproof"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresStagedIdentityProofLifecycle(t *testing.T) {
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
	organizationID, _ := randomID("identity-proof-")
	otherOrganizationID, _ := randomID("identity-proof-other-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	defer cleanupIntegrationOrganization(t, adminDB, otherOrganizationID)
	for _, organization := range []Organization{{ID: organizationID, Name: "Staged Identity Proof"},
		{ID: otherOrganizationID, Name: "Other Staged Identity Proof"}} {
		if err := store.UpsertOrganization(ctx, organization); err != nil {
			t.Fatal(err)
		}
	}

	provider := administratorGroupTestProvider(t, store)
	now := time.Now().UTC().Truncate(time.Microsecond)
	firstPasswordText := "staged identity proof password one 2026"
	firstPassword, _ := localmanaged.NewPassword([]byte(firstPasswordText))
	defer firstPassword.Destroy()
	secondPassword, _ := localmanaged.NewPassword([]byte("staged identity proof password two 2026"))
	defer secondPassword.Destroy()
	thirdPassword, _ := localmanaged.NewPassword([]byte("staged identity proof password three 2026"))
	defer thirdPassword.Destroy()
	firstID, firstSubject := organizationID+"-employee-104982", "employee-104982"
	secondID, secondSubject := organizationID+"-employee-205781", "employee-205781"
	thirdID, thirdSubject := organizationID+"-employee-306442", "employee-306442"
	for index, account := range []struct {
		id, username, subject string
		password              *localmanaged.Password
		role                  webaccess.Role
	}{{firstID, "104982", firstSubject, firstPassword, webaccess.RoleSecurityAnalyst},
		{secondID, "205781", secondSubject, secondPassword, webaccess.RoleAuditor},
		{thirdID, "306442", thirdSubject, thirdPassword, webaccess.RoleAssetOwner}} {
		if _, err := provider.StageAccount(ctx, localmanaged.StageAccountRequest{SchemaVersion: localmanaged.SchemaVersion,
			OrganizationID: organizationID, AccountID: account.id, Username: account.username, ApplicationSubject: account.subject,
			Roles: []webaccess.Role{account.role}, Password: account.password, RequestedAt: now.Add(time.Duration(index) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	stage := adminauthority.StageGroupRequest{SchemaVersion: adminauthority.SchemaVersion, RequestID: "stage-proof-admins",
		OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID, DisplayName: adminauthority.DefaultDisplayName,
		Source:                adminauthority.Source{Kind: adminauthority.SourceLocalMembership, ProviderID: localmanaged.AdapterName},
		InitialLocalAccountID: firstID, InitialLocalSubject: firstSubject, ActorKind: adminauthority.ActorInstaller,
		ActorID: "installer-console", RequestedAt: now.Add(3 * time.Second)}
	if _, err := store.StageAdministratorGroup(ctx, stage); err != nil {
		t.Fatal(err)
	}
	providerDigestV1 := "sha3-384:" + strings.Repeat("c", 96)
	providerDigestV2 := "sha3-384:" + strings.Repeat("e", 96)
	configurationRequest := identityproof.StageConfigurationRequest{SchemaVersion: identityproof.SchemaVersion,
		RequestID: "stage-local-managed-config-v1", OrganizationID: organizationID,
		IdentityProfile: identityprofile.IdentityLocalManaged, ProviderID: localmanaged.AdapterName,
		ProviderConfigVersion: 1, ProviderConfigDigest: providerDigestV1, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, ActorID: "installer-console", RequestedAt: now.Add(3 * time.Second)}
	configuration, err := store.StageIdentityConfiguration(ctx, configurationRequest)
	if err != nil || configuration.Configuration.State != identityprofile.ActivationIdentityStaged || configuration.Replayed {
		t.Fatalf("staged configuration=%+v error=%v", configuration, err)
	}
	if replay, err := store.StageIdentityConfiguration(ctx, configurationRequest); err != nil || !replay.Replayed {
		t.Fatalf("configuration replay=%+v error=%v", replay, err)
	}
	changedConfiguration := configurationRequest
	changedConfiguration.ProviderConfigVersion = 2
	if _, err := store.StageIdentityConfiguration(ctx, changedConfiguration); !errors.Is(err, identityproof.ErrConflict) {
		t.Fatalf("changed configuration replay error=%v", err)
	}
	configurationV2 := configurationRequest
	configurationV2.RequestID, configurationV2.ProviderConfigVersion, configurationV2.ProviderConfigDigest =
		"stage-local-managed-config-v2", 2, providerDigestV2
	configurationV2.RequestedAt = now.Add(4 * time.Second)
	if staged, err := store.StageIdentityConfiguration(ctx, configurationV2); err != nil || staged.Replayed || staged.Configuration.ProviderConfigVersion != 2 {
		t.Fatalf("staged configuration v2=%+v error=%v", staged, err)
	}
	gapTx, err := appDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gapTx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	gapTime := now.Add(5 * time.Second)
	gapDigest := "sha3-384:" + strings.Repeat("f", 96)
	gapRequest, _ := json.Marshal(safeConfigurationRequest{SchemaVersion: identityproof.SchemaVersion,
		RequestID: "direct-gapped-config", OrganizationID: organizationID, IdentityProfile: string(identityprofile.IdentityLocalManaged),
		ProviderID: localmanaged.AdapterName, ProviderConfigVersion: 4, ProviderConfigDigest: gapDigest,
		MFA: string(identityprofile.MFANone), Assurance: string(identityprofile.AssuranceBaseline),
		ActorID: "installer-console", RequestedAt: gapTime})
	if _, err := gapTx.ExecContext(ctx, `INSERT INTO web_staged_identity_configurations(
		organization_id,schema_version,request_id,identity_profile,provider_id,provider_config_version,
		provider_config_digest,mfa_profile,assurance_policy,state,request_json,created_at)
		VALUES($1,'1.0.0','direct-gapped-config','local_managed_v1','local-managed',4,$2,'none','baseline','IDENTITY_STAGED',$3::jsonb,$4)`,
		organizationID, gapDigest, string(gapRequest), gapTime); !hasSQLState(err, "23514") {
		gapTx.Rollback()
		t.Fatalf("direct gapped configuration error=%v", err)
	}
	_ = gapTx.Rollback()
	proofService, err := identityproof.NewService(provider, store, store, store)
	if err != nil {
		t.Fatal(err)
	}
	insufficientTx, err := appDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := insufficientTx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	if err := insertRawIdentityProofSet(ctx, insufficientTx, organizationID, "direct-single-member-proof", "direct-single-member-request",
		2, providerDigestV2, 1, 1, firstID, firstSubject, secondID, secondSubject,
		1, now.Add(4*time.Second), now.Add(9*time.Second), `{}`); !hasSQLState(err, "23514") {
		insufficientTx.Rollback()
		t.Fatalf("direct single-member proof error=%v", err)
	}
	_ = insufficientTx.Rollback()
	sourceDigest, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.100"))
	proofRequest := identityproof.LocalManagedRequest{SchemaVersion: identityproof.SchemaVersion,
		RequestID: "prove-local-admin-group-v1", ProofSetID: "local-admin-group-proof-v1", OrganizationID: organizationID,
		ProviderID: localmanaged.AdapterName, ProviderConfigVersion: 2, ProviderConfigDigest: providerDigestV2,
		GroupID: adminauthority.BuiltInGroupID, ExpectedGroupVersion: 1, ExpectedMembershipVersion: 1,
		AccountID: firstID, Username: "104982", Subject: firstSubject, ExpectedCredentialVersion: 1,
		ExpectedLifecycleVersion: 1, ExpectedRevocationVersion: 1, SourceDigest: sourceDigest, Password: firstPassword,
		RecoveryAccountID: secondID, RecoveryUsername: "205781", RecoverySubject: secondSubject,
		ExpectedRecoveryCredentialVersion: 1, ExpectedRecoveryLifecycleVersion: 1, ExpectedRecoveryRevocationVersion: 1,
		RecoverySourceDigest: strings.Repeat("d", 96), RecoveryPassword: secondPassword,
		MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline,
		RequestedAt: now.Add(4 * time.Second), ExpiresAt: now.Add(9 * time.Second)}
	if _, err := proofService.ProveLocalManaged(ctx, proofRequest); !errors.Is(err, identityproof.ErrConflict) {
		t.Fatalf("single-member recovery proof error=%v", err)
	}
	oldConfigurationProof := proofRequest
	oldConfigurationProof.RequestID, oldConfigurationProof.ProofSetID = "superseded-config-proof", "superseded-config-proof"
	oldConfigurationProof.ProviderConfigVersion, oldConfigurationProof.ProviderConfigDigest = 1, providerDigestV1
	if _, err := proofService.ProveLocalManaged(ctx, oldConfigurationProof); !errors.Is(err, identityproof.ErrConflict) {
		t.Fatalf("superseded configuration proof error=%v", err)
	}
	var proofCount int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM web_identity_proof_sets WHERE organization_id=$1`, organizationID).Scan(&proofCount); err != nil || proofCount != 0 {
		t.Fatalf("incomplete proof persisted count=%d error=%v", proofCount, err)
	}

	addSecond := adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion, RequestID: "add-proof-admin-two",
		OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID, AccountID: secondID, Subject: secondSubject,
		Action: adminauthority.MembershipAdd, ExpectedGroupVersion: 1, ExpectedMembershipVersion: 1,
		ActorKind: adminauthority.ActorInstaller, ActorID: "installer-console", RequestedAt: now.Add(5 * time.Second)}
	if _, err := store.ApplyAdministratorMembership(ctx, addSecond); err != nil {
		t.Fatal(err)
	}
	proofRequest.ExpectedRecoveryRevocationVersion = 2
	incompleteTx, err := appDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := incompleteTx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	if err := insertRawIdentityProofSet(ctx, incompleteTx, organizationID, "direct-incomplete-proof", "direct-incomplete-request",
		2, providerDigestV2, 2, 2, firstID, firstSubject, secondID, secondSubject,
		2, now.Add(6*time.Second), now.Add(11*time.Second), `{}`); err != nil {
		incompleteTx.Rollback()
		t.Fatalf("insert direct incomplete proof: %v", err)
	}
	if err := incompleteTx.Commit(); !hasSQLState(err, "23514") {
		t.Fatalf("incomplete proof commit error=%v", err)
	}
	for index, invalidJSON := range []string{`{"password":"forbidden"}`, `{"metadata":{"password":"nested"}}`} {
		forbiddenTx, err := appDB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := forbiddenTx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
			t.Fatal(err)
		}
		if err := insertRawIdentityProofSet(ctx, forbiddenTx, organizationID, fmt.Sprintf("direct-forbidden-proof-%d", index),
			fmt.Sprintf("direct-forbidden-request-%d", index), 2, providerDigestV2, 2, 2, firstID, firstSubject,
			secondID, secondSubject, 2, now.Add(6*time.Second), now.Add(11*time.Second), invalidJSON); !hasSQLState(err, "23514") {
			forbiddenTx.Rollback()
			t.Fatalf("forbidden proof request field error=%v", err)
		}
		_ = forbiddenTx.Rollback()
	}
	proofRequest.ExpectedGroupVersion, proofRequest.ExpectedMembershipVersion = 2, 2
	proofRequest.RequestedAt, proofRequest.ExpiresAt = now.Add(6*time.Second), now.Add(11*time.Second)
	wrongPassword, _ := localmanaged.NewPassword([]byte("wrong staged identity proof password 2026"))
	defer wrongPassword.Destroy()
	wrongProof := proofRequest
	wrongProof.RequestID, wrongProof.ProofSetID, wrongProof.Password = "wrong-local-admin-proof", "wrong-local-admin-proof", wrongPassword
	if _, err := proofService.ProveLocalManaged(ctx, wrongProof); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong staged password proof error=%v", err)
	}
	wrongRecoveryPassword, _ := localmanaged.NewPassword([]byte("wrong staged recovery proof password 2026"))
	defer wrongRecoveryPassword.Destroy()
	wrongRecoveryProof := proofRequest
	wrongRecoveryProof.RequestID, wrongRecoveryProof.ProofSetID = "wrong-recovery-admin-proof", "wrong-recovery-admin-proof"
	wrongRecoveryProof.RecoveryPassword = wrongRecoveryPassword
	if _, err := proofService.ProveLocalManaged(ctx, wrongRecoveryProof); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong recovery administrator password proof error=%v", err)
	}
	type proofOutcome struct {
		result identityproof.Result
		err    error
	}
	outcomes := make(chan proofOutcome, 2)
	var proofWait sync.WaitGroup
	for range 2 {
		proofWait.Add(1)
		go func() {
			defer proofWait.Done()
			result, err := proofService.ProveLocalManaged(ctx, proofRequest)
			outcomes <- proofOutcome{result: result, err: err}
		}()
	}
	proofWait.Wait()
	close(outcomes)
	replays, firsts := 0, 0
	for outcome := range outcomes {
		if outcome.err != nil || identityproof.ValidateSet(outcome.result.Set) != nil {
			t.Fatalf("concurrent proof=%+v error=%v", outcome.result, outcome.err)
		}
		if outcome.result.Replayed {
			replays++
		} else {
			firsts++
		}
	}
	if firsts != 1 || replays != 1 {
		t.Fatalf("concurrent proof firsts=%d replays=%d", firsts, replays)
	}
	changedReplay := proofRequest
	changedReplay.ExpiresAt = changedReplay.ExpiresAt.Add(time.Second)
	if _, err := proofService.ProveLocalManaged(ctx, changedReplay); !errors.Is(err, identityproof.ErrConflict) {
		t.Fatalf("changed proof replay error=%v", err)
	}
	loaded, err := store.LoadIdentityProofSet(ctx, organizationID, proofRequest.ProofSetID, proofRequest.RequestedAt.Add(time.Second))
	if err != nil || identityproof.ValidateSet(loaded) != nil {
		t.Fatalf("loaded proof=%+v error=%v", loaded, err)
	}
	expectation := identityproof.ActivationExpectation{OrganizationID: organizationID, ProofSetID: proofRequest.ProofSetID,
		ProviderID: localmanaged.AdapterName, ProviderConfigVersion: 2, ProviderConfigDigest: providerDigestV2,
		GroupID: adminauthority.BuiltInGroupID, GroupVersion: 2, MembershipVersion: 2,
		AccountID: firstID, Subject: firstSubject, CredentialVersion: 1, LifecycleVersion: 1, RevocationVersion: 1,
		RecoveryAccountID: secondID, RecoverySubject: secondSubject, RecoveryCredentialVersion: 1,
		RecoveryLifecycleVersion: 1, RecoveryRevocationVersion: 2,
		MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline}
	if err := identityproof.ValidateForActivation(loaded, proofRequest.RequestedAt.Add(time.Second), expectation); err != nil {
		t.Fatal(err)
	}
	wrongExpectation := expectation
	wrongExpectation.Subject = secondSubject
	if !errors.Is(identityproof.ValidateForActivation(loaded, proofRequest.RequestedAt.Add(time.Second), wrongExpectation), identityproof.ErrConflict) {
		t.Fatal("subject-substituted activation expectation accepted")
	}
	if _, err := store.LoadIdentityProofSet(ctx, organizationID, proofRequest.ProofSetID, proofRequest.ExpiresAt); !errors.Is(err, identityproof.ErrConflict) {
		t.Fatalf("expired proof loaded: %v", err)
	}
	if _, err := store.LoadIdentityProofSet(ctx, otherOrganizationID, proofRequest.ProofSetID, proofRequest.RequestedAt.Add(time.Second)); err == nil {
		t.Fatal("cross-tenant proof loaded")
	}
	if _, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: "104982", Password: firstPassword, SourceDigest: sourceDigest,
		RequestedAt: now.Add(7 * time.Second)}); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("proof-only staged account received ordinary login: %v", err)
	}
	var sessions int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM web_sessions WHERE organization_id=$1`, organizationID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("proof authentication created sessions=%d error=%v", sessions, err)
	}

	addThird := adminauthority.MembershipRequest{SchemaVersion: adminauthority.SchemaVersion, RequestID: "add-proof-admin-three",
		OrganizationID: organizationID, GroupID: adminauthority.BuiltInGroupID, AccountID: thirdID, Subject: thirdSubject,
		Action: adminauthority.MembershipAdd, ExpectedGroupVersion: 2, ExpectedMembershipVersion: 2,
		ActorKind: adminauthority.ActorInstaller, ActorID: "installer-console", RequestedAt: now.Add(8 * time.Second)}
	if _, err := store.ApplyAdministratorMembership(ctx, addThird); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadIdentityProofSet(ctx, organizationID, proofRequest.ProofSetID, now.Add(9*time.Second)); !errors.Is(err, identityproof.ErrConflict) {
		t.Fatalf("stale group proof loaded: %v", err)
	}
	proofRequest.RequestID, proofRequest.ProofSetID = "prove-local-admin-group-v2", "local-admin-group-proof-v2"
	proofRequest.ExpectedGroupVersion, proofRequest.ExpectedMembershipVersion = 3, 3
	proofRequest.RequestedAt, proofRequest.ExpiresAt = now.Add(9*time.Second), now.Add(14*time.Second)
	secondProof, err := proofService.ProveLocalManaged(ctx, proofRequest)
	if err != nil || secondProof.Set.GroupVersion != 3 {
		t.Fatalf("second proof=%+v error=%v", secondProof, err)
	}
	revoke := identityproof.RevocationRequest{SchemaVersion: identityproof.SchemaVersion, RequestID: "revoke-local-admin-proof-v2",
		OrganizationID: organizationID, ProofSetID: proofRequest.ProofSetID, Reason: identityproof.RevocationOperator,
		RequestedAt: now.Add(10 * time.Second)}
	if revoked, err := store.RevokeIdentityProofSet(ctx, revoke); err != nil || revoked.Replayed {
		t.Fatalf("revocation=%+v error=%v", revoked, err)
	}
	if replay, err := store.RevokeIdentityProofSet(ctx, revoke); err != nil || !replay.Replayed {
		t.Fatalf("revocation replay=%+v error=%v", replay, err)
	}
	changedRevocation := revoke
	changedRevocation.Reason = identityproof.RevocationIdentityChanged
	if _, err := store.RevokeIdentityProofSet(ctx, changedRevocation); !errors.Is(err, identityproof.ErrConflict) {
		t.Fatalf("changed revocation replay error=%v", err)
	}
	secondRevocation := revoke
	secondRevocation.RequestID, secondRevocation.Reason = "second-revocation-request", identityproof.RevocationIdentityChanged
	if _, err := store.RevokeIdentityProofSet(ctx, secondRevocation); !errors.Is(err, identityproof.ErrConflict) {
		t.Fatalf("second revocation authority error=%v", err)
	}
	if _, err := store.LoadIdentityProofSet(ctx, organizationID, proofRequest.ProofSetID, now.Add(11*time.Second)); !errors.Is(err, identityproof.ErrConflict) {
		t.Fatalf("revoked proof loaded: %v", err)
	}

	if err := appDB.QueryRowContext(ctx, `SELECT count(*) FROM web_identity_proof_sets`).Scan(&proofCount); err != nil || proofCount != 0 {
		t.Fatalf("proof sets visible without tenant=%d error=%v", proofCount, err)
	}
	var configurations int
	if err := appDB.QueryRowContext(ctx, `SELECT count(*) FROM web_staged_identity_configurations`).Scan(&configurations); err != nil || configurations != 0 {
		t.Fatalf("staged configurations visible without tenant=%d error=%v", configurations, err)
	}
	if err := withTenantQuery(ctx, appDB, organizationID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE web_identity_proof_sets SET provider_config_version=2
			WHERE organization_id=$1 AND proof_set_id=$2`, organizationID, proofRequest.ProofSetID)
		return err
	}); err == nil {
		t.Fatal("application role mutated immutable identity proof set")
	}
	var receipts int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM web_identity_proof_receipts WHERE organization_id=$1`, organizationID).Scan(&receipts); err != nil || receipts != 10 {
		t.Fatalf("proof receipts=%d error=%v", receipts, err)
	}
	var persisted string
	if err := adminDB.QueryRowContext(ctx, `SELECT coalesce(string_agg(row_to_json(p)::text,''),'') FROM web_identity_proof_sets p
		WHERE organization_id=$1`, organizationID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{firstPasswordText, "staged identity proof password two 2026", `"username"`,
		"source_digest", "token", "assertion", "recovery_capability", "private_key"} {
		if strings.Contains(strings.ToLower(persisted), strings.ToLower(canary)) {
			t.Fatalf("proof persistence contains forbidden canary %q", canary)
		}
	}
}

func insertRawIdentityProofSet(ctx context.Context, tx *sql.Tx, organizationID, proofSetID, requestID string,
	providerVersion uint64, providerDigest string,
	groupVersion, membershipVersion uint64, accountID, subject, recoveryAccountID, recoverySubject string,
	recoveryRevocationVersion uint64, issuedAt, expiresAt time.Time, requestJSON string) error {
	if requestJSON == `{}` {
		body, err := json.Marshal(safeLocalProofRequest{SchemaVersion: identityproof.SchemaVersion, RequestID: requestID,
			ProofSetID: proofSetID, OrganizationID: organizationID, ProviderID: localmanaged.AdapterName,
			ProviderConfigVersion: providerVersion, ProviderConfigDigest: providerDigest,
			GroupID: adminauthority.BuiltInGroupID, ExpectedGroupVersion: groupVersion,
			ExpectedMembershipVersion: membershipVersion, AccountID: accountID, Subject: subject,
			ExpectedCredentialVersion: 1, ExpectedLifecycleVersion: 1, ExpectedRevocationVersion: 1,
			RecoveryAccountID: recoveryAccountID, RecoverySubject: recoverySubject,
			ExpectedRecoveryCredentialVersion: 1, ExpectedRecoveryLifecycleVersion: 1,
			ExpectedRecoveryRevocationVersion: recoveryRevocationVersion,
			MFA:                               string(identityprofile.MFANone), Assurance: string(identityprofile.AssuranceBaseline),
			RequestedAt: issuedAt, ExpiresAt: expiresAt})
		if err != nil {
			return err
		}
		requestJSON = string(body)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO web_identity_proof_sets(
		organization_id,proof_set_id,request_id,schema_version,identity_profile,provider_id,provider_config_version,
		provider_config_digest,group_id,group_version,membership_version,account_id,application_subject,
		credential_version,lifecycle_version,revocation_version,authentication_strength,mfa_profile,assurance_policy,
		recovery_profile,recovery_account_id,recovery_application_subject,recovery_credential_version,
		recovery_lifecycle_version,recovery_revocation_version,issued_at,expires_at,request_json)
		VALUES($1,$2,$3,'1.0.0','local_managed_v1','local-managed',$4,$5,'organization-administrators',$6,$7,$8,$9,
		1,1,1,'AAL1','none','baseline','LOCAL_PEER_ADMINISTRATOR_V1',$10,$11,1,1,$12,$13,$14,$15::jsonb)`,
		organizationID, proofSetID, requestID, providerVersion, providerDigest, groupVersion, membershipVersion, accountID, subject,
		recoveryAccountID, recoverySubject, recoveryRevocationVersion, issuedAt, expiresAt, requestJSON)
	return err
}
