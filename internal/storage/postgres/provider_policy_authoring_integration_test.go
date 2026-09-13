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

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresProviderChangePolicyAuthoring(t *testing.T) {
	adminDSN, appDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openIntegrationDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := New(app)
	organizationID, _ := randomID("provider-policy-authoring-")
	defer cleanupIntegrationOrganization(t, admin, organizationID)
	if _, err := admin.ExecContext(ctx, `INSERT INTO organizations(id,name) VALUES($1,'Historical provider policy tenant')`, organizationID); err != nil {
		t.Fatal(err)
	}
	provider, _ := managedUserTestProvider(t, store)
	base := time.Now().UTC().Truncate(time.Second)
	_, primaryPassword := activateManagedUserAdministratorFoundation(t, ctx, store, provider, organizationID, base)
	defer primaryPassword.Destroy()
	recoveryPassword, err := localmanaged.NewPassword([]byte("managed user recovery administrator password 2026"))
	if err != nil {
		t.Fatal(err)
	}
	defer recoveryPassword.Destroy()
	primarySession, primaryCSRF := createPolicyAuthoringSession(t, ctx, store, provider, organizationID,
		"admin.104982", primaryPassword, "192.0.2.220", "policy-primary-session", base.Add(8*time.Second))
	recoverySession, recoveryCSRF := createPolicyAuthoringSession(t, ctx, store, provider, organizationID,
		"admin.205781", recoveryPassword, "192.0.2.221", "policy-recovery-session", base.Add(8*time.Second))

	grants, _ := NewProductionAdministratorGrantSource(store, nil)
	managed, _ := NewPostgresManagedBrowserSessionSource(store)
	custody, _ := providermanagement.NewProductionBrowserSessionCustody(managed, nil)
	policies, _ := NewProductionBrowserPolicySource(store)
	approvals, _ := NewProductionBrowserApprovalSource(store)
	governance, err := providermanagement.NewProductionBrowserGovernance(grants, custody, policies, approvals)
	if err != nil {
		t.Fatal(err)
	}
	workflow, err := NewProductionProviderBrowserStore(store, productionProviderTestFixture{}, governance, organizationID)
	if err != nil {
		t.Fatal(err)
	}
	at := base.Add(9 * time.Second)
	primaryKey, _ := webaccess.DigestOpaque(primarySession, webaccess.PurposeSession)
	primaryRecord, recordErr := store.Load(ctx, organizationID, primaryKey)
	primaryAuthority, authorityErr := store.AuthorizeProviderRead(ctx, primarySession, at)
	group, groupErr := grants.RequiredGroup(ctx, organizationID, primaryRecord.ProviderID, at)
	grant, grantErr := grants.CurrentGrant(ctx, organizationID, primaryRecord.ProviderID, primaryRecord.Subject, at)
	if recordErr != nil || authorityErr != nil || groupErr != nil || grantErr != nil ||
		providermanagement.ValidateAdministratorGrant(grant, organizationID, primaryRecord.ProviderID, primaryRecord.Subject, group, at) != nil ||
		custody.ValidateBrowserSession(ctx, primaryRecord, at) != nil ||
		governance.VerifyCurrentAdministrator(ctx, primaryRecord, primaryAuthority, at) != nil {
		t.Fatalf("policy authoring precondition record=%v authority=%v group=%v grant=%v", recordErr, authorityErr, groupErr, grantErr)
	}
	if _, err := workflow.ReadProviderChangePolicy(ctx, primarySession, identityprofile.PlaneAdministration, at); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("missing policy did not fail closed: %v", err)
	}
	initialization := providermanagement.PolicyInitializationRequest{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
		RequestID: "initialize-provider-policy"}
	initialized, err := workflow.InitializeProviderChangePolicies(ctx, primarySession, primaryCSRF, initialization, at)
	if err != nil || len(initialized.Policies) != 2 || initialized.Replayed {
		t.Fatalf("initialization=%+v error=%v", initialized, err)
	}
	replayedInitialization, err := workflow.InitializeProviderChangePolicies(ctx, primarySession, primaryCSRF, initialization, at.Add(time.Second))
	if err != nil || !replayedInitialization.Replayed || len(replayedInitialization.Policies) != 2 {
		t.Fatalf("initialization replay=%+v error=%v", replayedInitialization, err)
	}
	if _, err := workflow.InitializeProviderChangePolicies(ctx, primarySession, primaryCSRF,
		providermanagement.PolicyInitializationRequest{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
			RequestID: "different-initialization"}, at.Add(time.Second)); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("initialized tenant accepted a new no-op receipt: %v", err)
	}

	current, err := workflow.ReadProviderChangePolicy(ctx, primarySession, identityprofile.PlaneAdministration, at.Add(time.Second))
	if err != nil || current.Version != 1 || current.RequireApproval {
		t.Fatalf("current policy=%+v error=%v", current, err)
	}
	firstRequest := policyProposalRequest("policy-proposal-1", current, webaccess.StrengthAAL1, 600, true)
	first, err := workflow.ProposeProviderChangePolicy(ctx, primarySession, primaryCSRF, firstRequest, at.Add(2*time.Second))
	if err != nil || first.Impact != providermanagement.PolicyImpactTightening || first.Replayed {
		t.Fatalf("first proposal=%+v error=%v", first, err)
	}
	firstReplay, err := workflow.ProposeProviderChangePolicy(ctx, primarySession, primaryCSRF, firstRequest, at.Add(3*time.Second))
	if err != nil || !firstReplay.Replayed || firstReplay.CommandDigest != first.CommandDigest {
		t.Fatalf("proposal replay=%+v error=%v", firstReplay, err)
	}
	duplicateRequest := firstRequest
	duplicateRequest.RequestID = "policy-proposal-1-duplicate"
	deduplicated, err := workflow.ProposeProviderChangePolicy(ctx, primarySession, primaryCSRF, duplicateRequest, at.Add(3*time.Second))
	if err != nil || !deduplicated.Replayed || deduplicated.ProposalID != first.ProposalID {
		t.Fatalf("equivalent active proposal was duplicated: proposal=%+v error=%v", deduplicated, err)
	}
	listed, err := workflow.ListProviderChangePolicyProposals(ctx, primarySession, identityprofile.PlaneAdministration, at.Add(3*time.Second))
	if err != nil || len(listed) != 1 || listed[0].ProposalID != first.ProposalID {
		t.Fatalf("listed proposals=%+v error=%v", listed, err)
	}
	firstApply := policyApprovalRequest("policy-apply-1", first)
	if _, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF, firstApply, at.Add(4*time.Second)); !errors.Is(err, providermanagement.ErrForbidden) {
		t.Fatalf("two-administrator policy enabled without opt-in approval: %v", err)
	}
	firstApprovalRequest := policyApprovalRequest("policy-approval-1", first)
	if _, err := workflow.ApproveProviderChangePolicy(ctx, primarySession, primaryCSRF, firstApprovalRequest, at.Add(4*time.Second)); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("self approval enabled two-administrator policy: %v", err)
	}
	if _, err := workflow.ApproveProviderChangePolicy(ctx, recoverySession, recoveryCSRF, firstApprovalRequest, at.Add(4*time.Second)); err != nil {
		t.Fatalf("independent opt-in approval failed: %v", err)
	}
	applied, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF, firstApply, at.Add(5*time.Second))
	if err != nil || applied.Policy.Version != 2 || !applied.Policy.RequireApproval || applied.Replayed {
		t.Fatalf("first apply=%+v error=%v", applied, err)
	}
	firstAppliedReplay, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF, firstApply, at.Add(6*time.Second))
	if err != nil || !firstAppliedReplay.Replayed || firstAppliedReplay.Policy.Digest != applied.Policy.Digest {
		t.Fatalf("first apply replay=%+v error=%v", firstAppliedReplay, err)
	}

	secondRequest := policyProposalRequest("policy-proposal-2", applied.Policy, webaccess.StrengthAAL1, 900, false)
	second, err := workflow.ProposeProviderChangePolicy(ctx, primarySession, primaryCSRF, secondRequest, at.Add(6*time.Second))
	if err != nil || second.Impact != providermanagement.PolicyImpactRelaxing {
		t.Fatalf("second proposal=%+v error=%v", second, err)
	}
	secondApply := policyApprovalRequest("policy-apply-2", second)
	if _, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF, secondApply, at.Add(7*time.Second)); !errors.Is(err, providermanagement.ErrForbidden) {
		t.Fatalf("policy requiring approval changed without approval: %v", err)
	}
	approvalRequest := policyApprovalRequest("policy-approval-2", second)
	if _, err := workflow.ApproveProviderChangePolicy(ctx, primarySession, primaryCSRF, approvalRequest, at.Add(7*time.Second)); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("self approval accepted: %v", err)
	}
	approved, err := workflow.ApproveProviderChangePolicy(ctx, recoverySession, recoveryCSRF, approvalRequest, at.Add(7*time.Second))
	if err != nil || approved.ApproverSubject == approved.ActorSubject || approved.Replayed {
		t.Fatalf("approval=%+v error=%v", approved, err)
	}
	if _, err := admin.ExecContext(ctx, `INSERT INTO web_provider_change_approvals(
		organization_id,approval_id,schema_version,access_plane,actor_subject,approver_subject,
		command_digest,policy_digest,approved_at,expires_at,proposal_id)
		VALUES($1,'substituted-approval','1.0.0','ADMINISTRATION','substituted-actor','other-approver',$2,$3,$4,$5,$6)`,
		organizationID, second.CommandDigest, second.CurrentPolicy.Digest, at.Add(7*time.Second),
		at.Add(8*time.Second), second.ProposalID); err == nil {
		t.Fatal("composite proposal authority accepted a substituted approval actor")
	}
	approvedReplay, err := workflow.ApproveProviderChangePolicy(ctx, recoverySession, recoveryCSRF, approvalRequest, at.Add(8*time.Second))
	if err != nil || !approvedReplay.Replayed || approvedReplay.ApprovalID != approved.ApprovalID {
		t.Fatalf("approval replay=%+v error=%v", approvedReplay, err)
	}
	if _, err := workflow.ApplyProviderChangePolicy(ctx, recoverySession, recoveryCSRF, secondApply, at.Add(8*time.Second)); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("non-author proposal actor applied policy: %v", err)
	}
	secondApplied, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF, secondApply, at.Add(8*time.Second))
	if err != nil || secondApplied.Policy.Version != 3 || secondApplied.Policy.RequireApproval {
		t.Fatalf("approved apply=%+v error=%v", secondApplied, err)
	}
	secondAppliedReplay, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF, secondApply, at.Add(9*time.Second))
	if err != nil || !secondAppliedReplay.Replayed {
		t.Fatalf("approved apply replay=%+v error=%v", secondAppliedReplay, err)
	}
	changedApply := secondApply
	changedApply.ProposalID = first.ProposalID
	if _, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF, changedApply, at.Add(9*time.Second)); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("changed apply replay accepted: %v", err)
	}

	unsafeStrengthRequest := policyProposalRequest("policy-proposal-unsafe-strength", secondApplied.Policy, webaccess.StrengthAAL2, 600, false)
	unsafeStrength, err := workflow.ProposeProviderChangePolicy(ctx, primarySession, primaryCSRF, unsafeStrengthRequest, at.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF,
		policyApprovalRequest("policy-apply-unsafe-strength", unsafeStrength), at.Add(11*time.Second)); !errors.Is(err, providermanagement.ErrForbidden) {
		t.Fatalf("policy that current session cannot satisfy was applied: %v", err)
	}
	if _, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF,
		policyApprovalRequest("policy-apply-expired", unsafeStrength), unsafeStrength.ExpiresAt); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("expired proposal was accepted: %v", err)
	}
	withdrawRequest := policyProposalRequest("policy-proposal-withdraw", secondApplied.Policy, webaccess.StrengthAAL1, 480, false)
	toWithdraw, err := workflow.ProposeProviderChangePolicy(ctx, primarySession, primaryCSRF, withdrawRequest, at.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	withdrawalRequest := policyWithdrawalRequest("policy-withdraw-1", toWithdraw)
	if _, err := workflow.WithdrawProviderChangePolicyProposal(ctx, recoverySession, recoveryCSRF,
		withdrawalRequest, at.Add(11*time.Second)); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("different administrator withdrew actor-owned proposal: %v", err)
	}
	withdrawn, err := workflow.WithdrawProviderChangePolicyProposal(ctx, primarySession, primaryCSRF, withdrawalRequest, at.Add(11*time.Second))
	if err != nil || withdrawn.Replayed || withdrawn.ProposalID != toWithdraw.ProposalID {
		t.Fatalf("withdrawal=%+v error=%v", withdrawn, err)
	}
	withdrawnReplay, err := workflow.WithdrawProviderChangePolicyProposal(ctx, primarySession, primaryCSRF, withdrawalRequest, at.Add(12*time.Second))
	if err != nil || !withdrawnReplay.Replayed {
		t.Fatalf("withdrawal replay=%+v error=%v", withdrawnReplay, err)
	}
	changedWithdrawal := withdrawalRequest
	changedWithdrawal.ExpectedCommandDigest = second.CommandDigest
	if _, err := workflow.WithdrawProviderChangePolicyProposal(ctx, primarySession, primaryCSRF,
		changedWithdrawal, at.Add(12*time.Second)); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("changed withdrawal replay accepted: %v", err)
	}
	if _, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF,
		policyApprovalRequest("policy-apply-withdrawn", toWithdraw), at.Add(11*time.Second)); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("withdrawn proposal was applied: %v", err)
	}
	thirdRequest := policyProposalRequest("policy-proposal-3", secondApplied.Policy, webaccess.StrengthAAL1, 600, false)
	third, err := workflow.ProposeProviderChangePolicy(ctx, primarySession, primaryCSRF, thirdRequest, at.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	staleRequest := policyProposalRequest("policy-proposal-stale", secondApplied.Policy, webaccess.StrengthAAL1, 300, false)
	stale, err := workflow.ProposeProviderChangePolicy(ctx, primarySession, primaryCSRF, staleRequest, at.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	thirdApply := policyApprovalRequest("policy-apply-3", third)
	var wait sync.WaitGroup
	outcomes := make(chan providermanagement.PolicyApplyResult, 2)
	errorsSeen := make(chan error, 2)
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			result, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF, thirdApply, at.Add(11*time.Second))
			outcomes <- result
			errorsSeen <- err
		}()
	}
	wait.Wait()
	close(outcomes)
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Fatalf("concurrent exact apply failed: %v", err)
		}
	}
	replays := 0
	for result := range outcomes {
		if result.Replayed {
			replays++
		}
	}
	if replays != 1 {
		t.Fatalf("concurrent exact apply replays=%d", replays)
	}
	if _, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF,
		policyApprovalRequest("policy-apply-stale", stale), at.Add(11*time.Second)); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("stale concurrent proposal applied: %v", err)
	}
	actionable, err := workflow.ListProviderChangePolicyProposals(ctx, primarySession, identityprofile.PlaneAdministration, at.Add(12*time.Second))
	if err != nil || len(actionable) != 0 {
		t.Fatalf("superseded, applied or withdrawn proposals remained active: count=%d error=%v", len(actionable), err)
	}
	history, err := workflow.ListProviderChangePolicyProposalHistory(ctx, primarySession, identityprofile.PlaneAdministration, at.Add(12*time.Second))
	if err != nil || len(history) < 6 {
		t.Fatalf("proposal history count=%d error=%v", len(history), err)
	}
	statuses := map[string]providermanagement.PolicyProposalStatus{}
	for _, view := range history {
		statuses[view.Proposal.ProposalID] = view.Status
	}
	for proposalID, expected := range map[string]providermanagement.PolicyProposalStatus{
		first.ProposalID:          providermanagement.PolicyProposalApplied,
		second.ProposalID:         providermanagement.PolicyProposalApplied,
		third.ProposalID:          providermanagement.PolicyProposalApplied,
		toWithdraw.ProposalID:     providermanagement.PolicyProposalWithdrawn,
		unsafeStrength.ProposalID: providermanagement.PolicyProposalSuperseded,
		stale.ProposalID:          providermanagement.PolicyProposalSuperseded,
	} {
		if statuses[proposalID] != expected {
			t.Fatalf("proposal %s status=%s want=%s", proposalID, statuses[proposalID], expected)
		}
	}
	expiredHistory, err := workflow.ListProviderChangePolicyProposalHistory(ctx, primarySession,
		identityprofile.PlaneAdministration, unsafeStrength.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range expiredHistory {
		if view.Proposal.ProposalID == unsafeStrength.ProposalID && view.Status != providermanagement.PolicyProposalExpired {
			t.Fatalf("expired proposal history status=%s", view.Status)
		}
	}
	latest, err := workflow.ReadProviderChangePolicy(ctx, primarySession, identityprofile.PlaneAdministration, at.Add(13*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	raceRequest := policyProposalRequest("policy-proposal-terminal-race", latest, webaccess.StrengthAAL1, 540, false)
	raceProposal, err := workflow.ProposeProviderChangePolicy(ctx, primarySession, primaryCSRF, raceRequest, at.Add(13*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	raceErrors := make(chan error, 2)
	wait.Add(2)
	go func() {
		defer wait.Done()
		_, err := workflow.ApplyProviderChangePolicy(ctx, primarySession, primaryCSRF,
			policyApprovalRequest("policy-apply-terminal-race", raceProposal), at.Add(14*time.Second))
		raceErrors <- err
	}()
	go func() {
		defer wait.Done()
		_, err := workflow.WithdrawProviderChangePolicyProposal(ctx, primarySession, primaryCSRF,
			policyWithdrawalRequest("policy-withdraw-terminal-race", raceProposal), at.Add(14*time.Second))
		raceErrors <- err
	}()
	wait.Wait()
	close(raceErrors)
	raceSuccesses, raceConflicts := 0, 0
	for err := range raceErrors {
		switch {
		case err == nil:
			raceSuccesses++
		case errors.Is(err, providermanagement.ErrConflict):
			raceConflicts++
		default:
			t.Fatalf("unexpected activation/withdrawal race error: %v", err)
		}
	}
	if raceSuccesses != 1 || raceConflicts != 1 {
		t.Fatalf("activation/withdrawal race success=%d conflict=%d", raceSuccesses, raceConflicts)
	}

	var invisible int
	if err := app.QueryRowContext(ctx, `SELECT count(*) FROM web_provider_change_policy_proposals`).Scan(&invisible); err != nil || invisible != 0 {
		t.Fatalf("proposal RLS visible without tenant=%d error=%v", invisible, err)
	}
	if _, err := admin.ExecContext(ctx, `UPDATE web_provider_change_policies SET require_approval=true WHERE organization_id=$1`, organizationID); err == nil {
		t.Fatal("immutable policy history was updated")
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if _, err := workflow.ProposeProviderChangePolicy(cancelled, primarySession, primaryCSRF, thirdRequest, at.Add(12*time.Second)); err == nil {
		t.Fatal("cancelled policy proposal reached persistence")
	}
	var persisted string
	if err := admin.QueryRowContext(ctx, `SELECT string_agg(value,' ') FROM (
		SELECT row_to_json(p)::text value FROM web_provider_change_policy_proposals p WHERE organization_id=$1
		UNION ALL SELECT row_to_json(a)::text FROM web_provider_change_approvals a WHERE organization_id=$1
		UNION ALL SELECT row_to_json(r)::text FROM web_provider_change_policy_apply_receipts r WHERE organization_id=$1
		UNION ALL SELECT row_to_json(i)::text FROM web_provider_change_policy_initializations i WHERE organization_id=$1) records`,
		organizationID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{primarySession.Reveal(), recoverySession.Reveal(), primaryCSRF.Reveal(), recoveryCSRF.Reveal(), "password", "private_key", "access_token", "cookie"} {
		if strings.Contains(strings.ToLower(persisted), strings.ToLower(forbidden)) {
			t.Fatalf("policy authoring persistence contained forbidden value %q", forbidden)
		}
	}
}

func createPolicyAuthoringSession(t *testing.T, ctx context.Context, store *Store, provider *localmanaged.Provider,
	organizationID, username string, password *localmanaged.Password, address, requestID string, at time.Time) (webaccess.OpaqueValue, webaccess.OpaqueValue) {
	t.Helper()
	source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr(address))
	authenticated, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: username, Password: password, SourceDigest: source, RequestedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	session, sessionKey, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, csrfKey, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionKey, CSRF: csrfKey,
		OrganizationID: organizationID, Subject: authenticated.Principal.Subject, ProviderID: authenticated.ProviderID,
		Roles: authenticated.Principal.Roles, Strength: authenticated.Strength, State: webaccess.SessionActive,
		CustodyReference: authenticated.CustodyReference, AuthenticatedAt: at, IssuedAt: at, LastSeenAt: at,
		IdleExpiresAt: at.Add(30 * time.Minute), AbsoluteExpiresAt: at.Add(time.Hour),
		RevocationVersion: authenticated.Principal.RevocationVersion, Version: 1}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: requestID, Record: record},
		webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	return session, csrf
}

func policyProposalRequest(requestID string, current providermanagement.BrowserChangePolicy,
	strength webaccess.AuthenticationStrength, maximumAge uint32, approval bool) providermanagement.PolicyProposalRequest {
	return providermanagement.PolicyProposalRequest{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
		RequestID: requestID, Plane: current.Plane, ExpectedPolicyVersion: current.Version,
		ExpectedPolicyDigest: current.Digest, MinimumStrength: strength,
		MaximumAuthenticationAgeSeconds: maximumAge, RequireApproval: approval}
}

func policyApprovalRequest(requestID string, proposal providermanagement.PolicyProposal) providermanagement.PolicyApprovalRequest {
	return providermanagement.PolicyApprovalRequest{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
		RequestID: requestID, ProposalID: proposal.ProposalID,
		ExpectedPolicyVersion: proposal.CurrentPolicy.Version, ExpectedPolicyDigest: proposal.CurrentPolicy.Digest,
		ExpectedCommandDigest: proposal.CommandDigest}
}

func policyWithdrawalRequest(requestID string, proposal providermanagement.PolicyProposal) providermanagement.PolicyWithdrawalRequest {
	return providermanagement.PolicyWithdrawalRequest{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
		RequestID: requestID, ProposalID: proposal.ProposalID,
		ExpectedPolicyVersion: proposal.CurrentPolicy.Version, ExpectedPolicyDigest: proposal.CurrentPolicy.Digest,
		ExpectedCommandDigest: proposal.CommandDigest}
}
