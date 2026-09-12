//go:build postgres_integration

package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
)

// Evaluation-only independent governance fixture. These are not real IdP or
// production custody adapters, and session role text is deliberately unused.
type browserGovernanceFixture struct {
	group, custody, policy bool
	now                    func() time.Time
}

func (*browserGovernanceFixture) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-provider-browser-governance", Class: webaccess.ClassEvaluation}
}

func (g *browserGovernanceFixture) RequiredGroup(context.Context, string, string, time.Time) (string, error) {
	return "governed-group", nil
}
func (g *browserGovernanceFixture) CurrentGrant(_ context.Context, org, provider, subject string, _ time.Time) (providermanagement.AdministratorGrant, error) {
	return providermanagement.AdministratorGrant{OrganizationID: org, ProviderID: provider, Subject: subject, GroupID: "governed-group", Version: 1, Active: g.group, ObservedAt: g.now(), ExpiresAt: g.now().Add(30 * time.Second)}, nil
}
func (g *browserGovernanceFixture) ValidateBrowserSession(context.Context, webaccess.SessionRecord, time.Time) error {
	if !g.custody {
		return providermanagement.ErrForbidden
	}
	return nil
}
func (g *browserGovernanceFixture) CurrentBrowserPolicy(_ context.Context, org string, plane identityprofile.AccessPlane,
	_ time.Time) (providermanagement.BrowserChangePolicy, error) {
	policy := providermanagement.BrowserChangePolicy{SchemaVersion: "1.0.0", OrganizationID: org, Plane: plane, Version: 1, MinimumStrength: webaccess.StrengthAAL1, MaximumAuthenticationAgeSeconds: 900, RequireApproval: !g.policy}
	policy.Digest, _ = providermanagement.BrowserPolicyDigest(policy)
	return policy, nil
}
func (g *browserGovernanceFixture) CurrentBrowserApproval(context.Context, string, string, string, string,
	time.Time) (providermanagement.BrowserApproval, error) {
	return providermanagement.BrowserApproval{}, providermanagement.ErrForbidden
}

func TestPostgresProviderBrowserMutations(t *testing.T) {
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
	store, _ := NewWithProviderRuntimeCapabilities(app, &providerRuntimeCapabilityFixture{sourceID: "evaluation-browser-runtime"})
	org, _ := randomID("provider-browser-")
	defer cleanupIntegrationOrganization(t, admin, org)
	if err := store.UpsertOrganization(ctx, Organization{ID: org, Name: "Browser test"}); err != nil {
		t.Fatal(err)
	}
	provider, _ := managedUserTestProvider(t, store)
	base := time.Now().UTC().Truncate(time.Second)
	actor, password := activateManagedUserAdministratorFoundation(t, ctx, store, provider, org, base)
	defer password.Destroy()
	at := base.Add(10 * time.Second)
	governance := &browserGovernanceFixture{true, true, true, func() time.Time { return at }}
	verifiedGovernance, err := providermanagement.NewBrowserGovernance(governance, governance, governance, governance)
	if err != nil {
		t.Fatal(err)
	}
	tester := &postgresProviderTester{}
	workflow, err := NewProviderBrowserStore(store, tester, verifiedGovernance, org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewProviderBrowserStore(store, tester, nil, org); err == nil {
		t.Fatal("missing governance accepted")
	}
	if _, err := NewProductionProviderBrowserStore(store, tester, verifiedGovernance, org); err == nil {
		t.Fatal("evaluation governance entered production browser workflow")
	}
	newSession := func(providerID, subject, requestID string) (webaccess.OpaqueValue, webaccess.OpaqueValue) {
		revocationVersion := uint64(1)
		if providerID == localmanaged.AdapterName {
			revocationVersion = actor.RevocationVersion
		}
		session, key, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
		csrf, csrfKey, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
		policy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: time.Hour}
		record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: key, CSRF: csrfKey, OrganizationID: org, Subject: subject, ProviderID: providerID,
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Strength: webaccess.StrengthAAL1, State: webaccess.SessionActive,
			CustodyReference: webaccess.CustodyReference{Adapter: "development-memory", Value: "memory://browser-fixture", Version: 1},
			AuthenticatedAt:  at, IssuedAt: at, LastSeenAt: at, IdleExpiresAt: at.Add(policy.IdleTTL), AbsoluteExpiresAt: at.Add(policy.AbsoluteTTL), RevocationVersion: revocationVersion, Version: 1}
		if err := store.Create(ctx, webaccess.CreateRequest{RequestID: requestID, Record: record}, policy); err != nil {
			t.Fatal(err)
		}
		return session, csrf
	}
	session, csrf := newSession(localmanaged.AdapterName, actor.ApplicationSubject, "local-browser-session")
	var handler http.Handler
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	defer server.Close()
	mutation, err := webbff.NewProviderMutationHandler(webbff.ProviderManagementHandlerConfig{SchemaVersion: "1.0.0", PrivateOrigin: server.URL, OrganizationID: org, PrivateOnly: true, MaximumConcurrent: 4}, workflow, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	handler, err = webbff.NewPrivateProviderMutationMux(mutation)
	if err != nil {
		t.Fatal(err)
	}
	request := func(operation, action string, value any, confirmation string) (int, []byte) {
		body, _ := json.Marshal(value)
		req, _ := http.NewRequestWithContext(ctx, "POST", server.URL+"/admin/api/identity-providers/"+operation+"/"+action, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", server.URL)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("X-CSRF-Token", csrf.Reveal())
		req.AddCookie(&http.Cookie{Name: "__Host-pqcscan-session", Value: session.Reveal()})
		req.AddCookie(&http.Cookie{Name: "__Host-pqcscan-csrf", Value: csrf.Reveal()})
		if confirmation != "" {
			req.Header.Set("X-Provider-Confirmation", confirmation)
		}
		response, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var output json.RawMessage
		if err := json.NewDecoder(response.Body).Decode(&output); err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, output
	}
	issue := func(action string, value any) string {
		status, body := request("confirm", action, value, "")
		if status != 200 {
			t.Fatalf("issue %s status=%d body=%s", action, status, body)
		}
		var output struct {
			Confirmation string `json:"confirmation"`
		}
		if json.Unmarshal(body, &output) != nil || output.Confirmation == "" {
			t.Fatal("missing confirmation")
		}
		return output.Confirmation
	}
	create := providerManagementCreateRequest("browser-provider", "browser-create")
	confirmation := issue("create", create)
	governance.group = false
	if status, _ := request("execute", "create", create, confirmation); status != 403 {
		t.Fatalf("removed group status=%d", status)
	}
	governance.group = true
	governance.custody = false
	if status, _ := request("execute", "create", create, confirmation); status != 403 {
		t.Fatalf("lost custody status=%d", status)
	}
	governance.custody = true
	governance.policy = false
	if status, _ := request("execute", "create", create, confirmation); status != 403 {
		t.Fatalf("changed policy status=%d", status)
	}
	governance.policy = true
	changed := create
	changed.DisplayName = "changed"
	if status, _ := request("execute", "create", changed, confirmation); status != 409 {
		t.Fatalf("changed command status=%d", status)
	}
	if status, body := request("execute", "create", create, confirmation); status != 200 {
		t.Fatalf("create status=%d body=%s", status, body)
	}
	if status, _ := request("execute", "create", create, confirmation); status != 200 {
		t.Fatalf("replay status=%d", status)
	}
	// Reconstruct the workflow to prove confirmations are not process-local.
	workflow, err = NewProviderBrowserStore(store, tester, verifiedGovernance, org)
	if err != nil {
		t.Fatal(err)
	}
	at = at.Add(10 * time.Second)
	tester.testedAt = at
	test := providermanagement.TestRequest{SchemaVersion: "1.0.0", RequestID: "browser-test", TestID: "browser-test", ProviderID: create.ProviderID, ExpectedProviderVersion: 1}
	testBody, _ := json.Marshal(test)
	testCommand, _ := providermanagement.ParseBrowserCommand("test", testBody)
	state, stateDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	expires, err := workflow.BeginProviderTestAttempt(ctx, session, csrf, testCommand, stateDigest, at)
	if err != nil || expires != at.Add(5*time.Minute) {
		t.Fatalf("begin test attempt: %v", err)
	}
	if replayExpiry, err := workflow.BeginProviderTestAttempt(ctx, session, csrf, testCommand, stateDigest, at); err != nil || replayExpiry != expires {
		t.Fatal("begin replay changed attempt")
	}
	wrongState, wrongDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	if _, err := workflow.BeginProviderTestAttempt(ctx, session, csrf, testCommand, wrongDigest, at); err == nil {
		t.Fatal("changed state replay accepted")
	}
	if _, err := workflow.ClaimProviderTestAttempt(ctx, session, csrf, wrongState, testCommand, at); err == nil {
		t.Fatal("wrong state accepted")
	}
	attemptOtherSession, attemptOtherCSRF := newSession(localmanaged.AdapterName, actor.ApplicationSubject, "second-test-session")
	if _, err := workflow.ClaimProviderTestAttempt(ctx, attemptOtherSession, attemptOtherCSRF, state, testCommand, at); err == nil {
		t.Fatal("other session claimed test")
	}
	governance.group = false
	if _, err := workflow.ClaimProviderTestAttempt(ctx, session, csrf, state, testCommand, at); err == nil {
		t.Fatal("revoked group claimed test")
	}
	governance.group = true
	// Reconstruction must retain the one-use claim in PostgreSQL.
	savedAt := at
	at = expires
	if _, err := workflow.BeginProviderTestAttempt(ctx, session, csrf, testCommand, stateDigest, at); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatal("expired attempt restarted or returned an unexpected denial")
	}
	if _, err := workflow.ClaimProviderTestAttempt(ctx, session, csrf, state, testCommand, at); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatal("expired attempt claimed or returned an unexpected denial")
	}
	at = savedAt
	rebuilt, _ := NewProviderBrowserStore(store, tester, verifiedGovernance, org)
	var claimWG sync.WaitGroup
	claims := make(chan error, 2)
	for range 2 {
		claimWG.Add(1)
		go func() {
			defer claimWG.Done()
			_, err := rebuilt.ClaimProviderTestAttempt(ctx, session, csrf, state, testCommand, at)
			claims <- err
		}()
	}
	claimWG.Wait()
	close(claims)
	winners := 0
	for err := range claims {
		if err == nil {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("callback claim winners=%d", winners)
	}
	if _, err := workflow.ClaimProviderTestAttempt(ctx, session, csrf, state, testCommand, at); err == nil {
		t.Fatal("claim reopened after reconstruction")
	}
	var attemptBody string
	if err := admin.QueryRowContext(ctx, `SELECT row_to_json(a)::text FROM web_provider_test_attempts a WHERE organization_id=$1 AND test_id=$2`, org, test.TestID).Scan(&attemptBody); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{state.Reveal(), session.Reveal(), csrf.Reveal()} {
		if strings.Contains(attemptBody, body) {
			t.Fatal("attempt persisted browser material")
		}
	}
	var attemptsVisible int
	if err := app.QueryRowContext(ctx, `SELECT count(*) FROM web_provider_test_attempts`).Scan(&attemptsVisible); err != nil || attemptsVisible != 0 {
		t.Fatal("attempt RLS failed without tenant")
	}
	confirmation = issue("test", test)
	tester.testedAt = at.Add(time.Hour)
	if status, _ := request("execute", "test", test, confirmation); status != 503 {
		t.Fatalf("invalid proof did not roll back: %d", status)
	}
	tester.testedAt = at
	candidateForProof, err := store.GetCandidate(ctx, providerManagementAuthority(actor, at), create.ProviderID)
	if err != nil {
		t.Fatal(err)
	}
	verifiedProof, err := tester.TestProvider(ctx, candidateForProof, test)
	if err != nil {
		t.Fatal(err)
	}
	confirmationValue, _ := webaccess.ParseOpaqueValue(confirmation)
	badProof := verifiedProof.DefensiveCopy()
	badProof.ExternalGroupID = "wrong-group"
	if _, err := rebuilt.CompleteProviderTestAttempt(ctx, session, csrf, confirmationValue, state, testCommand, badProof, at); err == nil {
		t.Fatal("unmatched proof completed test")
	}
	completed, err := rebuilt.CompleteProviderTestAttempt(ctx, session, csrf, confirmationValue, state, testCommand, verifiedProof, at)
	if err != nil || completed.Candidate.State != providermanagement.StateTested {
		t.Fatalf("verified completion: %v", err)
	}
	retryAt := at.Add(time.Second)
	savedCompletionAt := at
	at = retryAt
	completionReplay, err := rebuilt.CompleteProviderTestAttempt(ctx, session, csrf, confirmationValue, state, testCommand, verifiedProof, at)
	if err != nil || !completionReplay.Replayed {
		t.Fatalf("completion replay: %v", err)
	}
	changedProof := verifiedProof.DefensiveCopy()
	changedProof.Subject = "another-subject"
	if _, err := rebuilt.CompleteProviderTestAttempt(ctx, session, csrf, confirmationValue, state, testCommand, changedProof, at); err == nil {
		t.Fatal("changed proof replay accepted")
	}
	at = savedCompletionAt
	if status, body := request("execute", "test", test, confirmation); status != 200 {
		t.Fatalf("test status=%d body=%s", status, body)
	}
	at = at.Add(10 * time.Second)
	enable := providermanagement.EnableRequest{SchemaVersion: "1.0.0", RequestID: "browser-enable", ProviderID: create.ProviderID, ExpectedProviderVersion: 2, TestID: test.TestID, ExpectedCurrentProviderID: localmanaged.AdapterName, ExpectedCurrentProviderVersion: 1}
	confirmation = issue("enable", enable)
	if status, body := request("execute", "enable", enable, confirmation); status != 200 {
		t.Fatalf("enable status=%d body=%s", status, body)
	}
	var revokedSessions, revocationIDs int
	if err := admin.QueryRowContext(ctx, `SELECT count(*),count(DISTINCT last_request_id) FROM web_sessions
	WHERE organization_id=$1 AND provider_id=$2 AND state='REVOKED'`, org, localmanaged.AdapterName).
		Scan(&revokedSessions, &revocationIDs); err != nil || revokedSessions != 2 || revocationIDs != 2 {
		t.Fatal("cutover did not revoke both administrator sessions with distinct request identities")
	}
	if status, _ := request("execute", "enable", enable, confirmation); status != 403 {
		t.Fatalf("revoked session retry status=%d", status)
	}
	at = at.Add(10 * time.Second)
	session, csrf = newSession(create.ProviderID, "external-browser-admin", "external-browser-session")
	rollback := providermanagement.RollbackRequest{SchemaVersion: "1.0.0", RequestID: "browser-rollback", ProviderID: create.ProviderID, ExpectedProviderVersion: 3, ExpectedBindingVersion: 1, ExpectedPreviousProviderID: localmanaged.AdapterName, ExpectedPreviousProviderVersion: 1}
	confirmation = issue("rollback", rollback)
	if status, body := request("execute", "rollback", rollback, confirmation); status != 200 {
		t.Fatalf("rollback status=%d body=%s", status, body)
	}
	at = at.Add(10 * time.Second)
	session, csrf = newSession(localmanaged.AdapterName, actor.ApplicationSubject, "restored-browser-session")
	// Expiry, session substitution and reconstruction preserve exact ownership.
	restartRequest := providerManagementCreateRequest("restart-provider", "restart-create")
	restartBody, _ := json.Marshal(restartRequest)
	restartCommand, _ := providermanagement.ParseBrowserCommand("create", restartBody)
	restartToken, expires, err := workflow.IssueProviderConfirmation(ctx, session, csrf, restartCommand, at)
	if err != nil {
		t.Fatal(err)
	}
	otherSession, otherCSRF := newSession(localmanaged.AdapterName, actor.ApplicationSubject, "other-browser-session")
	if _, err := workflow.ExecuteProviderConfirmation(ctx, otherSession, otherCSRF, restartToken, restartCommand, at); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("wrong session accepted: %v", err)
	}
	issueAt := at
	at = expires
	if _, err := workflow.ExecuteProviderConfirmation(ctx, session, csrf, restartToken, restartCommand, at); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("exact expiry accepted: %v", err)
	}
	at = issueAt
	workflow, err = NewProviderBrowserStore(store, tester, verifiedGovernance, org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := workflow.ExecuteProviderConfirmation(ctx, session, csrf, restartToken, restartCommand, at); err != nil {
		t.Fatalf("reconstruction lost intent: %v", err)
	}
	// Concurrent submissions consume once, with the mutation committed once.
	concurrent := providerManagementCreateRequest("concurrent-browser", "concurrent-browser-create")
	raw, _ := json.Marshal(concurrent)
	command, _ := providermanagement.ParseBrowserCommand("create", raw)
	token, _, err := workflow.IssueProviderConfirmation(ctx, session, csrf, command, at)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	outcomes := make(chan error, 2)
	replays := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := workflow.ExecuteProviderConfirmation(ctx, session, csrf, token, command, at)
			if err == nil {
				replays <- result.Replayed
			}
			outcomes <- err
		}()
	}
	wg.Wait()
	close(outcomes)
	successes := 0
	for err := range outcomes {
		if err == nil {
			successes++
		} else if !errors.Is(err, providermanagement.ErrConflict) {
			t.Fatal(err)
		}
	}
	if successes != 2 {
		t.Fatalf("concurrent successes=%d", successes)
	}
	close(replays)
	replayCount := 0
	for replay := range replays {
		if replay {
			replayCount++
		}
	}
	if replayCount != 1 {
		t.Fatalf("concurrent replay count=%d", replayCount)
	}
	var visible int
	if err := app.QueryRowContext(ctx, `SELECT count(*) FROM web_provider_browser_intents`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("intent RLS visible=%d err=%v", visible, err)
	}
	var rows string
	if err := admin.QueryRowContext(ctx, `SELECT string_agg(row_to_json(i)::text,'') FROM web_provider_browser_intents i WHERE organization_id=$1`, org).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{session.Reveal(), csrf.Reveal(), confirmation, token.Reveal()} {
		if strings.Contains(rows, secret) {
			t.Fatal("browser bearer persisted")
		}
	}
}
