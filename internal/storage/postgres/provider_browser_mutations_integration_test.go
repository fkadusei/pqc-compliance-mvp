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

func (g *browserGovernanceFixture) RequiredGroup(context.Context, string, string) (string, error) {
	return "governed-group", nil
}
func (g *browserGovernanceFixture) CurrentGrant(_ context.Context, org, provider, subject string) (providermanagement.AdministratorGrant, error) {
	return providermanagement.AdministratorGrant{OrganizationID: org, ProviderID: provider, Subject: subject, GroupID: "governed-group", Version: 1, Active: g.group, ObservedAt: g.now(), ExpiresAt: g.now().Add(30 * time.Second)}, nil
}
func (g *browserGovernanceFixture) ValidateBrowserSession(context.Context, webaccess.SessionRecord, time.Time) error {
	if !g.custody {
		return providermanagement.ErrForbidden
	}
	return nil
}
func (g *browserGovernanceFixture) CurrentBrowserPolicy(_ context.Context, org string, plane identityprofile.AccessPlane) (providermanagement.BrowserChangePolicy, error) {
	policy := providermanagement.BrowserChangePolicy{SchemaVersion:"1.0.0",OrganizationID: org, Plane: plane, Version: 1, MinimumStrength: webaccess.StrengthAAL1, RequireApproval: !g.policy}
	policy.Digest, _ = providermanagement.BrowserPolicyDigest(policy)
	return policy, nil
}
func (g *browserGovernanceFixture) CurrentBrowserApproval(context.Context, string, string, string) (providermanagement.BrowserApproval, error) {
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
	store, _ := New(app)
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
	verifiedGovernance, err := providermanagement.NewBrowserGovernance(governance, governance, governance)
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
	confirmation = issue("test", test)
	tester.testedAt = at.Add(time.Hour)
	if status, _ := request("execute", "test", test, confirmation); status != 503 {
		t.Fatalf("invalid proof did not roll back: %d", status)
	}
	tester.testedAt = at
	if status, body := request("execute", "test", test, confirmation); status != 200 {
		t.Fatalf("test status=%d body=%s", status, body)
	}
	at = at.Add(10 * time.Second)
	enable := providermanagement.EnableRequest{SchemaVersion: "1.0.0", RequestID: "browser-enable", ProviderID: create.ProviderID, ExpectedProviderVersion: 2, TestID: test.TestID, ExpectedCurrentProviderID: localmanaged.AdapterName, ExpectedCurrentProviderVersion: 1}
	confirmation = issue("enable", enable)
	if status, body := request("execute", "enable", enable, confirmation); status != 200 {
		t.Fatalf("enable status=%d body=%s", status, body)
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
