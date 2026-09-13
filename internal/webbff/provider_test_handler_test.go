package webbff

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type testWorkflowFixture struct {
	candidate            providermanagement.Candidate
	session, csrf, state webaccess.OpaqueValue
	mode                 webaccess.DeploymentMode
}

func (f *testWorkflowFixture) ProviderOrganizationID() string { return f.candidate.OrganizationID }
func (f *testWorkflowFixture) DeploymentMode() webaccess.DeploymentMode {
	if f.mode == "" {
		return webaccess.ModeEvaluation
	}
	return f.mode
}
func (f *testWorkflowFixture) Start(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand) (webaccess.AuthorizationPlan, error) {
	return webaccess.AuthorizationPlan{}, providermanagement.ErrUnavailable
}
func (f *testWorkflowFixture) Complete(_ context.Context, s, c, state webaccess.OpaqueValue, code webaccess.CallbackPayload) (providermanagement.Result, error) {
	if s != f.session || c != f.csrf || state != f.state || code.Reveal() != "callback-code-canary" {
		return providermanagement.Result{}, providermanagement.ErrForbidden
	}
	return providermanagement.Result{Candidate: f.candidate}, nil
}

func TestProviderCallbackTransportAndBrowser(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	candidate := providerHandlerCandidate(t, now)
	candidate.State = providermanagement.StateTested
	candidate.LatestTestID = "test-001"
	candidate.Version = 2
	session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	state, _, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	fixture := &testWorkflowFixture{candidate: candidate, session: session, csrf: csrf, state: state}
	var mux http.Handler
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mux.ServeHTTP(w, r) }))
	defer server.Close()
	config := ProviderManagementHandlerConfig{SchemaVersion: "1.0.0", PrivateOrigin: server.URL, OrganizationID: candidate.OrganizationID, PrivateOnly: true, MaximumConcurrent: 2}
	handler, err := NewEvaluationProviderTestHandler(config, fixture)
	if err != nil {
		t.Fatal(err)
	}
	mux, err = NewPrivateProviderTestMux(handler)
	if err != nil {
		t.Fatal(err)
	}
	unsafe := config
	unsafe.PrivateOrigin = "https://admin.example.test"
	if _, err := NewEvaluationProviderTestHandler(unsafe, fixture); err == nil {
		t.Fatal("evaluation handler accepted external deployment")
	}
	production := *fixture
	production.mode = webaccess.ModeProduction
	if _, err := NewProductionProviderTestHandler(unsafe, &production); err != nil {
		t.Fatalf("production private handler rejected: %v", err)
	}
	if _, err := NewProductionProviderTestHandler(unsafe, fixture); err == nil {
		t.Fatal("production handler accepted evaluation flow")
	}
	body := url.Values{"code": {"callback-code-canary"}, "state": {state.Reveal()}}.Encode()
	for _, kind := range []string{"valid", "origin", "csrf", "duplicate", "public", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			payload := body
			path := "/admin/api/identity-providers/test/complete"
			if kind == "duplicate" {
				payload += "&state=duplicate"
			}
			if kind == "public" {
				path = "/api/identity-providers/test/complete"
			}
			if kind == "unknown" {
				payload += "&subject=forged"
			}
			r, _ := http.NewRequest("POST", server.URL+path, strings.NewReader(payload))
			r.Header.Set("Origin", server.URL)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("X-CSRF-Token", csrf.Reveal())
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session.Reveal()})
			r.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf.Reveal()})
			if kind == "origin" {
				r.Header.Set("Origin", "https://other.example")
			}
			if kind == "csrf" {
				r.Header.Del("X-CSRF-Token")
			}
			response, err := server.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if (response.StatusCode == 200) != (kind == "valid") {
				t.Fatalf("status=%d", response.StatusCode)
			}
		})
	}
	if os.Getenv("PQC_PROVIDER_TEST_BROWSER") != "1" {
		return
	}
	input, _ := json.Marshal(map[string]string{"origin": server.URL, "session": session.Reveal(), "csrf": csrf.Reveal(), "state": state.Reveal(), "browser": os.Getenv("PQC_BROWSER_EXECUTABLE")})
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "node", "../../web/tooling/qualify-provider-test.mjs")
	command.Stdin = bytes.NewReader(input)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("callback browser qualification failed: %s", output)
	}
}
