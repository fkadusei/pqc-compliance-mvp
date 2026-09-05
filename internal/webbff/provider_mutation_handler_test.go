package webbff

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type mutationWorkflowFixture struct{ calls int }

func (f *mutationWorkflowFixture) ProviderOrganizationID() string { return "org-1" }

func (f *mutationWorkflowFixture) IssueProviderConfirmation(_ context.Context, _ webaccess.OpaqueValue, _ webaccess.OpaqueValue, _ providermanagement.BrowserCommand, at time.Time) (webaccess.OpaqueValue, time.Time, error) {
	f.calls++
	value, _, _ := webaccess.IssueCorrelation(webaccess.PurposeProviderMutation)
	return value, at.Add(time.Minute), nil
}
func (f *mutationWorkflowFixture) ExecuteProviderConfirmation(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand, time.Time) (providermanagement.Result, error) {
	f.calls++
	return providermanagement.Result{}, providermanagement.ErrForbidden
}

func TestPrivateProviderMutationTransportFailsBeforeWorkflow(t *testing.T) {
	const origin = "https://admin.example.test"
	if _, err := NewProviderMutationHandler(ProviderManagementHandlerConfig{SchemaVersion: "1.0.0", PrivateOrigin: origin, OrganizationID: "wrong-org", PrivateOnly: true, MaximumConcurrent: 1}, &mutationWorkflowFixture{}, time.Now); err == nil {
		t.Fatal("mismatched workflow tenant accepted")
	}
	const body = `{"schema_version":"1.0.0","request_id":"rollback-1","provider_id":"provider-a","expected_provider_version":3,"expected_binding_version":1,"expected_previous_provider_id":"local-managed","expected_previous_provider_version":1}`
	session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	for name, alter := range map[string]func(*http.Request){
		"plaintext": func(r *http.Request) { r.TLS = nil }, "wrong host": func(r *http.Request) { r.Host = "public.example.test" },
		"wrong origin": func(r *http.Request) { r.Header.Set("Origin", "https://attacker.test") }, "missing origin": func(r *http.Request) { r.Header.Del("Origin") },
		"duplicate origin": func(r *http.Request) { r.Header.Add("Origin", origin) }, "cross-site": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"forwarded": func(r *http.Request) { r.Header.Set("Forwarded", "host=admin.example.test") }, "authorization": func(r *http.Request) { r.Header.Set("Authorization", "Bearer forbidden") },
		"wrong method": func(r *http.Request) { r.Method = "GET" }, "wrong media": func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
		"encoding": func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, "query": func(r *http.Request) { r.URL.RawQuery = "organization=other" },
		"wrong csrf": func(r *http.Request) { r.Header.Set("X-CSRF-Token", session.Reveal()) }, "duplicate csrf": func(r *http.Request) { r.Header.Add("X-CSRF-Token", csrf.Reveal()) },
		"missing session": func(r *http.Request) { r.Header.Del("Cookie") }, "oversized": func(r *http.Request) { r.ContentLength = providermanagement.MaximumRequestBytes + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			fixture := &mutationWorkflowFixture{}
			handler, err := NewProviderMutationHandler(ProviderManagementHandlerConfig{SchemaVersion: "1.0.0", PrivateOrigin: origin, OrganizationID: "org-1", PrivateOnly: true, MaximumConcurrent: 1}, fixture, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("POST", origin+"/admin/api/identity-providers/confirm/rollback", strings.NewReader(body))
			req.TLS = &tls.ConnectionState{}
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("X-CSRF-Token", csrf.Reveal())
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session.Reveal()})
			req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf.Reveal()})
			alter(req)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code < 400 || fixture.calls != 0 {
				t.Fatalf("unsafe request reached workflow: status=%d calls=%d", response.Code, fixture.calls)
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("response could be cached")
			}
		})
	}
	public := http.NewServeMux()
	response := httptest.NewRecorder()
	public.ServeHTTP(response, httptest.NewRequest("POST", "https://public.example.test/admin/api/identity-providers/execute/create", nil))
	if response.Code != 404 {
		t.Fatal("public mutation registered")
	}
}

func TestPrivateProviderAPIMuxRequiresMatchingBoundary(t *testing.T) {
	config := ProviderManagementHandlerConfig{SchemaVersion: "1.0.0", PrivateOrigin: "https://admin.example.test", OrganizationID: "org-1", PrivateOnly: true, MaximumConcurrent: 1}
	mutation, err := NewProviderMutationHandler(config, &mutationWorkflowFixture{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	read, err := NewProviderManagementHandler(config, providerReadAuthorityFixture{}, providerReaderFixture{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewPrivateProviderAPIMux(read, mutation); err != nil {
		t.Fatal(err)
	}
	for _, different := range []ProviderManagementHandlerConfig{
		{SchemaVersion: "1.0.0", PrivateOrigin: config.PrivateOrigin, OrganizationID: "org-other", PrivateOnly: true, MaximumConcurrent: 1},
		{SchemaVersion: "1.0.0", PrivateOrigin: "https://other.example.test", OrganizationID: config.OrganizationID, PrivateOnly: true, MaximumConcurrent: 1},
	} {
		read, err := NewProviderManagementHandler(different, providerReadAuthorityFixture{}, providerReaderFixture{}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewPrivateProviderAPIMux(read, mutation); err == nil {
			t.Fatal("mixed private boundaries accepted")
		}
	}
}
