package webbff

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type providerAdmissionFixture struct {
	descriptor webaccess.AdapterDescriptor
	decision   providermanagement.IngressDecision
	err        error
	operation  providermanagement.IngressOperation
	calls      int
}

func (fixture *providerAdmissionFixture) Descriptor() webaccess.AdapterDescriptor {
	return fixture.descriptor
}
func (fixture *providerAdmissionFixture) AdmitProviderIngress(ctx context.Context, _ webaccess.OpaqueValue,
	operation providermanagement.IngressOperation, _ time.Time) (providermanagement.IngressDecision, error) {
	fixture.calls++
	fixture.operation = operation
	if _, ok := ctx.Deadline(); !ok {
		return providermanagement.IngressDecision{}, providermanagement.ErrUnavailable
	}
	return fixture.decision, fixture.err
}

func TestProductionProviderBoundaryAdmitsExactAuthenticatedOperationWithDeadline(t *testing.T) {
	now := time.Date(2026, 9, 13, 12, 0, 0, 0, time.UTC)
	admission := &providerAdmissionFixture{descriptor: webaccess.AdapterDescriptor{Name: "production-provider-rate", Class: webaccess.ClassProduction},
		decision: providermanagement.IngressDecision{Allowed: true}}
	called := 0
	var handler http.Handler
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { handler.ServeHTTP(writer, request) }))
	defer server.Close()
	next := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		called++
		deadline, ok := request.Context().Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 6*time.Second {
			t.Error("deployed request deadline missing or invalid")
		}
		writer.WriteHeader(http.StatusNoContent)
	})
	var err error
	handler, err = NewProductionProviderBoundary(ProductionProviderBoundaryConfig{PrivateOrigin: server.URL,
		OrganizationID: "org-001", RequestTimeout: 5 * time.Second}, admission, next, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	request, _ := http.NewRequest(http.MethodGet, server.URL+"/admin/api/identity-providers", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session.Reveal()})
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent || called != 1 || admission.calls != 1 ||
		admission.operation != providermanagement.IngressProviderRead {
		t.Fatalf("status=%d called=%d admission=%d operation=%s", response.StatusCode, called, admission.calls, admission.operation)
	}
}

func TestProductionProviderBoundaryRateAndAuthorityFailuresDoNotReachRoutes(t *testing.T) {
	for _, test := range []struct {
		name     string
		decision providermanagement.IngressDecision
		err      error
		status   int
		retry    string
	}{
		{"rate", providermanagement.IngressDecision{RetryAfter: 7 * time.Second}, nil, http.StatusTooManyRequests, "7"},
		{"authority", providermanagement.IngressDecision{}, providermanagement.ErrForbidden, http.StatusUnauthorized, ""},
		{"dependency", providermanagement.IngressDecision{}, providermanagement.ErrUnavailable, http.StatusServiceUnavailable, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			admission := &providerAdmissionFixture{descriptor: webaccess.AdapterDescriptor{Name: "production-provider-rate", Class: webaccess.ClassProduction},
				decision: test.decision, err: test.err}
			called := 0
			var handler http.Handler
			server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { handler.ServeHTTP(writer, request) }))
			defer server.Close()
			handler, _ = NewProductionProviderBoundary(ProductionProviderBoundaryConfig{PrivateOrigin: server.URL,
				OrganizationID: "org-001", RequestTimeout: 5 * time.Second}, admission,
				http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called++ }), time.Now)
			session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
			request, _ := http.NewRequest(http.MethodPost, server.URL+"/admin/api/identity-providers/test/start", http.NoBody)
			request.Header.Set("Origin", server.URL)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session.Reveal()})
			response, err := server.Client().Do(request)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != test.status || response.Header.Get("Retry-After") != test.retry || called != 0 {
				t.Fatalf("status=%d retry=%q called=%d", response.StatusCode, response.Header.Get("Retry-After"), called)
			}
		})
	}
}

func TestProductionProviderBoundaryKeepsCallbackStaticAndRejectsUnsafeComposition(t *testing.T) {
	production := &providerAdmissionFixture{descriptor: webaccess.AdapterDescriptor{Name: "production-provider-rate", Class: webaccess.ClassProduction},
		decision: providermanagement.IngressDecision{Allowed: true}}
	evaluation := &providerAdmissionFixture{descriptor: webaccess.AdapterDescriptor{Name: "evaluation-provider-rate", Class: webaccess.ClassEvaluation}}
	if _, err := NewProductionProviderBoundary(ProductionProviderBoundaryConfig{PrivateOrigin: "https://admin.example.test",
		OrganizationID: "org-001", RequestTimeout: 5 * time.Second}, evaluation, http.NotFoundHandler(), time.Now); err == nil {
		t.Fatal("evaluation ingress source entered production boundary")
	}
	var typedNil *providerAdmissionFixture
	if _, err := NewProductionProviderBoundary(ProductionProviderBoundaryConfig{PrivateOrigin: "https://admin.example.test",
		OrganizationID: "org-001", RequestTimeout: 5 * time.Second}, typedNil, http.NotFoundHandler(), time.Now); err == nil {
		t.Fatal("typed nil ingress source entered production boundary")
	}
	var handler http.Handler
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { handler.ServeHTTP(writer, request) }))
	defer server.Close()
	handler, _ = NewProductionProviderBoundary(ProductionProviderBoundaryConfig{PrivateOrigin: server.URL,
		OrganizationID: "org-001", RequestTimeout: 5 * time.Second}, production,
		http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusNoContent) }), time.Now)
	request, _ := http.NewRequest(http.MethodGet, server.URL+"/admin/provider-test/callback?code=opaque&state=opaque", nil)
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent || production.calls != 0 {
		t.Fatalf("callback status=%d admissions=%d", response.StatusCode, production.calls)
	}
	session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	badOrigin, _ := http.NewRequest(http.MethodPost, server.URL+"/admin/api/identity-providers/test/start", http.NoBody)
	badOrigin.Header.Set("Origin", "https://attacker.example.test")
	badOrigin.Header.Set("Sec-Fetch-Site", "cross-site")
	badOrigin.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session.Reveal()})
	response, _ = server.Client().Do(badOrigin)
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest || production.calls != 0 {
		t.Fatal("unsafe origin consumed distributed admission")
	}
	production.descriptor.Name = "changed-production-source"
	changedSource, _ := http.NewRequest(http.MethodGet, server.URL+"/admin/api/identity-providers", nil)
	changedSource.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session.Reveal()})
	response, _ = server.Client().Do(changedSource)
	response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || production.calls != 0 {
		t.Fatal("changed admission source identity was accepted")
	}
}

func TestProductionProviderPathAndAuthorityClassificationIsExact(t *testing.T) {
	for _, value := range []string{
		"/admin/provider-test/callback",
		"/admin/provider-test/callback.js",
		"/admin/api/identity-providers",
		"/admin/api/identity-providers/provider-001",
		"/admin/api/identity-provider-runtime/provider-001",
		providerPolicyPath,
	} {
		if !IsProductionProviderPath(value) {
			t.Fatalf("production provider path rejected: %s", value)
		}
	}
	for _, value := range []string{
		"/admin/api/identity-providers-unsafe",
		"/admin/api/identity-provider-runtime",
		"/admin/api/status",
		"/v1/assets",
		"/admin/provider-test/callback/extra",
	} {
		if IsProductionProviderPath(value) {
			t.Fatalf("non-provider path admitted: %s", value)
		}
	}
	production := &providerAdmissionFixture{descriptor: webaccess.AdapterDescriptor{
		Name: "production-provider-rate", Class: webaccess.ClassProduction,
	}}
	boundary, err := NewProductionProviderBoundary(ProductionProviderBoundaryConfig{
		PrivateOrigin: "https://admin.example.test", OrganizationID: "org-001", RequestTimeout: 5 * time.Second,
	}, production, http.NotFoundHandler(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if !boundary.MatchesPrivateAuthority("https://admin.example.test", "org-001") ||
		boundary.MatchesPrivateAuthority("https://users.example.test", "org-001") ||
		boundary.MatchesPrivateAuthority("https://admin.example.test", "org-002") {
		t.Fatal("private provider authority comparison was not exact")
	}
}
