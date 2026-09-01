package webbff

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityactivation"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

type activationWorkflowStub struct {
	mu         sync.Mutex
	result     identityactivation.Result
	err        error
	capability string
	calls      int
}

type descriptorActivationWorkflow struct {
	activationWorkflowStub
	descriptor webaccess.AdapterDescriptor
}

func (workflow *descriptorActivationWorkflow) Descriptor() webaccess.AdapterDescriptor {
	return workflow.descriptor
}

func (*activationWorkflowStub) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: localmanaged.AdapterName, Class: webaccess.ClassProduction}
}

func (workflow *activationWorkflowStub) Activate(_ context.Context, organizationID string, capability webaccess.OpaqueValue,
	_ time.Time) (identityactivation.Result, error) {
	workflow.mu.Lock()
	defer workflow.mu.Unlock()
	workflow.calls++
	workflow.capability = capability.Reveal()
	result := workflow.result
	if workflow.calls > 1 {
		result.Replayed = true
	}
	if result.OrganizationID != organizationID {
		return identityactivation.Result{}, identityactivation.ErrConflict
	}
	return result, workflow.err
}

func TestProductionIdentityActivationHandlerIsPrivateOneUseAndSecretSafe(t *testing.T) {
	now := time.Date(2026, 8, 31, 16, 0, 0, 0, time.UTC)
	capability, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	workflow := &activationWorkflowStub{result: validActivationHandlerResult(now)}
	handler := newActivationHandler(t, workflow, func() time.Time { return now })

	response := submitActivation(handler, "https://admin.example.test", url.Values{"activation_token": {capability.Reveal()}})
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 || workflow.capability != capability.Reveal() {
		t.Fatalf("status=%d body=%s calls=%d", response.Code, response.Body.String(), workflow.calls)
	}
	replay := submitActivation(handler, "https://admin.example.test", url.Values{"activation_token": {capability.Reveal()}})
	if replay.Code != http.StatusUnauthorized || strings.Contains(replay.Body.String(), capability.Reveal()) {
		t.Fatalf("replay status=%d body=%s", replay.Code, replay.Body.String())
	}
	for _, value := range []string{response.Body.String(), replay.Body.String()} {
		if strings.Contains(value, capability.Reveal()) || strings.Contains(strings.ToLower(value), "bootstrap") {
			t.Fatal("activation response exposed capability authority")
		}
	}
}

func TestProductionIdentityActivationHandlerRejectsTransportAndAuthoritySubstitution(t *testing.T) {
	now := time.Date(2026, 8, 31, 16, 0, 0, 0, time.UTC)
	capability, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	for name, mutate := range map[string]func(*http.Request){
		"method":     func(request *http.Request) { request.Method = http.MethodGet },
		"path":       func(request *http.Request) { request.URL.Path = "/setup/other" },
		"query":      func(request *http.Request) { request.URL.RawQuery = "profile=local" },
		"origin":     func(request *http.Request) { request.Header.Set("Origin", "https://public.example.test") },
		"cross site": func(request *http.Request) { request.Header.Set("Sec-Fetch-Site", "cross-site") },
		"media":      func(request *http.Request) { request.Header.Set("Content-Type", "application/json") },
		"extra field": func(request *http.Request) {
			body := "activation_token=" + url.QueryEscape(capability.Reveal()) + "&organization_id=other"
			request.Body = io.NopCloser(strings.NewReader(body))
			request.ContentLength = int64(len(body))
		},
		"missing body": func(request *http.Request) {
			request.Body = io.NopCloser(strings.NewReader(""))
			request.ContentLength = 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			workflow := &activationWorkflowStub{result: validActivationHandlerResult(now)}
			handler := newActivationHandler(t, workflow, func() time.Time { return now })
			body := "activation_token=" + url.QueryEscape(capability.Reveal())
			request := httptest.NewRequest(http.MethodPost, "https://admin.example.test"+ProductionIdentityActivationPath, strings.NewReader(body))
			request.Header.Set("Origin", "https://admin.example.test")
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			mutate(request)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code == http.StatusNoContent || workflow.calls != 0 || strings.Contains(response.Body.String(), capability.Reveal()) {
				t.Fatalf("status=%d calls=%d body=%s", response.Code, workflow.calls, response.Body.String())
			}
		})
	}

	workflow := &activationWorkflowStub{result: validActivationHandlerResult(now), err: errors.New("provider detail canary")}
	response := submitActivation(newActivationHandler(t, workflow, func() time.Time { return now }),
		"https://admin.example.test", url.Values{"activation_token": {capability.Reveal()}})
	if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), "provider detail canary") {
		t.Fatalf("raw failure escaped: %d %s", response.Code, response.Body.String())
	}
}

func TestProductionIdentityActivationHandlerRejectsNonProductionWorkflow(t *testing.T) {
	config := ProductionIdentityActivationHandlerConfig{SchemaVersion: ProductionIdentityActivationHandlerSchemaVersion,
		PrivateOrigin: "https://admin.example.test", OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 1}
	for name, workflow := range map[string]ProductionIdentityActivationWorkflow{
		"evaluation": &descriptorActivationWorkflow{descriptor: webaccess.AdapterDescriptor{Name: localmanaged.AdapterName,
			Class: webaccess.ClassEvaluation}},
		"substituted": &descriptorActivationWorkflow{descriptor: webaccess.AdapterDescriptor{Name: "oidc",
			Class: webaccess.ClassProduction}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewProductionIdentityActivationHandler(config, workflow, time.Now); err == nil {
				t.Fatal("non-production managed-local workflow accepted")
			}
		})
	}
}

func newActivationHandler(t *testing.T, workflow ProductionIdentityActivationWorkflow, now func() time.Time) http.Handler {
	t.Helper()
	handler, err := NewProductionIdentityActivationHandler(ProductionIdentityActivationHandlerConfig{
		SchemaVersion: ProductionIdentityActivationHandlerSchemaVersion, PrivateOrigin: "https://admin.example.test",
		OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 2}, workflow, now)
	if err != nil {
		t.Fatal(err)
	}
	mux, err := NewPrivateProductionIdentityActivationMux(handler)
	if err != nil {
		t.Fatal(err)
	}
	return mux
}

func submitActivation(handler http.Handler, origin string, values url.Values) *httptest.ResponseRecorder {
	body := values.Encode()
	request := httptest.NewRequest(http.MethodPost, origin+ProductionIdentityActivationPath, strings.NewReader(body))
	request.Header.Set("Origin", origin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func validActivationHandlerResult(now time.Time) identityactivation.Result {
	return identityactivation.Result{SchemaVersion: identityactivation.SchemaVersion, RequestID: "browser-activation-v1",
		OrganizationID: "org-001", ProviderConfigVersion: 1, ProofSetID: "proof-v1", GroupID: adminauthority.BuiltInGroupID,
		GroupVersion: 2, PrimaryAccountID: "account-001", PrimaryLifecycleVersion: 2, PrimaryRevocationVersion: 2,
		RecoveryAccountID: "account-002", RecoveryLifecycleVersion: 2, RecoveryRevocationVersion: 2,
		BootstrapID: "bootstrap-v1", BootstrapVersion: 2, ActivatedAt: now}
}
