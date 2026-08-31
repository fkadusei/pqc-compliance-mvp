package webbff

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/recoveryissuance"
	"github.com/example/pqcscan/internal/webaccess"
)

type fakeProductionRecoveryForms struct {
	mu       sync.Mutex
	begin    RecoveryBeginFormIntent
	complete RecoveryCompleteFormIntent
	used     bool
}

func (*fakeProductionRecoveryForms) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-recovery-forms", Class: webaccess.ClassProduction}
}
func (forms *fakeProductionRecoveryForms) consume() error {
	forms.mu.Lock()
	defer forms.mu.Unlock()
	if forms.used {
		return webaccess.ErrUnauthenticated
	}
	forms.used = true
	return nil
}
func (forms *fakeProductionRecoveryForms) ConsumeRecoveryBegin(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, time.Time) (RecoveryBeginFormIntent, error) {
	if err := forms.consume(); err != nil {
		return RecoveryBeginFormIntent{}, err
	}
	return forms.begin, nil
}
func (forms *fakeProductionRecoveryForms) ConsumeRecoveryComplete(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, time.Time) (RecoveryCompleteFormIntent, error) {
	if err := forms.consume(); err != nil {
		return RecoveryCompleteFormIntent{}, err
	}
	return forms.complete, nil
}

type fakeProductionRecoverySessions struct {
	actor      RecoveryActor
	authorized bool
	err        error
}

func (*fakeProductionRecoverySessions) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: localmanaged.AdapterName, Class: webaccess.ClassProduction}
}
func (sessions *fakeProductionRecoverySessions) AuthorizeRecoveryBegin(_ context.Context, request RecoverySessionRequest) (RecoveryActor, error) {
	sessions.authorized = request.CurrentPassword != nil && request.Session.Reveal() != "" && request.CSRF.Reveal() != "" && request.SourceDigest != ""
	return sessions.actor, sessions.err
}

type fakeProductionRecoveryWorkflow struct {
	begin        recoveryissuance.BeginRequest
	complete     recoveryissuance.CompleteRequest
	recoverySeen bool
	passwordSeen bool
	err          error
	entered      chan struct{}
	release      chan struct{}
}

func (workflow *fakeProductionRecoveryWorkflow) Begin(_ context.Context, request recoveryissuance.BeginRequest) error {
	workflow.begin = request
	if workflow.entered != nil {
		close(workflow.entered)
		<-workflow.release
	}
	return workflow.err
}
func (workflow *fakeProductionRecoveryWorkflow) Complete(_ context.Context, request recoveryissuance.CompleteRequest) error {
	workflow.complete = request
	workflow.recoverySeen = request.Recovery.Reveal() != ""
	workflow.passwordSeen = request.NewPassword != nil
	return workflow.err
}

type recoveryHandlerHarness struct {
	handler  *ProductionRecoveryHandler
	forms    *fakeProductionRecoveryForms
	sessions *fakeProductionRecoverySessions
	workflow *fakeProductionRecoveryWorkflow
	now      time.Time
	form     string
	binding  string
	session  string
	csrf     string
}

func newRecoveryHandlerHarness(t *testing.T) recoveryHandlerHarness {
	t.Helper()
	now := time.Date(2026, 8, 31, 12, 0, 0, 0, time.UTC)
	form, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	binding, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	session, sessionDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	completionID, _ := recoveryissuance.CompletionRequestID("recovery-request-001")
	forms := &fakeProductionRecoveryForms{begin: RecoveryBeginFormIntent{SchemaVersion: ProductionRecoveryHandlerSchemaVersion,
		RequestID: "recovery-request-001", OrganizationID: "org-001", SessionKey: sessionDigest,
		ExpectedActorCredentialVersion: 3, ExpectedActorLifecycleVersion: 4, ExpectedActorRevocationVersion: 5,
		TargetAccountID: "target-001", ExpectedTargetLifecycleVersion: 6, RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)},
		complete: RecoveryCompleteFormIntent{SchemaVersion: ProductionRecoveryHandlerSchemaVersion,
			RecoveryRequestID: "recovery-request-001", CompletionRequestID: completionID, OrganizationID: "org-001",
			AccountID: "target-001", Username: "target.admin", ExpectedCredentialVersion: 7,
			ExpectedLifecycleVersion: 8, ExpectedRevocationVersion: 9, RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}}
	sessions := &fakeProductionRecoverySessions{actor: RecoveryActor{OrganizationID: "org-001", AccountID: "actor-001",
		Subject: "actor-subject", Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, SessionKey: sessionDigest,
		CredentialVersion: 3, LifecycleVersion: 4, RevocationVersion: 5}}
	workflow := &fakeProductionRecoveryWorkflow{}
	handler, err := NewProductionRecoveryHandler(ProductionRecoveryHandlerConfig{SchemaVersion: ProductionRecoveryHandlerSchemaVersion,
		PublicOrigin: "https://admin.example.test", OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 1},
		ProductionRecoveryHandlerDependencies{Forms: forms, Sessions: sessions, Workflow: workflow, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return recoveryHandlerHarness{handler: handler, forms: forms, sessions: sessions, workflow: workflow, now: now,
		form: form.Reveal(), binding: binding.Reveal(), session: session.Reveal(), csrf: csrf.Reveal()}
}

func (h recoveryHandlerHarness) request(path string, values url.Values) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "https://admin.example.test"+path, strings.NewReader(values.Encode()))
	request.RemoteAddr = "127.0.0.1:42100"
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://admin.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(&http.Cookie{Name: localFormCookieName, Value: h.binding})
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: h.session})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: h.csrf})
	return request
}

func TestProductionRecoveryBeginIsStepUpBoundAndReturnsNoBearer(t *testing.T) {
	h := newRecoveryHandlerHarness(t)
	canary := "current-production-password-canary-2026"
	request := h.request("/admin/local-managed/recovery/begin", url.Values{"form_token": {h.form}, "current_password": {canary}})
	response := httptest.NewRecorder()
	h.handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 || !h.sessions.authorized ||
		h.workflow.begin.OrganizationID != "org-001" || h.workflow.begin.ActorAccountID != "actor-001" ||
		h.workflow.begin.TargetAccountID != "target-001" {
		t.Fatalf("status=%d body=%q begin=%+v", response.Code, response.Body.String(), h.workflow.begin)
	}
	assertNoRecoveryCanary(t, response, canary)
}

func TestProductionRecoveryCompletionConsumesBearerWithoutReturningIt(t *testing.T) {
	h := newRecoveryHandlerHarness(t)
	recovery, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	password := "new-production-password-canary-2026"
	request := h.request("/auth/local-managed/recovery/complete", url.Values{"form_token": {h.form},
		"recovery_token": {recovery.Reveal()}, "new_password": {password}, "confirm_password": {password}})
	response := httptest.NewRecorder()
	h.handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 || !h.workflow.recoverySeen || !h.workflow.passwordSeen ||
		h.workflow.complete.OrganizationID != "org-001" || h.workflow.complete.AccountID != "target-001" {
		t.Fatalf("status=%d body=%q complete=%+v", response.Code, response.Body.String(), h.workflow.complete)
	}
	assertNoRecoveryCanary(t, response, recovery.Reveal())
	assertNoRecoveryCanary(t, response, password)
}

func TestProductionRecoveryHandlerRejectsMalformedReplayAndSubstitution(t *testing.T) {
	tests := map[string]func(*recoveryHandlerHarness, *http.Request){
		"query": func(_ *recoveryHandlerHarness, request *http.Request) { request.URL.RawQuery = "target=other" },
		"origin": func(_ *recoveryHandlerHarness, request *http.Request) {
			request.Header.Set("Origin", "https://evil.test")
		},
		"fetch site": func(_ *recoveryHandlerHarness, request *http.Request) {
			request.Header.Set("Sec-Fetch-Site", "cross-site")
		},
		"media": func(_ *recoveryHandlerHarness, request *http.Request) {
			request.Header.Set("Content-Type", "application/json")
		},
		"actor version": func(h *recoveryHandlerHarness, _ *http.Request) { h.sessions.actor.CredentialVersion++ },
		"actor role": func(h *recoveryHandlerHarness, _ *http.Request) {
			h.sessions.actor.Roles = []webaccess.Role{webaccess.RoleSecurityAnalyst}
		},
		"tenant":      func(h *recoveryHandlerHarness, _ *http.Request) { h.forms.begin.OrganizationID = "other-org" },
		"target self": func(h *recoveryHandlerHarness, _ *http.Request) { h.forms.begin.TargetAccountID = "actor-001" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			h := newRecoveryHandlerHarness(t)
			request := h.request("/admin/local-managed/recovery/begin", url.Values{"form_token": {h.form},
				"current_password": {"current production password 2026"}})
			mutate(&h, request)
			response := httptest.NewRecorder()
			h.handler.ServeHTTP(response, request)
			if response.Code == http.StatusNoContent || h.workflow.begin.RequestID != "" {
				t.Fatalf("status=%d begin=%+v", response.Code, h.workflow.begin)
			}
		})
	}
	h := newRecoveryHandlerHarness(t)
	values := url.Values{"form_token": {h.form}, "current_password": {"current production password 2026"}}
	first := httptest.NewRecorder()
	h.handler.ServeHTTP(first, h.request("/admin/local-managed/recovery/begin", values))
	replay := httptest.NewRecorder()
	h.handler.ServeHTTP(replay, h.request("/admin/local-managed/recovery/begin", values))
	if first.Code != http.StatusNoContent || replay.Code == http.StatusNoContent {
		t.Fatalf("first=%d replay=%d", first.Code, replay.Code)
	}
}

func TestProductionRecoveryHandlerRejectsChangedFieldsAndRedactsDependencyErrors(t *testing.T) {
	t.Run("extra begin field", func(t *testing.T) {
		h := newRecoveryHandlerHarness(t)
		request := h.request("/admin/local-managed/recovery/begin", url.Values{"form_token": {h.form},
			"current_password": {"current production password 2026"}, "target_account_id": {"substituted"}})
		response := httptest.NewRecorder()
		h.handler.ServeHTTP(response, request)
		if response.Code == http.StatusNoContent {
			t.Fatal("browser target authority accepted")
		}
	})
	t.Run("mismatched new password", func(t *testing.T) {
		h := newRecoveryHandlerHarness(t)
		recovery, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
		request := h.request("/auth/local-managed/recovery/complete", url.Values{"form_token": {h.form},
			"recovery_token": {recovery.Reveal()}, "new_password": {"new production password 2026"},
			"confirm_password": {"different production password 2026"}})
		response := httptest.NewRecorder()
		h.handler.ServeHTTP(response, request)
		if response.Code == http.StatusNoContent || h.workflow.complete.RecoveryRequestID != "" {
			t.Fatalf("status=%d complete=%+v", response.Code, h.workflow.complete)
		}
	})
	for name, mutate := range map[string]func(*recoveryHandlerHarness){
		"completion tenant": func(h *recoveryHandlerHarness) { h.forms.complete.OrganizationID = "other-org" },
	} {
		t.Run(name, func(t *testing.T) {
			h := newRecoveryHandlerHarness(t)
			mutate(&h)
			recovery, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
			password := "new production password 2026"
			request := h.request("/auth/local-managed/recovery/complete", url.Values{"form_token": {h.form},
				"recovery_token": {recovery.Reveal()}, "new_password": {password}, "confirm_password": {password}})
			response := httptest.NewRecorder()
			h.handler.ServeHTTP(response, request)
			if response.Code == http.StatusNoContent || h.workflow.complete.RecoveryRequestID != "" {
				t.Fatalf("status=%d complete=%+v", response.Code, h.workflow.complete)
			}
		})
	}
	t.Run("raw dependency error", func(t *testing.T) {
		h := newRecoveryHandlerHarness(t)
		canary := "postgres-private-path-password-canary"
		h.workflow.err = errors.New(canary)
		request := h.request("/admin/local-managed/recovery/begin", url.Values{"form_token": {h.form},
			"current_password": {"current production password 2026"}})
		response := httptest.NewRecorder()
		h.handler.ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("status=%d", response.Code)
		}
		assertNoRecoveryCanary(t, response, canary)
	})
	t.Run("oversized body", func(t *testing.T) {
		h := newRecoveryHandlerHarness(t)
		request := h.request("/admin/local-managed/recovery/begin", url.Values{"form_token": {h.form},
			"current_password": {strings.Repeat("x", maximumLocalFormBytes)}})
		response := httptest.NewRecorder()
		h.handler.ServeHTTP(response, request)
		if response.Code == http.StatusNoContent {
			t.Fatal("oversized body accepted")
		}
	})
}

func TestProductionRecoveryHandlerRejectsEvaluationAdaptersAndBoundsConcurrency(t *testing.T) {
	h := newRecoveryHandlerHarness(t)
	bad := recoveryFormsWithDescriptor{RecoveryFormAuthority: h.forms}
	if _, err := NewProductionRecoveryHandler(ProductionRecoveryHandlerConfig{SchemaVersion: ProductionRecoveryHandlerSchemaVersion,
		PublicOrigin: "https://admin.example.test", OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 1},
		ProductionRecoveryHandlerDependencies{Forms: bad, Sessions: h.sessions, Workflow: h.workflow, Now: func() time.Time { return h.now }}); err == nil {
		t.Fatal("evaluation form adapter accepted")
	}
	if _, err := NewProductionRecoveryHandler(ProductionRecoveryHandlerConfig{SchemaVersion: ProductionRecoveryHandlerSchemaVersion,
		PublicOrigin: "https://admin.example.test", OrganizationID: "org-001", PrivateOnly: false, MaximumConcurrent: 1},
		ProductionRecoveryHandlerDependencies{Forms: h.forms, Sessions: h.sessions, Workflow: h.workflow, Now: func() time.Time { return h.now }}); err == nil {
		t.Fatal("public administration handler accepted")
	}
	if _, err := NewProductionRecoveryHandler(ProductionRecoveryHandlerConfig{SchemaVersion: ProductionRecoveryHandlerSchemaVersion,
		PublicOrigin: "https://admin.example.test", OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 1},
		ProductionRecoveryHandlerDependencies{Forms: h.forms, Sessions: recoverySessionsWithDescriptor{RecoverySessionAuthority: h.sessions},
			Workflow: h.workflow, Now: func() time.Time { return h.now }}); err == nil {
		t.Fatal("substituted production session provider accepted")
	}
	h.workflow.entered, h.workflow.release = make(chan struct{}), make(chan struct{})
	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		response := httptest.NewRecorder()
		h.handler.ServeHTTP(response, h.request("/admin/local-managed/recovery/begin", url.Values{"form_token": {h.form},
			"current_password": {"current production password 2026"}}))
		firstDone <- response
	}()
	<-h.workflow.entered
	second := httptest.NewRecorder()
	h.handler.ServeHTTP(second, h.request("/admin/local-managed/recovery/begin", url.Values{"form_token": {h.form},
		"current_password": {"current production password 2026"}}))
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second status=%d", second.Code)
	}
	close(h.workflow.release)
	if first := <-firstDone; first.Code != http.StatusNoContent {
		t.Fatalf("first status=%d", first.Code)
	}
}

type recoveryFormsWithDescriptor struct{ RecoveryFormAuthority }

func (recoveryFormsWithDescriptor) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-recovery-forms", Class: webaccess.ClassEvaluation}
}

type recoverySessionsWithDescriptor struct{ RecoverySessionAuthority }

func (recoverySessionsWithDescriptor) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "substituted-production-session", Class: webaccess.ClassProduction}
}

func assertNoRecoveryCanary(t *testing.T, response *httptest.ResponseRecorder, canary string) {
	t.Helper()
	text := response.Body.String()
	for name, values := range response.Header() {
		text += name + strings.Join(values, "")
	}
	if strings.Contains(text, canary) {
		t.Fatal("recovery secret escaped response")
	}
}
