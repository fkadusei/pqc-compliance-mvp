package webbff

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/manageduser"
	"github.com/example/pqcscan/internal/manageduserform"
	"github.com/example/pqcscan/internal/webaccess"
)

type fakeManagedUserForms struct {
	mu       sync.Mutex
	records  map[string]manageduserform.Record
	consumed map[string]bool
}

func (*fakeManagedUserForms) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-user-forms", Class: webaccess.ClassProduction}
}
func (forms *fakeManagedUserForms) Put(_ context.Context, record manageduserform.Record) error {
	forms.mu.Lock()
	defer forms.mu.Unlock()
	if forms.records == nil {
		forms.records, forms.consumed = make(map[string]manageduserform.Record), make(map[string]bool)
	}
	key := record.FormToken.Value
	if current, exists := forms.records[key]; exists {
		if current != record {
			return webaccess.ErrConflict
		}
		return nil
	}
	forms.records[key] = record
	return nil
}
func (forms *fakeManagedUserForms) Consume(_ context.Context, token, binding webaccess.OpaqueValue,
	kind manageduserform.Kind, now time.Time) (manageduserform.Intent, error) {
	forms.mu.Lock()
	defer forms.mu.Unlock()
	for key, record := range forms.records {
		if forms.consumed[key] || record.Intent.Kind != kind || !webaccess.MatchCorrelation(token, record.FormToken) ||
			!webaccess.MatchCorrelation(binding, record.FormBinding) || now.Before(record.Intent.RequestedAt) ||
			!now.Before(record.Intent.ExpiresAt) {
			continue
		}
		forms.consumed[key] = true
		return record.Intent, nil
	}
	return manageduserform.Intent{}, webaccess.ErrUnauthenticated
}

type fakeManagedUserProvider struct {
	result  localmanaged.AuthenticationResult
	current webaccess.GovernedPrincipal
	block   chan struct{}
}

func (*fakeManagedUserProvider) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: localmanaged.AdapterName, Class: webaccess.ClassProduction}
}
func (provider *fakeManagedUserProvider) Authenticate(_ context.Context,
	request localmanaged.AuthenticationRequest) (localmanaged.AuthenticationResult, error) {
	if provider.block != nil {
		<-provider.block
	}
	if request.Password == nil || request.SourceDigest == "" {
		return localmanaged.AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	return provider.result, nil
}
func (provider *fakeManagedUserProvider) ResolveSession(context.Context, string, string) (webaccess.GovernedPrincipal, error) {
	return provider.current, nil
}
func (provider *fakeManagedUserProvider) ValidateSession(_ context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference) error {
	if authority.OrganizationID != provider.current.OrganizationID || reference != provider.result.CustodyReference {
		return webaccess.ErrUnauthenticated
	}
	return nil
}

type fakeManagedUserActivator struct {
	principal localmanaged.Principal
	seen      bool
}

func (*fakeManagedUserActivator) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: localmanaged.AdapterName, Class: webaccess.ClassProduction}
}
func (activator *fakeManagedUserActivator) Activate(_ context.Context,
	request manageduser.ActivationRequest) (manageduser.ActivationResult, error) {
	activator.seen = request.Capability.Reveal() != "" && request.NewPassword != nil && request.InvitationID == "invite-001"
	if !activator.seen {
		return manageduser.ActivationResult{}, manageduser.ErrConflict
	}
	return manageduser.ActivationResult{Principal: activator.principal}, nil
}

type managedUserHandlerHarness struct {
	handler   *ProductionManagedUserHandler
	forms     *fakeManagedUserForms
	provider  *fakeManagedUserProvider
	activator *fakeManagedUserActivator
	sessions  *memorySessions
	now       time.Time
}

func newManagedUserHandlerHarness(t *testing.T, roles []webaccess.Role) managedUserHandlerHarness {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	principal := localmanaged.Principal{OrganizationID: "org-001", AccountID: "user-001", Username: "ordinary.user",
		ApplicationSubject: "ordinary-user-001", Roles: append([]webaccess.Role(nil), roles...),
		RevocationVersion: 1, CredentialVersion: 1, LifecycleVersion: 1, State: localmanaged.AccountActive}
	result, err := localmanaged.AuthenticationResultForPrincipal(principal, now)
	if err != nil {
		t.Fatal(err)
	}
	forms := &fakeManagedUserForms{}
	provider := &fakeManagedUserProvider{result: result, current: result.Principal}
	activator := &fakeManagedUserActivator{principal: principal}
	sessions := newMemorySessions()
	handler, err := NewProductionManagedUserHandler(ProductionManagedUserHandlerConfig{
		SchemaVersion: ProductionManagedUserHandlerSchemaVersion, PublicOrigin: "https://users.example.test",
		OrganizationID: "org-001", Binding: managedBinding(identityprofile.PlaneUser), FormTTL: 5 * time.Minute,
		MaximumConcurrent: 1, SessionPolicy: webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour},
		ReturnRoute: "/app"}, ProductionManagedUserHandlerDependencies{Forms: forms, Provider: provider,
		Activator: activator, Sessions: sessions, Locator: sessions, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return managedUserHandlerHarness{handler: handler, forms: forms, provider: provider, activator: activator,
		sessions: sessions, now: now}
}

func (h managedUserHandlerHarness) form(t *testing.T, path string) (string, *http.Cookie) {
	t.Helper()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://users.example.test"+path, nil)
	h.handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("form status=%d body=%q", response.Code, response.Body.String())
	}
	match := regexp.MustCompile(`name="form_token" value="([^"]+)"`).FindStringSubmatch(response.Body.String())
	if len(match) != 2 {
		t.Fatal("form token missing")
	}
	return match[1], namedCookie(t, response.Result().Cookies(), managedUserFormCookieName)
}

func (h managedUserHandlerHarness) submit(path string, form *http.Cookie, values url.Values) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "https://users.example.test"+path, strings.NewReader(values.Encode()))
	request.RemoteAddr = "192.0.2.10:42000"
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://users.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(form)
	response := httptest.NewRecorder()
	h.handler.ServeHTTP(response, request)
	return response
}

func TestProductionManagedUserActivationCreatesOnlyUserPlaneSession(t *testing.T) {
	h := newManagedUserHandlerHarness(t, []webaccess.Role{webaccess.RoleSecurityAnalyst})
	formToken, formCookie := h.form(t, "/auth/local-managed/activate")
	capability, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalUserActivation)
	password := "ordinary activation password canary 2026"
	response := h.submit("/auth/local-managed/activate", formCookie, url.Values{
		"form_token": {formToken}, "invitation_id": {"invite-001"}, "activation_token": {capability.Reveal()},
		"new_password": {password}, "confirm_password": {password}})
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/app" || !h.activator.seen {
		t.Fatalf("status=%d location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	session := namedCookie(t, response.Result().Cookies(), managedUserSessionCookieName)
	csrf := namedCookie(t, response.Result().Cookies(), managedUserCSRFCookieName)
	if !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteStrictMode || csrf.HttpOnly ||
		strings.Contains(response.Body.String(), password) || strings.Contains(response.Body.String(), capability.Reveal()) {
		t.Fatal("unsafe user-plane session response")
	}
	request := httptest.NewRequest(http.MethodGet, "https://users.example.test/auth/session", nil)
	request.AddCookie(session)
	current := httptest.NewRecorder()
	h.handler.ServeHTTP(current, request)
	if current.Code != http.StatusOK || !strings.Contains(current.Body.String(), "security-analyst") ||
		strings.Contains(current.Body.String(), "organization-administrator") {
		t.Fatalf("session status=%d body=%q", current.Code, current.Body.String())
	}
	_ = csrf
	routes, _ := ProductionLocalRoutes(managedBinding(identityprofile.PlaneUser))
	mux, err := NewPublicProductionManagedUserMux(routes, h.handler)
	if err != nil {
		t.Fatal(err)
	}
	admin := httptest.NewRecorder()
	mux.ServeHTTP(admin, httptest.NewRequest(http.MethodPost, "https://users.example.test/admin/local-managed/recovery/begin", nil))
	if admin.Code != http.StatusNotFound {
		t.Fatalf("public mux registered administrator route: %d", admin.Code)
	}
}

func TestProductionManagedUserLoginSessionLogoutAndReplayClosure(t *testing.T) {
	h := newManagedUserHandlerHarness(t, []webaccess.Role{webaccess.RoleAuditor})
	formToken, formCookie := h.form(t, "/auth/local-managed/login")
	values := url.Values{"form_token": {formToken}, "username": {"ordinary.user"},
		"password": {"ordinary login password canary 2026"}}
	response := h.submit("/auth/local-managed/login", formCookie, values)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("login status=%d body=%q", response.Code, response.Body.String())
	}
	session := namedCookie(t, response.Result().Cookies(), managedUserSessionCookieName)
	csrf := namedCookie(t, response.Result().Cookies(), managedUserCSRFCookieName)
	replay := h.submit("/auth/local-managed/login", formCookie, values)
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("form replay status=%d", replay.Code)
	}
	logoutRequest := httptest.NewRequest(http.MethodPost, "https://users.example.test/auth/logout", nil)
	logoutRequest.Header.Set("Origin", "https://users.example.test")
	logoutRequest.Header.Set("Sec-Fetch-Site", "same-origin")
	logoutRequest.Header.Set("X-PQCScan-CSRF", csrf.Value)
	logoutRequest.AddCookie(session)
	logoutRequest.AddCookie(csrf)
	logout := httptest.NewRecorder()
	h.handler.ServeHTTP(logout, logoutRequest)
	if logout.Code != http.StatusNoContent {
		t.Fatalf("logout status=%d body=%q", logout.Code, logout.Body.String())
	}
	old := httptest.NewRecorder()
	oldRequest := httptest.NewRequest(http.MethodGet, "https://users.example.test/auth/session", nil)
	oldRequest.AddCookie(session)
	h.handler.ServeHTTP(old, oldRequest)
	if old.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session status=%d", old.Code)
	}
}

func TestProductionManagedUserPlaneRejectsAdministratorAndCrossPlaneCookies(t *testing.T) {
	h := newManagedUserHandlerHarness(t, []webaccess.Role{webaccess.RoleOrganizationAdministrator})
	formToken, formCookie := h.form(t, "/auth/local-managed/login")
	response := h.submit("/auth/local-managed/login", formCookie, url.Values{"form_token": {formToken},
		"username": {"ordinary.user"}, "password": {"administrator credential canary 2026"}})
	if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), "administrator credential canary") {
		t.Fatalf("administrator login status=%d body=%q", response.Code, response.Body.String())
	}
	request := httptest.NewRequest(http.MethodGet, "https://users.example.test/auth/session", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "private-admin-session-cookie"})
	result := httptest.NewRecorder()
	h.handler.ServeHTTP(result, request)
	if result.Code != http.StatusUnauthorized {
		t.Fatalf("private cookie accepted on public plane: %d", result.Code)
	}
	adminRoutes, _ := ProductionLocalRoutes(managedBinding(identityprofile.PlaneAdministration))
	if _, err := NewPublicProductionManagedUserMux(adminRoutes, h.handler); err == nil {
		t.Fatal("administration route set accepted by public mux")
	}
}

func TestProductionManagedUserSessionClosesWhenOrdinaryAuthorityChanges(t *testing.T) {
	h := newManagedUserHandlerHarness(t, []webaccess.Role{webaccess.RoleAssetOwner})
	formToken, formCookie := h.form(t, "/auth/local-managed/login")
	response := h.submit("/auth/local-managed/login", formCookie, url.Values{"form_token": {formToken},
		"username": {"ordinary.user"}, "password": {"ordinary authority password 2026"}})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("login status=%d", response.Code)
	}
	session := namedCookie(t, response.Result().Cookies(), managedUserSessionCookieName)
	value, _ := webaccess.ParseOpaqueValue(session.Value)
	digest, _ := webaccess.DigestOpaque(value, webaccess.PurposeSession)
	h.provider.current.Roles = []webaccess.Role{webaccess.RoleOrganizationAdministrator}
	h.provider.current.RevocationVersion++
	request := httptest.NewRequest(http.MethodGet, "https://users.example.test/auth/session", nil)
	request.AddCookie(session)
	result := httptest.NewRecorder()
	h.handler.ServeHTTP(result, request)
	if result.Code != http.StatusUnauthorized {
		t.Fatalf("changed authority status=%d", result.Code)
	}
	record, err := h.sessions.Load(t.Context(), "org-001", digest)
	if err != nil || record.State != webaccess.SessionRevoked {
		t.Fatalf("changed authority session=%+v error=%v", record, err)
	}
}

func TestProductionManagedUserHandlerRejectsOriginFieldsAndEvaluationSubstitution(t *testing.T) {
	h := newManagedUserHandlerHarness(t, []webaccess.Role{webaccess.RoleAssetOwner})
	formToken, formCookie := h.form(t, "/auth/local-managed/login")
	request := httptest.NewRequest(http.MethodPost, "https://users.example.test/auth/local-managed/login",
		strings.NewReader(url.Values{"form_token": {formToken}, "username": {"ordinary.user"}, "password": {"valid long password 2026"}}.Encode()))
	request.RemoteAddr = "192.0.2.10:42000"
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://evil.example")
	request.AddCookie(formCookie)
	result := httptest.NewRecorder()
	h.handler.ServeHTTP(result, request)
	if result.Code != http.StatusUnauthorized {
		t.Fatalf("wrong origin status=%d", result.Code)
	}
	badForms := &fakeManagedUserForms{}
	badFormsDescriptor := managedUserFormsWithDescriptor{Store: badForms}
	_, err := NewProductionManagedUserHandler(h.handler.config, ProductionManagedUserHandlerDependencies{
		Forms: badFormsDescriptor, Provider: h.provider, Activator: h.activator,
		Sessions: h.sessions, Locator: h.sessions, Now: func() time.Time { return h.now }})
	if err == nil {
		t.Fatal("evaluation form adapter accepted")
	}
}

type managedUserFormsWithDescriptor struct{ manageduserform.Store }

func (managedUserFormsWithDescriptor) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-user-forms", Class: webaccess.ClassEvaluation}
}
