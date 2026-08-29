package webbff

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	localintentmemory "github.com/example/pqcscan/internal/authintent/localmemory"
	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

var formTokenPattern = regexp.MustCompile(`name="form_token" value="([A-Za-z0-9_-]+)"`)

type fakeLocalIdentity struct {
	mu             sync.Mutex
	principal      webaccess.GovernedPrincipal
	status         localpassword.AccountStatus
	administrators map[string]localpassword.AccountStatus
	fail           atomic.Bool
	entered        chan struct{}
	release        chan struct{}
}

func (*fakeLocalIdentity) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: localpassword.AdapterName, Class: webaccess.ClassEvaluation}
}

func (provider *fakeLocalIdentity) Activate(_ context.Context, request localpassword.ActivationRequest) (localpassword.AuthenticationResult, error) {
	if provider.fail.Load() || request.OrganizationID != provider.principal.OrganizationID || request.Activation.Reveal() == "" || request.NewPassword == nil {
		return localpassword.AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	return provider.result(request.RequestedAt), nil
}

func (provider *fakeLocalIdentity) Authenticate(_ context.Context, request localpassword.AuthenticationRequest) (localpassword.AuthenticationResult, error) {
	if provider.entered != nil {
		select {
		case provider.entered <- struct{}{}:
		default:
		}
		<-provider.release
	}
	if provider.fail.Load() || request.OrganizationID != provider.principal.OrganizationID || request.Password == nil || localpassword.ValidateSourceDigest(request.SourceDigest) != nil {
		return localpassword.AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	return provider.result(request.RequestedAt), nil
}

func (provider *fakeLocalIdentity) ChangePassword(_ context.Context, request localpassword.PasswordChangeRequest) (localpassword.AuthenticationResult, error) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if provider.fail.Load() || request.OrganizationID != provider.principal.OrganizationID || request.AccountID != provider.status.AccountID ||
		request.ApplicationSubject != provider.principal.Subject || request.CurrentPassword == nil || request.NewPassword == nil ||
		request.ExpectedCredentialVersion != provider.status.CredentialVersion || request.ExpectedLifecycleVersion != provider.status.LifecycleVersion {
		return localpassword.AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	provider.status.CredentialVersion++
	provider.status.LifecycleVersion++
	provider.status.RevocationVersion++
	provider.principal.RevocationVersion++
	return provider.resultLocked(request.RequestedAt), nil
}

func (provider *fakeLocalIdentity) CompleteRecovery(_ context.Context, request localpassword.RecoveryRequest) (localpassword.AuthenticationResult, error) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if provider.fail.Load() || request.OrganizationID != provider.principal.OrganizationID || request.Username != provider.status.Username ||
		provider.status.State != localpassword.AccountRecoveryPending ||
		request.Recovery.Reveal() == "" || request.NewPassword == nil {
		return localpassword.AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	provider.status.State = localpassword.AccountActive
	provider.status.CredentialVersion++
	provider.status.LifecycleVersion++
	return provider.resultLocked(request.RequestedAt), nil
}

func (provider *fakeLocalIdentity) beginRecovery() {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	provider.status.State = localpassword.AccountRecoveryPending
	provider.status.LifecycleVersion++
	provider.status.RevocationVersion++
	provider.principal.RevocationVersion++
}

func (provider *fakeLocalIdentity) AccountStatus(_ context.Context, organizationID, accountID string) (localpassword.AccountStatus, error) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if provider.fail.Load() || organizationID != provider.status.OrganizationID {
		return localpassword.AccountStatus{}, webaccess.ErrUnauthenticated
	}
	if accountID != provider.status.AccountID {
		status, ok := provider.administrators[accountID]
		if !ok {
			return localpassword.AccountStatus{}, webaccess.ErrUnauthenticated
		}
		return status, nil
	}
	return provider.status, nil
}

func (provider *fakeLocalIdentity) ListAdministrators(_ context.Context, organizationID string, limit int) ([]localpassword.AccountStatus, error) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if provider.fail.Load() || organizationID != provider.status.OrganizationID || limit < 1 {
		return nil, webaccess.ErrUnavailable
	}
	values := []localpassword.AccountStatus{provider.status}
	for _, status := range provider.administrators {
		values = append(values, status)
	}
	sort.Slice(values, func(i, j int) bool { return values[i].AccountID < values[j].AccountID })
	return values, nil
}

func (provider *fakeLocalIdentity) ApplyAdministratorMutation(_ context.Context, request localpassword.AdministratorMutationRequest) (localpassword.AdministratorMutationResult, error) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if request.ActorAccountID != provider.status.AccountID || request.ActorSubject != provider.status.ApplicationSubject {
		return localpassword.AdministratorMutationResult{}, webaccess.ErrConflict
	}
	if request.Action == localpassword.AdministratorAdd {
		status := localpassword.AccountStatus{OrganizationID: request.OrganizationID, AccountID: request.TargetAccountID,
			Username: request.TargetUsername, ApplicationSubject: request.TargetSubject, State: localpassword.AccountPendingActivation,
			LifecycleVersion: 1, RevocationVersion: 1}
		provider.administrators[status.AccountID] = status
		return localpassword.AdministratorMutationResult{Status: status}, nil
	}
	status, ok := provider.administrators[request.TargetAccountID]
	if !ok || status.LifecycleVersion != request.ExpectedTargetLifecycleVersion {
		return localpassword.AdministratorMutationResult{}, webaccess.ErrConflict
	}
	status.CredentialVersion++
	status.LifecycleVersion++
	status.RevocationVersion++
	status.State = localpassword.AccountDisabled
	if request.Action == localpassword.AdministratorRemove {
		status.State = localpassword.AccountRemoved
	}
	provider.administrators[status.AccountID] = status
	return localpassword.AdministratorMutationResult{Status: status}, nil
}

func (provider *fakeLocalIdentity) ResolveSession(_ context.Context, organizationID, subject string) (webaccess.GovernedPrincipal, error) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if provider.fail.Load() || organizationID != provider.principal.OrganizationID || subject != provider.principal.Subject {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return copyPrincipal(provider.principal), nil
}

func (provider *fakeLocalIdentity) ValidateSession(_ context.Context, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) error {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if provider.fail.Load() || authority.OrganizationID != provider.principal.OrganizationID || authority.ProviderID != localpassword.AdapterName ||
		reference.Adapter != localpassword.AdapterName || reference.Value != "local-account:"+provider.status.AccountID ||
		reference.Version != provider.status.CredentialVersion || provider.status.State != localpassword.AccountActive {
		return webaccess.ErrUnauthenticated
	}
	return nil
}

func (provider *fakeLocalIdentity) result(now time.Time) localpassword.AuthenticationResult {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	return provider.resultLocked(now)
}

func (provider *fakeLocalIdentity) resultLocked(now time.Time) localpassword.AuthenticationResult {
	return localpassword.AuthenticationResult{Principal: copyPrincipal(provider.principal), ProviderID: localpassword.AdapterName,
		CustodyReference: webaccess.CustodyReference{Adapter: localpassword.AdapterName, Value: "local-account:" + provider.status.AccountID, Version: provider.status.CredentialVersion},
		AuthenticatedAt:  now, Strength: webaccess.StrengthAAL1}
}

type localHarness struct {
	server   *httptest.Server
	client   *http.Client
	provider *fakeLocalIdentity
	sessions *memorySessions
}

func newLocalHarness(t *testing.T, maximumConcurrent int) localHarness {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	host := server.Listener.Addr().String()
	origin := "https://" + host
	provider := &fakeLocalIdentity{principal: webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-one",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1},
		status: localpassword.AccountStatus{OrganizationID: "org-001", AccountID: "admin-001", Username: "admin.one",
			ApplicationSubject: "admin-one", State: localpassword.AccountActive, CredentialVersion: 1, LifecycleVersion: 2, RevocationVersion: 1}, administrators: map[string]localpassword.AccountStatus{}}
	forms, _ := localintentmemory.New(32)
	sessions := newMemorySessions()
	handler, err := New(Config{Mode: webaccess.ModeEvaluation, PublicOrigin: origin,
		GatewayPolicy: webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion, Mode: webaccess.GatewayDirectTLS,
			AllowedHosts: []string{host}, AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}},
		ProviderName: localpassword.AdapterName, LocalFormStoreName: localintentmemory.AdapterName, LocalFormTTL: 5 * time.Minute,
		LocalMaximumConcurrent: maximumConcurrent, LocalOrganizationID: "org-001", DefaultReturnRoute: "portfolio",
		ReturnRoutes: map[string]string{"portfolio": "/app", AdministrationReturnRoute: AdministrationPath}, SessionPolicy: webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}},
		Dependencies{LocalProviders: []LocalIdentityProvider{provider}, LocalFormStores: []webaccess.LocalFormIntentStore{forms},
			Sessions: sessions, SessionLocator: sessions, Now: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }})
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return localHarness{server: server, client: client, provider: provider, sessions: sessions}
}

func TestLocalLoginCreatesOpaqueSessionAndLogout(t *testing.T) {
	harness := newLocalHarness(t, 2)
	formToken, formCookie := harness.form(t, LoginPath)
	response := harness.submit(t, LoginPath, formCookie, url.Values{"form_token": {formToken}, "username": {"admin.one"}, "password": {"correct horse battery staple"}})
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/app" {
		t.Fatalf("login status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}
	sessionCookie := namedCookie(t, response.Cookies(), sessionCookieName)
	csrfCookie := namedCookie(t, response.Cookies(), csrfCookieName)
	if !sessionCookie.HttpOnly || !sessionCookie.Secure || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie=%+v", sessionCookie)
	}
	request, _ := http.NewRequest(http.MethodGet, harness.server.URL+SessionPath, nil)
	request.AddCookie(sessionCookie)
	response, _ = harness.client.Do(request)
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"strength":"AAL1"`) || strings.Contains(string(body), "password") {
		t.Fatalf("session status=%d body=%s", response.StatusCode, body)
	}
	logout, _ := http.NewRequest(http.MethodPost, harness.server.URL+LogoutPath, nil)
	logout.Header.Set("Origin", harness.server.URL)
	logout.Header.Set("Sec-Fetch-Site", "same-origin")
	logout.Header.Set("X-PQCScan-CSRF", csrfCookie.Value)
	logout.AddCookie(sessionCookie)
	logout.AddCookie(csrfCookie)
	response, _ = harness.client.Do(logout)
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status=%d", response.StatusCode)
	}
	callback, _ := http.NewRequest(http.MethodGet, harness.server.URL+CallbackPath, nil)
	response, _ = harness.client.Do(callback)
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("local profile exposed OIDC callback: %d", response.StatusCode)
	}
}

func TestLocalActivationCreatesSessionAndFormReplayCloses(t *testing.T) {
	harness := newLocalHarness(t, 2)
	formToken, formCookie := harness.form(t, LocalActivationPath)
	values := url.Values{"activation_token": {mustOpaque(t)}, "form_token": {formToken}, "username": {"admin.one"}, "password": {"correct horse battery staple"}}
	response := harness.submit(t, LocalActivationPath, formCookie, values)
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || namedCookie(t, response.Cookies(), sessionCookieName).Value == "" {
		t.Fatalf("activation status=%d", response.StatusCode)
	}
	replay := harness.submit(t, LocalActivationPath, formCookie, values)
	replayBody, _ := io.ReadAll(replay.Body)
	replay.Body.Close()
	if replay.StatusCode != http.StatusUnauthorized || !strings.Contains(string(replayBody), `"authentication_failed"`) {
		t.Fatalf("replay status=%d body=%s", replay.StatusCode, replayBody)
	}
}

func TestLocalPasswordChangeRotatesSessionAndClosesReplay(t *testing.T) {
	harness := newLocalHarness(t, 2)
	loginToken, loginFormCookie := harness.form(t, LoginPath)
	login := harness.submit(t, LoginPath, loginFormCookie, url.Values{"form_token": {loginToken}, "username": {"admin.one"}, "password": {"correct horse battery staple"}})
	login.Body.Close()
	oldSession := namedCookie(t, login.Cookies(), sessionCookieName)
	oldCSRF := namedCookie(t, login.Cookies(), csrfCookieName)
	formToken, formCookie := harness.authenticatedForm(t, LocalPasswordPath, oldSession, oldCSRF)
	values := url.Values{"confirm_password": {"next correct horse battery staple"}, "current_password": {"correct horse battery staple"},
		"form_token": {formToken}, "new_password": {"next correct horse battery staple"}}
	response := harness.submitWithCookies(t, LocalPasswordPath, []*http.Cookie{oldSession, oldCSRF, formCookie}, values)
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("password change status=%d", response.StatusCode)
	}
	newSession := namedCookie(t, response.Cookies(), sessionCookieName)
	if newSession.Value == oldSession.Value {
		t.Fatal("password change did not rotate session")
	}
	oldRequest, _ := http.NewRequest(http.MethodGet, harness.server.URL+SessionPath, nil)
	oldRequest.AddCookie(oldSession)
	oldResponse, _ := harness.client.Do(oldRequest)
	oldResponse.Body.Close()
	if oldResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old session status=%d", oldResponse.StatusCode)
	}
	newRequest, _ := http.NewRequest(http.MethodGet, harness.server.URL+SessionPath, nil)
	newRequest.AddCookie(newSession)
	newResponse, _ := harness.client.Do(newRequest)
	newResponse.Body.Close()
	if newResponse.StatusCode != http.StatusOK {
		t.Fatalf("new session status=%d", newResponse.StatusCode)
	}
	replay := harness.submitWithCookies(t, LocalPasswordPath, []*http.Cookie{oldSession, oldCSRF, formCookie}, values)
	replay.Body.Close()
	if replay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("password-change replay status=%d", replay.StatusCode)
	}
}

func TestLocalPasswordChangeRequiresCSRFAndExactSessionBinding(t *testing.T) {
	harness := newLocalHarness(t, 2)
	login := func() (*http.Cookie, *http.Cookie) {
		token, formCookie := harness.form(t, LoginPath)
		response := harness.submit(t, LoginPath, formCookie, url.Values{"form_token": {token}, "username": {"admin.one"}, "password": {"correct horse battery staple"}})
		response.Body.Close()
		return namedCookie(t, response.Cookies(), sessionCookieName), namedCookie(t, response.Cookies(), csrfCookieName)
	}
	firstSession, firstCSRF := login()
	missingCSRF, _ := http.NewRequest(http.MethodGet, harness.server.URL+LocalPasswordPath, nil)
	missingCSRF.AddCookie(firstSession)
	response, _ := harness.client.Do(missingCSRF)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing-CSRF password form status=%d", response.StatusCode)
	}
	formToken, formCookie := harness.authenticatedForm(t, LocalPasswordPath, firstSession, firstCSRF)
	secondSession, secondCSRF := login()
	values := url.Values{"confirm_password": {"next correct horse battery staple"}, "current_password": {"correct horse battery staple"},
		"form_token": {formToken}, "new_password": {"next correct horse battery staple"}}
	response = harness.submitWithCookies(t, LocalPasswordPath, []*http.Cookie{secondSession, secondCSRF, formCookie}, values)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("substituted-session password change status=%d", response.StatusCode)
	}
}

func TestLocalRecoveryCreatesFreshSessionAndRejectsMismatch(t *testing.T) {
	harness := newLocalHarness(t, 2)
	harness.provider.beginRecovery()
	formToken, formCookie := harness.form(t, LocalRecoveryPath)
	mismatch := url.Values{"confirm_password": {"different recovery password 2026"}, "form_token": {formToken},
		"new_password": {"recovered local password 2026"}, "recovery_token": {mustRecoveryOpaque(t)}, "username": {"admin.one"}}
	response := harness.submit(t, LocalRecoveryPath, formCookie, mismatch)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("mismatched recovery status=%d", response.StatusCode)
	}
	formToken, formCookie = harness.form(t, LocalRecoveryPath)
	values := url.Values{"confirm_password": {"recovered local password 2026"}, "form_token": {formToken},
		"new_password": {"recovered local password 2026"}, "recovery_token": {mustRecoveryOpaque(t)}, "username": {"admin.one"}}
	response = harness.submit(t, LocalRecoveryPath, formCookie, values)
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || namedCookie(t, response.Cookies(), sessionCookieName).Value == "" {
		t.Fatalf("recovery status=%d", response.StatusCode)
	}
	replay := harness.submit(t, LocalRecoveryPath, formCookie, values)
	replay.Body.Close()
	if replay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("recovery replay status=%d", replay.StatusCode)
	}
}

func TestLocalPeerAdministratorAddDisableRemoveUI(t *testing.T) {
	harness := newLocalHarness(t, 2)
	loginPath := LoginPath + "?return_route=" + AdministrationReturnRoute
	loginToken, loginFormCookie := harness.form(t, loginPath)
	login := harness.submit(t, LoginPath, loginFormCookie, url.Values{"form_token": {loginToken}, "username": {"admin.one"}, "password": {"correct horse battery staple"}})
	login.Body.Close()
	if login.StatusCode != http.StatusSeeOther || login.Header.Get("Location") != AdministrationPath {
		t.Fatalf("administration login status=%d location=%q", login.StatusCode, login.Header.Get("Location"))
	}
	session := namedCookie(t, login.Cookies(), sessionCookieName)
	csrf := namedCookie(t, login.Cookies(), csrfCookieName)
	shellRequest, _ := http.NewRequest(http.MethodGet, harness.server.URL+AdministrationPath, nil)
	shellRequest.AddCookie(session)
	shellResponse, _ := harness.client.Do(shellRequest)
	shellBody, _ := io.ReadAll(shellResponse.Body)
	shellResponse.Body.Close()
	if shellResponse.StatusCode != http.StatusOK || !strings.Contains(string(shellBody), "Audit and user activity") || strings.Contains(string(shellBody), "current_password") {
		t.Fatalf("administration shell status=%d", shellResponse.StatusCode)
	}
	listRequest, _ := http.NewRequest(http.MethodGet, harness.server.URL+LocalAdministratorsPath, nil)
	listRequest.AddCookie(session)
	listRequest.AddCookie(csrf)
	listResponse, _ := harness.client.Do(listRequest)
	listBody, _ := io.ReadAll(listResponse.Body)
	listResponse.Body.Close()
	if listResponse.StatusCode != http.StatusOK || !strings.Contains(string(listBody), "admin-001") {
		t.Fatalf("administrator list status=%d", listResponse.StatusCode)
	}
	addToken, addCookie := harness.authenticatedForm(t, LocalAdministratorAddPath, session, csrf)
	addValues := url.Values{"account_id": {"admin-002"}, "current_password": {"correct horse battery staple"},
		"form_token": {addToken}, "subject": {"admin-two"}, "username": {"admin.two"}}
	added := harness.submitWithCookies(t, LocalAdministratorAddPath, []*http.Cookie{session, csrf, addCookie}, addValues)
	addedBody, _ := io.ReadAll(added.Body)
	added.Body.Close()
	if added.StatusCode != http.StatusOK || !strings.Contains(string(addedBody), "shown once") || strings.Contains(string(addedBody), "correct horse") {
		t.Fatalf("add administrator status=%d", added.StatusCode)
	}
	replay := harness.submitWithCookies(t, LocalAdministratorAddPath, []*http.Cookie{session, csrf, addCookie}, addValues)
	replay.Body.Close()
	if replay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("add replay status=%d", replay.StatusCode)
	}
	harness.provider.mu.Lock()
	peer := harness.provider.administrators["admin-002"]
	peer.State, peer.CredentialVersion, peer.LifecycleVersion = localpassword.AccountActive, 1, 2
	harness.provider.administrators[peer.AccountID] = peer
	harness.provider.mu.Unlock()
	disableToken, disableCookie := harness.authenticatedForm(t, LocalAdministratorDisablePath+"?account_id=admin-002", session, csrf)
	disabled := harness.submitWithCookies(t, LocalAdministratorDisablePath, []*http.Cookie{session, csrf, disableCookie}, url.Values{
		"confirmation": {"DISABLE"}, "current_password": {"correct horse battery staple"}, "form_token": {disableToken}})
	disabled.Body.Close()
	if disabled.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable administrator status=%d", disabled.StatusCode)
	}
	removeToken, removeCookie := harness.authenticatedForm(t, LocalAdministratorRemovePath+"?account_id=admin-002", session, csrf)
	removed := harness.submitWithCookies(t, LocalAdministratorRemovePath, []*http.Cookie{session, csrf, removeCookie}, url.Values{
		"confirmation": {"REMOVE"}, "current_password": {"correct horse battery staple"}, "form_token": {removeToken}})
	removed.Body.Close()
	if removed.StatusCode != http.StatusSeeOther {
		t.Fatalf("remove administrator status=%d", removed.StatusCode)
	}
	selfRequest, _ := http.NewRequest(http.MethodGet, harness.server.URL+LocalAdministratorDisablePath+"?account_id=admin-001", nil)
	selfRequest.AddCookie(session)
	selfRequest.AddCookie(csrf)
	selfResponse, _ := harness.client.Do(selfRequest)
	selfResponse.Body.Close()
	if selfResponse.StatusCode != http.StatusConflict {
		t.Fatalf("self-disable form status=%d", selfResponse.StatusCode)
	}
}

func TestLocalFormsCloseCSRFUnknownFieldsAndProviderFailureGenerically(t *testing.T) {
	harness := newLocalHarness(t, 2)
	formToken, formCookie := harness.form(t, LoginPath)
	wrongOrigin := url.Values{"form_token": {formToken}, "username": {"admin.one"}, "password": {"correct horse battery staple"}}
	request, _ := http.NewRequest(http.MethodPost, harness.server.URL+LoginPath, strings.NewReader(wrongOrigin.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://attacker.invalid")
	request.AddCookie(formCookie)
	response, _ := harness.client.Do(request)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-origin status=%d", response.StatusCode)
	}

	unknown := url.Values{"extra": {"value"}, "form_token": {formToken}, "username": {"admin.one"}, "password": {"correct horse battery staple"}}
	response = harness.submit(t, LoginPath, formCookie, unknown)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown-field status=%d", response.StatusCode)
	}
	duplicate := url.Values{"form_token": {formToken}, "username": {"admin.one", "admin.two"}, "password": {"correct horse battery staple"}}
	response = harness.submit(t, LoginPath, formCookie, duplicate)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("duplicate-field status=%d", response.StatusCode)
	}
	wrongMedia, _ := http.NewRequest(http.MethodPost, harness.server.URL+LoginPath, strings.NewReader(wrongOrigin.Encode()))
	wrongMedia.Header.Set("Content-Type", "application/json")
	wrongMedia.Header.Set("Origin", harness.server.URL)
	wrongMedia.AddCookie(formCookie)
	response, _ = harness.client.Do(wrongMedia)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong-media status=%d", response.StatusCode)
	}
	oversized := url.Values{"form_token": {formToken}, "username": {"admin.one"}, "password": {strings.Repeat("x", maximumLocalFormBytes)}}
	response = harness.submit(t, LoginPath, formCookie, oversized)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("oversized status=%d", response.StatusCode)
	}
	duplicateCookie, _ := http.NewRequest(http.MethodPost, harness.server.URL+LoginPath, strings.NewReader(wrongOrigin.Encode()))
	duplicateCookie.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	duplicateCookie.Header.Set("Origin", harness.server.URL)
	duplicateCookie.AddCookie(formCookie)
	duplicateCookie.AddCookie(formCookie)
	response, _ = harness.client.Do(duplicateCookie)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("duplicate-cookie status=%d", response.StatusCode)
	}

	harness.provider.fail.Store(true)
	response = harness.submit(t, LoginPath, formCookie, wrongOrigin)
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized || string(body) != "{\"error\":{\"code\":\"authentication_failed\",\"message\":\"the request could not be completed\"}}\n" {
		t.Fatalf("provider failure status=%d body=%q", response.StatusCode, body)
	}
}

func TestLocalProfileProductionAndAdapterMixingClose(t *testing.T) {
	harness := newLocalHarness(t, 2)
	_ = harness
	server := httptest.NewUnstartedServer(nil)
	host := server.Listener.Addr().String()
	config := Config{Mode: webaccess.ModeProduction, PublicOrigin: "https://" + host,
		GatewayPolicy: webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion, Mode: webaccess.GatewayDirectTLS, AllowedHosts: []string{host}, AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}},
		ProviderName:  localpassword.AdapterName, LocalFormStoreName: localintentmemory.AdapterName, LocalFormTTL: 5 * time.Minute,
		LocalMaximumConcurrent: 2, LocalOrganizationID: "org-001", DefaultReturnRoute: "portfolio", ReturnRoutes: map[string]string{"portfolio": "/"},
		SessionPolicy: webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}}
	forms, _ := localintentmemory.New(2)
	sessions := newMemorySessions()
	provider := &fakeLocalIdentity{principal: webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-one", Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1},
		status: localpassword.AccountStatus{OrganizationID: "org-001", AccountID: "admin-001", Username: "admin.one", ApplicationSubject: "admin-one",
			State: localpassword.AccountActive, CredentialVersion: 1, LifecycleVersion: 2, RevocationVersion: 1}, administrators: map[string]localpassword.AccountStatus{}}
	_, err := New(config, Dependencies{LocalProviders: []LocalIdentityProvider{provider}, LocalFormStores: []webaccess.LocalFormIntentStore{forms}, Sessions: sessions, SessionLocator: sessions, Now: time.Now})
	if err == nil {
		t.Fatal("production selected local evaluation identity")
	}
	config.Mode = webaccess.ModeEvaluation
	config.CustodyName = "mixed-custody"
	_, err = New(config, Dependencies{LocalProviders: []LocalIdentityProvider{provider}, LocalFormStores: []webaccess.LocalFormIntentStore{forms}, Sessions: sessions, SessionLocator: sessions, Now: time.Now})
	if !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("mixed adapter error=%v", err)
	}
}

func TestLocalPasswordWorkIsConcurrencyBounded(t *testing.T) {
	harness := newLocalHarness(t, 1)
	harness.provider.entered = make(chan struct{}, 1)
	harness.provider.release = make(chan struct{})
	firstToken, firstCookie := harness.form(t, LoginPath)
	secondToken, secondCookie := harness.form(t, LoginPath)
	requestFor := func(token string, cookie *http.Cookie) *http.Request {
		values := url.Values{"form_token": {token}, "username": {"admin.one"}, "password": {"correct horse battery staple"}}
		request, _ := http.NewRequest(http.MethodPost, harness.server.URL+LoginPath, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", harness.server.URL)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.AddCookie(cookie)
		return request
	}
	type outcome struct {
		response *http.Response
		err      error
	}
	firstDone := make(chan outcome, 1)
	go func() {
		response, err := harness.client.Do(requestFor(firstToken, firstCookie))
		firstDone <- outcome{response: response, err: err}
	}()
	select {
	case <-harness.provider.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first password verification did not start")
	}
	secondClient := harness.server.Client()
	secondClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	second, err := secondClient.Do(requestFor(secondToken, secondCookie))
	if err != nil {
		t.Fatal(err)
	}
	second.Body.Close()
	if second.StatusCode != http.StatusTooManyRequests || second.Header.Get("Retry-After") != "1" {
		t.Fatalf("second status=%d retry=%q", second.StatusCode, second.Header.Get("Retry-After"))
	}
	close(harness.provider.release)
	first := <-firstDone
	if first.err != nil {
		t.Fatal(first.err)
	}
	first.response.Body.Close()
	if first.response.StatusCode != http.StatusSeeOther {
		t.Fatalf("first status=%d", first.response.StatusCode)
	}
}

func (harness localHarness) form(t *testing.T, path string) (string, *http.Cookie) {
	t.Helper()
	response, err := harness.client.Get(harness.server.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	match := formTokenPattern.FindSubmatch(body)
	if response.StatusCode != http.StatusOK || len(match) != 2 || response.Header.Get("Cache-Control") != "no-store" ||
		response.Header.Get("Referrer-Policy") != "same-origin" || strings.Contains(string(body), "organization_id") {
		t.Fatalf("form status=%d body=%s", response.StatusCode, body)
	}
	return string(match[1]), namedCookie(t, response.Cookies(), localFormCookieName)
}

func (harness localHarness) submit(t *testing.T, path string, cookie *http.Cookie, values url.Values) *http.Response {
	return harness.submitWithCookies(t, path, []*http.Cookie{cookie}, values)
}

func (harness localHarness) authenticatedForm(t *testing.T, path string, session, csrf *http.Cookie) (string, *http.Cookie) {
	t.Helper()
	request, _ := http.NewRequest(http.MethodGet, harness.server.URL+path, nil)
	request.AddCookie(session)
	request.AddCookie(csrf)
	response, err := harness.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	match := formTokenPattern.FindSubmatch(body)
	if response.StatusCode != http.StatusOK || len(match) != 2 || strings.Contains(string(body), "organization_id") {
		t.Fatalf("authenticated form status=%d", response.StatusCode)
	}
	return string(match[1]), namedCookie(t, response.Cookies(), localFormCookieName)
}

func (harness localHarness) submitWithCookies(t *testing.T, path string, cookies []*http.Cookie, values url.Values) *http.Response {
	t.Helper()
	request, _ := http.NewRequest(http.MethodPost, harness.server.URL+path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", harness.server.URL)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response, err := harness.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func mustOpaque(t *testing.T) string {
	t.Helper()
	value, _, err := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	if err != nil {
		t.Fatal(err)
	}
	return value.Reveal()
}

func mustRecoveryOpaque(t *testing.T) string {
	t.Helper()
	value, _, err := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	if err != nil {
		t.Fatal(err)
	}
	return value.Reveal()
}

func FuzzExactLocalFormFields(f *testing.F) {
	for _, seed := range []string{
		"form_token=abc&password=correct+horse+battery+staple&username=admin.one",
		"form_token=a&form_token=b&password=x&username=y",
		"extra=value&form_token=a&password=x&username=y",
		"%00=value",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > maximumLocalFormBytes {
			t.Skip()
		}
		values, err := url.ParseQuery(body)
		if err != nil {
			return
		}
		accepted := exactForm(values, []string{"form_token", "password", "username"})
		if accepted && (len(values) != 3 || len(values["form_token"]) != 1 || len(values["password"]) != 1 || len(values["username"]) != 1) {
			t.Fatal("non-exact form accepted")
		}
	})
}

func FuzzExactLocalLifecycleFormFields(f *testing.F) {
	f.Add(uint8(0), "confirm_password=next+password+2026&current_password=current+password+2026&form_token=a&new_password=next+password+2026")
	f.Add(uint8(1), "confirm_password=next+password+2026&form_token=a&new_password=next+password+2026&recovery_token=b&username=admin.one")
	f.Add(uint8(0), "confirm_password=a&form_token=b&new_password=c")
	f.Add(uint8(1), "extra=value&form_token=a")
	f.Fuzz(func(t *testing.T, selector uint8, body string) {
		if len(body) > maximumLocalFormBytes {
			t.Skip()
		}
		fields := []string{"confirm_password", "current_password", "form_token", "new_password"}
		if selector%2 == 1 {
			fields = []string{"confirm_password", "form_token", "new_password", "recovery_token", "username"}
		}
		values, err := url.ParseQuery(body)
		if err != nil {
			return
		}
		if exactForm(values, fields) {
			if len(values) != len(fields) {
				t.Fatal("non-exact lifecycle form accepted")
			}
			for _, field := range fields {
				if len(values[field]) != 1 || values[field][0] == "" {
					t.Fatal("invalid lifecycle field accepted")
				}
			}
		}
	})
}
