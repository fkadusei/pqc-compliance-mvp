package webbff

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	localintentmemory "github.com/example/pqcscan/internal/authintent/localmemory"
	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

var formTokenPattern = regexp.MustCompile(`name="form_token" value="([A-Za-z0-9_-]+)"`)

type fakeLocalIdentity struct {
	principal webaccess.GovernedPrincipal
	fail      atomic.Bool
	entered   chan struct{}
	release   chan struct{}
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

func (provider *fakeLocalIdentity) ResolveSession(_ context.Context, organizationID, subject string) (webaccess.GovernedPrincipal, error) {
	if provider.fail.Load() || organizationID != provider.principal.OrganizationID || subject != provider.principal.Subject {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return copyPrincipal(provider.principal), nil
}

func (provider *fakeLocalIdentity) ValidateSession(_ context.Context, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) error {
	if provider.fail.Load() || authority.OrganizationID != provider.principal.OrganizationID || authority.ProviderID != localpassword.AdapterName ||
		reference.Adapter != localpassword.AdapterName || reference.Value != "local-account:admin-001" || reference.Version != 1 {
		return webaccess.ErrUnauthenticated
	}
	return nil
}

func (provider *fakeLocalIdentity) result(now time.Time) localpassword.AuthenticationResult {
	return localpassword.AuthenticationResult{Principal: copyPrincipal(provider.principal), ProviderID: localpassword.AdapterName,
		CustodyReference: webaccess.CustodyReference{Adapter: localpassword.AdapterName, Value: "local-account:admin-001", Version: 1},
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
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}}
	forms, _ := localintentmemory.New(32)
	sessions := newMemorySessions()
	handler, err := New(Config{Mode: webaccess.ModeEvaluation, PublicOrigin: origin,
		GatewayPolicy: webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion, Mode: webaccess.GatewayDirectTLS,
			AllowedHosts: []string{host}, AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}},
		ProviderName: localpassword.AdapterName, LocalFormStoreName: localintentmemory.AdapterName, LocalFormTTL: 5 * time.Minute,
		LocalMaximumConcurrent: maximumConcurrent, LocalOrganizationID: "org-001", DefaultReturnRoute: "portfolio",
		ReturnRoutes: map[string]string{"portfolio": "/app"}, SessionPolicy: webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}},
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
	provider := &fakeLocalIdentity{principal: webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-one", Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}}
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
	t.Helper()
	request, _ := http.NewRequest(http.MethodPost, harness.server.URL+path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", harness.server.URL)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(cookie)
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
