package webbff

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/authintent/localmemory"
	"github.com/example/pqcscan/internal/directorylogin"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

var directoryFormTokenPattern = regexp.MustCompile(`name="form_token" value="([A-Za-z0-9_-]{43})"`)

type directoryLoginRuntimeFixture struct {
	organizationID string
	plane          identityprofile.AccessPlane
	route          providermanagement.RouteSelection
	policy         webaccess.SessionPolicy
	now            time.Time
	login, source  string
	password       string
	session        webaccess.OpaqueValue
	csrf           webaccess.OpaqueValue
	record         webaccess.SessionRecord
	principal      webaccess.GovernedPrincipal
	authCalls      int
	logoutCalls    int
}

func (fixture *directoryLoginRuntimeFixture) OrganizationID() string { return fixture.organizationID }
func (fixture *directoryLoginRuntimeFixture) Plane() identityprofile.AccessPlane {
	return fixture.plane
}
func (fixture *directoryLoginRuntimeFixture) ActiveRoute(context.Context) (providermanagement.RouteSelection, error) {
	return fixture.route.DefensiveCopy(), nil
}
func (fixture *directoryLoginRuntimeFixture) Authenticate(_ context.Context, request directorylogin.LoginRequest) (directorylogin.LoginResult, error) {
	fixture.authCalls++
	fixture.login, fixture.source = request.Login, request.SourceDigest
	_ = request.Password.Use(func(value []byte) error { fixture.password = string(value); return nil })
	request.Password.Destroy()
	fixture.session, fixture.record.Key, _ = webaccess.IssueCorrelation(webaccess.PurposeSession)
	fixture.csrf, fixture.record.CSRF, _ = webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	roles := []webaccess.Role{webaccess.RoleSecurityAnalyst}
	if fixture.plane == identityprofile.PlaneAdministration {
		roles = []webaccess.Role{webaccess.RoleOrganizationAdministrator}
	}
	fixture.principal = webaccess.GovernedPrincipal{OrganizationID: fixture.organizationID,
		Subject: "11111111-1111-1111-1111-111111111111", Roles: roles, RevocationVersion: 1}
	fixture.record.SchemaVersion, fixture.record.OrganizationID, fixture.record.Subject = webaccess.SessionSchemaVersion, fixture.organizationID, fixture.principal.Subject
	fixture.record.ProviderID, fixture.record.Roles, fixture.record.Strength = fixture.route.ProviderID, append([]webaccess.Role(nil), roles...), webaccess.StrengthAAL1
	fixture.record.State = webaccess.SessionActive
	fixture.record.CustodyReference = webaccess.CustodyReference{Adapter: directorylogin.SessionCustodyAdapter,
		Value: "provider:corporate-ldap:v3:binding:2", Version: 3}
	fixture.record.AuthenticatedAt, fixture.record.IssuedAt, fixture.record.LastSeenAt = fixture.now, fixture.now, fixture.now
	fixture.record.IdleExpiresAt, fixture.record.AbsoluteExpiresAt = fixture.now.Add(fixture.policy.IdleTTL), fixture.now.Add(fixture.policy.AbsoluteTTL)
	fixture.record.RevocationVersion, fixture.record.Version = 1, 1
	return directorylogin.LoginResult{Session: fixture.session, CSRF: fixture.csrf, Record: fixture.record.DefensiveCopy()}, nil
}
func (fixture *directoryLoginRuntimeFixture) AuthenticateSession(_ context.Context, session webaccess.OpaqueValue) (webaccess.SessionRecord, webaccess.GovernedPrincipal, error) {
	if session.Reveal() != fixture.session.Reveal() {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return fixture.record.DefensiveCopy(), fixture.principal, nil
}
func (fixture *directoryLoginRuntimeFixture) Logout(_ context.Context, session webaccess.OpaqueValue) error {
	if session.Reveal() != fixture.session.Reveal() {
		return webaccess.ErrUnauthenticated
	}
	fixture.logoutCalls++
	return nil
}

func TestEvaluationDirectoryLoginHandlerSeparatesPlanesAndCredentials(t *testing.T) {
	for _, plane := range []identityprofile.AccessPlane{identityprofile.PlaneUser, identityprofile.PlaneAdministration} {
		t.Run(string(plane), func(t *testing.T) {
			origin := "https://127.0.0.1:9443"
			path := directoryUserLoginPath
			private := false
			if plane == identityprofile.PlaneAdministration {
				origin, path, private = "https://127.0.0.1:8443", directoryAdminLoginPath, true
			}
			fixture := newDirectoryLoginHandlerFixture(t, plane)
			forms, _ := localmemory.New(16)
			config := EvaluationDirectoryLoginHandlerConfig{SchemaVersion: EvaluationDirectoryLoginHandlerSchemaVersion,
				Origin: origin, OrganizationID: fixture.organizationID, Plane: plane, PrivateOnly: private,
				FormTTL: 5 * time.Minute, MaximumConcurrent: 2, SessionPolicy: fixture.policy, ReturnRoute: "/"}
			handler, err := NewEvaluationDirectoryLoginHandler(config, fixture, forms, func() time.Time { return fixture.now })
			if err != nil {
				t.Fatal(err)
			}
			var mux *http.ServeMux
			if plane == identityprofile.PlaneAdministration {
				mux, err = NewPrivateEvaluationDirectoryAdministrationMux(handler)
			} else {
				mux, err = NewEvaluationDirectoryUserMux(handler)
			}
			if err != nil {
				t.Fatal(err)
			}
			get := httptest.NewRequest(http.MethodGet, origin+path, nil)
			get.TLS, get.Host, get.RemoteAddr = &tls.ConnectionState{}, strings.TrimPrefix(origin, "https://"), "192.0.2.10:42000"
			getResponse := httptest.NewRecorder()
			mux.ServeHTTP(getResponse, get)
			match := directoryFormTokenPattern.FindStringSubmatch(getResponse.Body.String())
			if getResponse.Code != http.StatusOK || len(match) != 2 || strings.Contains(getResponse.Body.String(), "corporate-ldap") {
				t.Fatalf("GET status=%d body=%s", getResponse.Code, getResponse.Body.String())
			}
			var bindingCookie *http.Cookie
			for _, cookie := range getResponse.Result().Cookies() {
				if strings.HasSuffix(cookie.Name, "-directory-form") {
					bindingCookie = cookie
				}
			}
			if bindingCookie == nil || !bindingCookie.HttpOnly || bindingCookie.SameSite != http.SameSiteStrictMode {
				t.Fatal("missing protected login-binding cookie")
			}
			form := url.Values{"form_token": {match[1]}, "username": {"alice"}, "password": {"handler-password-canary"}}
			post := httptest.NewRequest(http.MethodPost, origin+path, strings.NewReader(form.Encode()))
			post.TLS, post.Host, post.RemoteAddr = &tls.ConnectionState{}, strings.TrimPrefix(origin, "https://"), "192.0.2.10:42000"
			post.Header.Set("Origin", origin)
			post.Header.Set("Sec-Fetch-Site", "same-origin")
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			post.AddCookie(bindingCookie)
			postResponse := httptest.NewRecorder()
			mux.ServeHTTP(postResponse, post)
			if postResponse.Code != http.StatusSeeOther || fixture.authCalls != 1 || fixture.login != "alice" ||
				fixture.password != "handler-password-canary" || len(fixture.source) != 96 || strings.Contains(postResponse.Body.String(), "handler-password-canary") {
				t.Fatalf("POST status=%d calls=%d login=%q source=%q body=%s", postResponse.Code, fixture.authCalls, fixture.login, fixture.source, postResponse.Body.String())
			}
			cookies := postResponse.Result().Cookies()
			var sessionCookie, csrfCookie *http.Cookie
			for _, cookie := range cookies {
				if strings.HasSuffix(cookie.Name, "-directory-session") {
					sessionCookie = cookie
				}
				if strings.HasSuffix(cookie.Name, "-directory-csrf") {
					csrfCookie = cookie
				}
			}
			prefix := "user"
			if plane == identityprofile.PlaneAdministration {
				prefix = "admin"
			}
			if sessionCookie == nil || csrfCookie == nil || !strings.Contains(sessionCookie.Name, prefix) || sessionCookie.Name == csrfCookie.Name {
				t.Fatal("plane-specific session cookies were not issued")
			}
			sessionRequest := httptest.NewRequest(http.MethodGet, origin+directorySessionPath, nil)
			sessionRequest.TLS, sessionRequest.Host = &tls.ConnectionState{}, strings.TrimPrefix(origin, "https://")
			sessionRequest.AddCookie(sessionCookie)
			sessionResponse := httptest.NewRecorder()
			mux.ServeHTTP(sessionResponse, sessionRequest)
			var sessionBody map[string]any
			if sessionResponse.Code != http.StatusOK || json.Unmarshal(sessionResponse.Body.Bytes(), &sessionBody) != nil || sessionBody["organization_id"] != fixture.organizationID {
				t.Fatalf("session status=%d body=%s", sessionResponse.Code, sessionResponse.Body.String())
			}
			crossSiteSession := httptest.NewRequest(http.MethodGet, origin+directorySessionPath, nil)
			crossSiteSession.TLS, crossSiteSession.Host = &tls.ConnectionState{}, strings.TrimPrefix(origin, "https://")
			crossSiteSession.Header.Set("Sec-Fetch-Site", "cross-site")
			crossSiteSession.AddCookie(sessionCookie)
			crossSiteSessionResponse := httptest.NewRecorder()
			mux.ServeHTTP(crossSiteSessionResponse, crossSiteSession)
			if crossSiteSessionResponse.Code != http.StatusBadRequest || len(crossSiteSessionResponse.Header().Values("Set-Cookie")) != 0 {
				t.Fatal("cross-site session probe cleared cookies")
			}
			crossSiteLogout := httptest.NewRequest(http.MethodPost, origin+directoryLogoutPath, nil)
			crossSiteLogout.TLS, crossSiteLogout.Host = &tls.ConnectionState{}, strings.TrimPrefix(origin, "https://")
			crossSiteLogout.Header.Set("Origin", "https://attacker.test")
			crossSiteLogout.Header.Set("Sec-Fetch-Site", "cross-site")
			crossSiteLogoutResponse := httptest.NewRecorder()
			mux.ServeHTTP(crossSiteLogoutResponse, crossSiteLogout)
			if crossSiteLogoutResponse.Code != http.StatusForbidden || len(crossSiteLogoutResponse.Header().Values("Set-Cookie")) != 0 || fixture.logoutCalls != 0 {
				t.Fatal("cross-site logout changed browser or session state")
			}
			logout := httptest.NewRequest(http.MethodPost, origin+directoryLogoutPath, nil)
			logout.TLS, logout.Host = &tls.ConnectionState{}, strings.TrimPrefix(origin, "https://")
			logout.Header.Set("Origin", origin)
			logout.Header.Set("Sec-Fetch-Site", "same-origin")
			logout.Header.Set("X-PQCScan-CSRF", csrfCookie.Value)
			logout.AddCookie(sessionCookie)
			logout.AddCookie(csrfCookie)
			logoutResponse := httptest.NewRecorder()
			mux.ServeHTTP(logoutResponse, logout)
			if logoutResponse.Code != http.StatusNoContent || fixture.logoutCalls != 1 {
				t.Fatalf("logout status=%d calls=%d", logoutResponse.Code, fixture.logoutCalls)
			}
			otherPath := directoryAdminLoginPath
			if plane == identityprofile.PlaneAdministration {
				otherPath = directoryUserLoginPath
			}
			other := httptest.NewRequest(http.MethodGet, origin+otherPath, nil)
			otherResponse := httptest.NewRecorder()
			mux.ServeHTTP(otherResponse, other)
			if otherResponse.Code != http.StatusNotFound {
				t.Fatal("opposite-plane login route was registered")
			}
		})
	}
}

func TestEvaluationDirectoryLoginHandlerRejectsTransportAndFormSubstitutionBeforeAuthentication(t *testing.T) {
	const origin = "https://127.0.0.1:9443"
	fixture := newDirectoryLoginHandlerFixture(t, identityprofile.PlaneUser)
	forms, _ := localmemory.New(16)
	config := EvaluationDirectoryLoginHandlerConfig{SchemaVersion: EvaluationDirectoryLoginHandlerSchemaVersion,
		Origin: origin, OrganizationID: fixture.organizationID, Plane: identityprofile.PlaneUser, PrivateOnly: false,
		FormTTL: 5 * time.Minute, MaximumConcurrent: 2, SessionPolicy: fixture.policy, ReturnRoute: "/"}
	handler, err := NewEvaluationDirectoryLoginHandler(config, fixture, forms, func() time.Time { return fixture.now })
	if err != nil {
		t.Fatal(err)
	}
	mux, _ := NewEvaluationDirectoryUserMux(handler)
	get := httptest.NewRequest(http.MethodGet, origin+directoryUserLoginPath, nil)
	get.TLS, get.Host = &tls.ConnectionState{}, "127.0.0.1:9443"
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, get)
	match := directoryFormTokenPattern.FindStringSubmatch(response.Body.String())
	var binding *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if strings.HasSuffix(cookie.Name, "-directory-form") {
			binding = cookie
		}
	}
	if len(match) != 2 || binding == nil {
		t.Fatal("login form setup failed")
	}
	baseForm := url.Values{"form_token": {match[1]}, "username": {"alice"}, "password": {"handler-password-canary"}}
	for name, alter := range map[string]func(*http.Request){
		"plaintext":       func(request *http.Request) { request.TLS = nil },
		"wrong origin":    func(request *http.Request) { request.Header.Set("Origin", "https://attacker.test") },
		"cross site":      func(request *http.Request) { request.Header.Set("Sec-Fetch-Site", "cross-site") },
		"duplicate fetch": func(request *http.Request) { request.Header.Add("Sec-Fetch-Site", "same-origin") },
		"forwarded":       func(request *http.Request) { request.Header.Set("Forwarded", "for=192.0.2.1") },
		"identity header": func(request *http.Request) { request.Header.Set("X-Roles", "organization-admin") },
		"authorization":   func(request *http.Request) { request.Header.Set("Authorization", "Bearer forbidden") },
		"unexpected csrf": func(request *http.Request) { request.Header.Set("X-PQCScan-CSRF", "unexpected") },
		"missing binding": func(request *http.Request) { request.Header.Del("Cookie") },
		"wrong media":     func(request *http.Request) { request.Header.Set("Content-Type", "application/json") },
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, origin+directoryUserLoginPath, strings.NewReader(baseForm.Encode()))
			request.TLS, request.Host, request.RemoteAddr = &tls.ConnectionState{}, "127.0.0.1:9443", "192.0.2.10:42000"
			request.Header.Set("Origin", origin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(binding)
			alter(request)
			denied := httptest.NewRecorder()
			mux.ServeHTTP(denied, request)
			if denied.Code < 400 || fixture.authCalls != 0 || strings.Contains(denied.Body.String(), "handler-password-canary") {
				t.Fatalf("unsafe request status=%d calls=%d body=%s", denied.Code, fixture.authCalls, denied.Body.String())
			}
		})
	}
	duplicate := baseForm.Encode() + "&password=duplicate"
	request := httptest.NewRequest(http.MethodPost, origin+directoryUserLoginPath, strings.NewReader(duplicate))
	request.TLS, request.Host, request.RemoteAddr = &tls.ConnectionState{}, "127.0.0.1:9443", "192.0.2.10:42000"
	request.Header.Set("Origin", origin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(binding)
	denied := httptest.NewRecorder()
	mux.ServeHTTP(denied, request)
	if denied.Code != http.StatusUnauthorized || fixture.authCalls != 0 {
		t.Fatal("duplicate credential field reached authentication")
	}
	badAdminConfig := config
	badAdminConfig.Plane = identityprofile.PlaneAdministration
	if _, err := NewEvaluationDirectoryLoginHandler(badAdminConfig, fixture, forms, time.Now); err == nil {
		t.Fatal("public administration handler accepted")
	}
}

func TestEvaluationDirectoryLoginHandlerRejectsRouteChangeBeforeCredentialUse(t *testing.T) {
	const origin = "https://127.0.0.1:9443"
	fixture := newDirectoryLoginHandlerFixture(t, identityprofile.PlaneUser)
	forms, _ := localmemory.New(4)
	config := EvaluationDirectoryLoginHandlerConfig{SchemaVersion: EvaluationDirectoryLoginHandlerSchemaVersion,
		Origin: origin, OrganizationID: fixture.organizationID, Plane: identityprofile.PlaneUser, PrivateOnly: false,
		FormTTL: 5 * time.Minute, MaximumConcurrent: 1, SessionPolicy: fixture.policy, ReturnRoute: "/"}
	handler, _ := NewEvaluationDirectoryLoginHandler(config, fixture, forms, func() time.Time { return fixture.now })
	mux, _ := NewEvaluationDirectoryUserMux(handler)
	get := httptest.NewRequest(http.MethodGet, origin+directoryUserLoginPath, nil)
	get.TLS, get.Host = &tls.ConnectionState{}, "127.0.0.1:9443"
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, get)
	match := directoryFormTokenPattern.FindStringSubmatch(response.Body.String())
	var binding *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if strings.HasSuffix(cookie.Name, "-directory-form") {
			binding = cookie
		}
	}
	fixture.route.ProviderVersion++
	form := url.Values{"form_token": {match[1]}, "username": {"alice"}, "password": {"handler-password-canary"}}
	post := httptest.NewRequest(http.MethodPost, origin+directoryUserLoginPath, strings.NewReader(form.Encode()))
	post.TLS, post.Host, post.RemoteAddr = &tls.ConnectionState{}, "127.0.0.1:9443", "192.0.2.10:42000"
	post.Header.Set("Origin", origin)
	post.Header.Set("Sec-Fetch-Site", "same-origin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(binding)
	denied := httptest.NewRecorder()
	mux.ServeHTTP(denied, post)
	if denied.Code != http.StatusUnauthorized || fixture.authCalls != 0 {
		t.Fatalf("changed route status=%d auth_calls=%d", denied.Code, fixture.authCalls)
	}
}

func newDirectoryLoginHandlerFixture(t *testing.T, plane identityprofile.AccessPlane) *directoryLoginRuntimeFixture {
	t.Helper()
	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	configuration := providermanagement.Configuration{IdentityProfile: identityprofile.IdentityLDAP, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, ExternalGroupID: "550e8400-e29b-41d4-a716-446655440000",
		PublicTrustReference: "trust:handler:v1", CredentialReference: "custody:handler:v1",
		Directory: &providermanagement.DirectoryConfiguration{SchemaVersion: directory.SchemaVersion,
			Endpoint: "ldaps://ldap.example.test:636", Transport: directory.TransportLDAPS,
			TLSProfile: directory.TLSProfileVersion, ServerName: "ldap.example.test", BaseDN: "dc=example,dc=test",
			LoginAttribute: "uid", UserObjectClass: "inetOrgPerson", StableIDAttribute: "entryUUID",
			StableIDKind: directory.StableEntryUUID, GroupStrategy: directory.GroupsLDAPEntryUUID,
			MaximumGroups: 64, OperationTimeoutSeconds: 5}}
	digest, _ := providermanagement.ConfigurationDigest(configuration)
	return &directoryLoginRuntimeFixture{organizationID: "org-directory-handler", plane: plane,
		route: providermanagement.RouteSelection{SchemaVersion: providermanagement.SchemaVersion, OrganizationID: "org-directory-handler",
			Plane: plane, Source: providermanagement.RouteExternalCandidate, ProviderID: "corporate-ldap", ProviderVersion: 3,
			BindingVersion: 2, IdentityProfile: identityprofile.IdentityLDAP, Configuration: &configuration, ConfigurationDigest: digest},
		policy: webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: time.Hour}, now: now}
}
