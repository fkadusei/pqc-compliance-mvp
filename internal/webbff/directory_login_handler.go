package webbff

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/directorylogin"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

const EvaluationDirectoryLoginHandlerSchemaVersion = "1.0.0"

const (
	directoryUserLoginPath  = "/auth/ldap/login"
	directoryAdminLoginPath = "/admin/auth/ldap/login"
	directorySessionPath    = "/auth/session"
	directoryLogoutPath     = "/auth/logout"
)

var directoryLoginForm = template.Must(template.New("directory-login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Directory sign in | PQCScan</title></head>
<body><main><h1>Directory sign in</h1><p>Sign in through the active organization directory.</p>
<form method="post" action="{{.Action}}" autocomplete="on"><input type="hidden" name="form_token" value="{{.FormToken}}">
<label>Username <input name="username" required maxlength="256" autocomplete="username" autocapitalize="none" spellcheck="false"></label>
<label>Password <input type="password" name="password" required maxlength="1024" autocomplete="current-password"></label>
<button type="submit">Sign in</button></form></main></body></html>`))

type DirectoryLoginRuntime interface {
	OrganizationID() string
	Plane() identityprofile.AccessPlane
	ActiveRoute(context.Context) (providermanagement.RouteSelection, error)
	Authenticate(context.Context, directorylogin.LoginRequest) (directorylogin.LoginResult, error)
	AuthenticateSession(context.Context, webaccess.OpaqueValue) (webaccess.SessionRecord, webaccess.GovernedPrincipal, error)
	Logout(context.Context, webaccess.OpaqueValue) error
}

type EvaluationDirectoryLoginHandlerConfig struct {
	SchemaVersion     string
	Origin            string
	OrganizationID    string
	Plane             identityprofile.AccessPlane
	PrivateOnly       bool
	FormTTL           time.Duration
	MaximumConcurrent int
	SessionPolicy     webaccess.SessionPolicy
	ReturnRoute       string
}

type EvaluationDirectoryLoginHandler struct {
	config     EvaluationDirectoryLoginHandlerConfig
	runtime    DirectoryLoginRuntime
	forms      webaccess.LocalFormIntentStore
	now        func() time.Time
	slots      chan struct{}
	loginPath  string
	formCookie string
	session    string
	csrf       string
}

func NewEvaluationDirectoryLoginHandler(config EvaluationDirectoryLoginHandlerConfig, runtime DirectoryLoginRuntime,
	forms webaccess.LocalFormIntentStore, now func() time.Time) (*EvaluationDirectoryLoginHandler, error) {
	origin, err := url.Parse(config.Origin)
	if err != nil || config.SchemaVersion != EvaluationDirectoryLoginHandlerSchemaVersion || origin.Scheme != "https" || origin.Host == "" ||
		origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" ||
		(origin.Hostname() != "localhost" && !net.ParseIP(origin.Hostname()).IsLoopback()) ||
		webaccess.ValidateOrganizationID(config.OrganizationID) != nil ||
		(config.Plane != identityprofile.PlaneAdministration && config.Plane != identityprofile.PlaneUser) ||
		config.PrivateOnly != (config.Plane == identityprofile.PlaneAdministration) || config.FormTTL < time.Minute || config.FormTTL > 10*time.Minute ||
		config.MaximumConcurrent < 1 || config.MaximumConcurrent > 16 || webaccess.ValidateSessionPolicy(config.SessionPolicy) != nil ||
		!validReturnRoute(config.ReturnRoute) || runtime == nil ||
		runtime.OrganizationID() != config.OrganizationID || runtime.Plane() != config.Plane || !evaluationDirectoryFormStore(forms) || now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	prefix := "user"
	loginPath := directoryUserLoginPath
	if config.Plane == identityprofile.PlaneAdministration {
		prefix, loginPath = "admin", directoryAdminLoginPath
	}
	return &EvaluationDirectoryLoginHandler{config: config, runtime: runtime, forms: forms, now: now,
		slots: make(chan struct{}, config.MaximumConcurrent), loginPath: loginPath,
		formCookie: "__Host-pqcscan-" + prefix + "-directory-form",
		session:    "__Host-pqcscan-" + prefix + "-directory-session",
		csrf:       "__Host-pqcscan-" + prefix + "-directory-csrf"}, nil
}

func evaluationDirectoryFormStore(forms webaccess.LocalFormIntentStore) bool {
	if forms == nil {
		return false
	}
	descriptor := forms.Descriptor()
	return webaccess.ValidateAdapterDescriptor(descriptor) == nil && descriptor.Class == webaccess.ClassEvaluation
}

func NewEvaluationDirectoryUserMux(handler *EvaluationDirectoryLoginHandler) (*http.ServeMux, error) {
	if handler == nil || handler.config.Plane != identityprofile.PlaneUser || handler.config.PrivateOnly {
		return nil, webaccess.ErrInvalidContract
	}
	return directoryLoginMux(handler), nil
}

func NewPrivateEvaluationDirectoryAdministrationMux(handler *EvaluationDirectoryLoginHandler) (*http.ServeMux, error) {
	if handler == nil || handler.config.Plane != identityprofile.PlaneAdministration || !handler.config.PrivateOnly {
		return nil, webaccess.ErrInvalidContract
	}
	return directoryLoginMux(handler), nil
}

func directoryLoginMux(handler *EvaluationDirectoryLoginHandler) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle(handler.loginPath, handler)
	mux.Handle(directorySessionPath, handler)
	mux.Handle(directoryLogoutPath, handler)
	return mux
}

func (handler *EvaluationDirectoryLoginHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setSecurityHeaders(writer.Header())
	writer.Header().Set("Cache-Control", "no-store")
	if handler == nil || handler.validateTransport(request) != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	switch request.URL.Path {
	case handler.loginPath:
		handler.login(writer, request)
	case directorySessionPath:
		handler.sessionState(writer, request)
	case directoryLogoutPath:
		handler.logout(writer, request)
	default:
		writeError(writer, http.StatusNotFound, "not_found")
	}
}

func (handler *EvaluationDirectoryLoginHandler) login(writer http.ResponseWriter, request *http.Request) {
	switch request.Method {
	case http.MethodGet:
		if request.ContentLength > 0 || len(request.TransferEncoding) > 0 || request.URL.RawQuery != "" {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		handler.issueForm(writer, request)
	case http.MethodPost:
		if request.URL.RawQuery != "" || len(request.Header.Values("Origin")) != 1 || request.Header.Get("Origin") != handler.config.Origin ||
			len(request.Header.Values("Sec-Fetch-Site")) != 1 || request.Header.Get("Sec-Fetch-Site") != "same-origin" ||
			len(request.Header.Values("X-PQCScan-CSRF")) != 0 || len(request.Header.Values("Content-Type")) != 1 ||
			request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || len(request.Header.Values("Content-Encoding")) != 0 ||
			len(request.TransferEncoding) > 0 || request.ContentLength > directorylogin.MaximumLoginFormBytes || request.Body == nil {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		select {
		case handler.slots <- struct{}{}:
			defer func() { <-handler.slots }()
		default:
			writer.Header().Set("Retry-After", "1")
			writeError(writer, http.StatusTooManyRequests, "authentication_unavailable")
			return
		}
		handler.consumeForm(writer, request)
	default:
		writer.Header().Set("Allow", "GET, POST")
		writeError(writer, http.StatusMethodNotAllowed, "invalid_request")
	}
}

func (handler *EvaluationDirectoryLoginHandler) issueForm(writer http.ResponseWriter, request *http.Request) {
	route, err := handler.runtime.ActiveRoute(request.Context())
	if err != nil {
		writeError(writer, http.StatusServiceUnavailable, "authentication_unavailable")
		return
	}
	form, formDigest, formErr := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	binding, bindingDigest, bindingErr := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	if formErr != nil || bindingErr != nil {
		writeError(writer, http.StatusServiceUnavailable, "authentication_unavailable")
		return
	}
	now := handler.now().UTC().Truncate(time.Microsecond)
	intent := webaccess.LocalFormIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: route.ProviderID,
		RequestID: "directory-login-" + formDigest.Value[:32], Kind: webaccess.LocalFormLogin, ReturnRouteID: "directory-return",
		FormToken: formDigest, LoginBinding: bindingDigest, ExpectedProviderVersion: route.ProviderVersion,
		ExpectedBindingVersion: route.BindingVersion, ExpectedConfigurationDigest: route.ConfigurationDigest,
		RequestedAt: now, ExpiresAt: now.Add(handler.config.FormTTL)}
	if handler.forms.Put(request.Context(), intent) != nil {
		writeError(writer, http.StatusServiceUnavailable, "authentication_unavailable")
		return
	}
	setCookie(writer, handler.formCookie, binding.Reveal(), intent.ExpiresAt, true, http.SameSiteStrictMode)
	writer.Header().Set("Referrer-Policy", "same-origin")
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_ = directoryLoginForm.Execute(writer, struct{ Action, FormToken string }{handler.loginPath, form.Reveal()})
}

func (handler *EvaluationDirectoryLoginHandler) consumeForm(writer http.ResponseWriter, request *http.Request) {
	body, err := io.ReadAll(io.LimitReader(request.Body, directorylogin.MaximumLoginFormBytes+1))
	defer clear(body)
	if err != nil || len(body) > directorylogin.MaximumLoginFormBytes {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	submission, err := directorylogin.ParseLoginForm(body)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	defer submission.Destroy()
	bindingCookie, err := exactCookie(request, handler.formCookie)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	binding, err := webaccess.ParseOpaqueValue(bindingCookie.Value)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	now := handler.now().UTC().Truncate(time.Microsecond)
	intent, err := handler.forms.Consume(request.Context(), submission.Token, binding, webaccess.LocalFormLogin, now)
	if err != nil || intent.ReturnRouteID != "directory-return" {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	clearCookie(writer, handler.formCookie, true, http.SameSiteStrictMode)
	route, err := handler.runtime.ActiveRoute(request.Context())
	if err != nil || route.ProviderID != intent.ProviderID || route.ProviderVersion != intent.ExpectedProviderVersion ||
		route.BindingVersion != intent.ExpectedBindingVersion || route.ConfigurationDigest != intent.ExpectedConfigurationDigest {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	source, err := directoryLoginSource(request.RemoteAddr)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	result, err := handler.runtime.Authenticate(request.Context(), directorylogin.LoginRequest{SchemaVersion: directorylogin.SchemaVersion,
		RequestID: intent.RequestID, ExpectedRoute: route.DefensiveCopy(), Login: submission.Username,
		Password: submission.Password, SourceDigest: source})
	if errors.Is(err, webaccess.ErrUnavailable) {
		writeError(writer, http.StatusServiceUnavailable, "authentication_unavailable")
		return
	}
	if err != nil || webaccess.ValidateSessionRecord(result.Record, handler.config.SessionPolicy) != nil ||
		result.Record.OrganizationID != handler.config.OrganizationID || result.Record.ProviderID != route.ProviderID ||
		!webaccess.MatchCorrelation(result.Session, result.Record.Key) || !webaccess.MatchCorrelation(result.CSRF, result.Record.CSRF) {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	setCookie(writer, handler.session, result.Session.Reveal(), result.Record.AbsoluteExpiresAt, true, http.SameSiteStrictMode)
	setCookie(writer, handler.csrf, result.CSRF.Reveal(), result.Record.AbsoluteExpiresAt, false, http.SameSiteStrictMode)
	http.Redirect(writer, request, handler.config.ReturnRoute, http.StatusSeeOther)
}

func (handler *EvaluationDirectoryLoginHandler) sessionState(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet || request.ContentLength > 0 || len(request.TransferEncoding) > 0 || request.URL.RawQuery != "" ||
		len(request.Header.Values("X-PQCScan-CSRF")) != 0 || len(request.Header.Values("Origin")) > 1 ||
		(request.Header.Get("Origin") != "" && request.Header.Get("Origin") != handler.config.Origin) ||
		len(request.Header.Values("Sec-Fetch-Site")) > 1 ||
		(request.Header.Get("Sec-Fetch-Site") != "" && request.Header.Get("Sec-Fetch-Site") != "same-origin") {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	session, err := handler.sessionCookie(request)
	if err != nil {
		handler.clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	record, principal, err := handler.runtime.AuthenticateSession(request.Context(), session)
	if err != nil || record.OrganizationID != handler.config.OrganizationID || principal.OrganizationID != handler.config.OrganizationID {
		handler.clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(writer).Encode(map[string]any{"authenticated": true, "organization_id": principal.OrganizationID,
		"subject": principal.Subject, "roles": principal.Roles, "strength": record.Strength, "expires_at": record.AbsoluteExpiresAt})
}

func (handler *EvaluationDirectoryLoginHandler) logout(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost || request.ContentLength != 0 || len(request.TransferEncoding) > 0 || request.URL.RawQuery != "" ||
		len(request.Header.Values("Origin")) != 1 || request.Header.Get("Origin") != handler.config.Origin ||
		len(request.Header.Values("Sec-Fetch-Site")) != 1 || request.Header.Get("Sec-Fetch-Site") != "same-origin" ||
		len(request.Header.Values("X-PQCScan-CSRF")) != 1 || len(request.Header.Values("Content-Type")) != 0 ||
		len(request.Header.Values("Content-Encoding")) != 0 {
		writeError(writer, http.StatusForbidden, "csrf_failed")
		return
	}
	defer handler.clearSessionCookies(writer)
	session, err := handler.sessionCookie(request)
	if err != nil {
		writeError(writer, http.StatusForbidden, "csrf_failed")
		return
	}
	record, _, err := handler.runtime.AuthenticateSession(request.Context(), session)
	csrfCookie, cookieErr := exactCookie(request, handler.csrf)
	csrfHeader, headerErr := webaccess.ParseOpaqueValue(request.Header.Get("X-PQCScan-CSRF"))
	csrfValue, valueErr := webaccess.ParseOpaqueValue(valueOrEmpty(csrfCookie))
	if err != nil || cookieErr != nil || headerErr != nil || valueErr != nil ||
		!webaccess.MatchCorrelation(csrfHeader, record.CSRF) || !webaccess.MatchCorrelation(csrfValue, record.CSRF) {
		writeError(writer, http.StatusForbidden, "csrf_failed")
		return
	}
	if handler.runtime.Logout(request.Context(), session) != nil {
		writeError(writer, http.StatusServiceUnavailable, "logout_unavailable")
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (handler *EvaluationDirectoryLoginHandler) sessionCookie(request *http.Request) (webaccess.OpaqueValue, error) {
	cookie, err := exactCookie(request, handler.session)
	if err != nil {
		return webaccess.OpaqueValue{}, webaccess.ErrUnauthenticated
	}
	return webaccess.ParseOpaqueValue(cookie.Value)
}

func (handler *EvaluationDirectoryLoginHandler) clearSessionCookies(writer http.ResponseWriter) {
	clearCookie(writer, handler.session, true, http.SameSiteStrictMode)
	clearCookie(writer, handler.csrf, false, http.SameSiteStrictMode)
}

func (handler *EvaluationDirectoryLoginHandler) validateTransport(request *http.Request) error {
	origin, _ := url.Parse(handler.config.Origin)
	if request.TLS == nil || request.Host != origin.Host || request.URL == nil || request.URL.RawPath != "" ||
		request.URL.Path != path.Clean(request.URL.Path) || len(request.URL.Path) > 128 || len(request.URL.RawQuery) > 64 ||
		(request.URL.Scheme != "" && request.URL.Scheme != "https") || (request.URL.Host != "" && request.URL.Host != origin.Host) {
		return webaccess.ErrInvalidContract
	}
	for name := range request.Header {
		lower := strings.ToLower(name)
		if lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") || lower == "authorization" ||
			lower == "x-real-ip" || lower == "x-organization-id" || lower == "x-user-id" || lower == "x-roles" ||
			(strings.HasPrefix(lower, "x-pqcscan-") && lower != "x-pqcscan-csrf") {
			return webaccess.ErrInvalidContract
		}
	}
	return nil
}

func directoryLoginSource(remoteAddress string) (string, error) {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err != nil {
		return "", webaccess.ErrUnauthenticated
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return "", webaccess.ErrUnauthenticated
	}
	return directory.DigestAuthenticationSource(address)
}
