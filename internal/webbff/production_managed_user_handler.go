package webbff

import (
	"context"
	"encoding/json"
	"html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/manageduser"
	"github.com/example/pqcscan/internal/manageduserform"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	ProductionManagedUserHandlerSchemaVersion = "1.0.0"
	ProductionManagedUserSessionPath          = "/auth/session"
	ProductionManagedUserLogoutPath           = "/auth/logout"

	managedUserFormCookieName    = "__Host-pqcscan-user-form"
	managedUserSessionCookieName = "__Host-pqcscan-user-session"
	managedUserCSRFCookieName    = "__Host-pqcscan-user-csrf"
)

var productionManagedUserForm = template.Must(template.New("production-managed-user-form").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}} | PQCScan</title></head>
<body><main><h1>{{.Title}}</h1><p>Managed-local organization access.</p><form method="post" action="{{.Action}}" autocomplete="on">
<input type="hidden" name="form_token" value="{{.FormToken}}">
{{if .Login}}<label>Username <input name="username" required minlength="3" maxlength="64" autocomplete="username"></label>
<label>Password <input type="password" name="password" required minlength="15" maxlength="1024" autocomplete="current-password"></label>{{end}}
{{if .Activation}}<label>Invitation ID <input name="invitation_id" required maxlength="128" autocomplete="off"></label>
<label>Activation capability <input type="password" name="activation_token" required maxlength="128" autocomplete="one-time-code"></label>
<label>New password <input type="password" name="new_password" required minlength="15" maxlength="1024" autocomplete="new-password"></label>
<label>Confirm new password <input type="password" name="confirm_password" required minlength="15" maxlength="1024" autocomplete="new-password"></label>{{end}}
<button type="submit">{{.Submit}}</button></form>
{{if .Login}}<p><a href="/auth/local-managed/activate">Activate a provisioned account</a></p>{{else}}<p><a href="/auth/local-managed/login">Return to sign in</a></p>{{end}}
</main></body></html>`))

type ProductionManagedUserHandlerConfig struct {
	SchemaVersion     string
	PublicOrigin      string
	OrganizationID    string
	Binding           identityprofile.PlaneBinding
	FormTTL           time.Duration
	MaximumConcurrent int
	SessionPolicy     webaccess.SessionPolicy
	ReturnRoute       string
}

type ProductionManagedUserIdentityProvider interface {
	Descriptor() webaccess.AdapterDescriptor
	Authenticate(context.Context, localmanaged.AuthenticationRequest) (localmanaged.AuthenticationResult, error)
	ResolveSession(context.Context, string, string) (webaccess.GovernedPrincipal, error)
	ValidateSession(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error
}

type ProductionManagedUserActivator interface {
	Descriptor() webaccess.AdapterDescriptor
	Activate(context.Context, manageduser.ActivationRequest) (manageduser.ActivationResult, error)
}

type ProductionManagedUserHandlerDependencies struct {
	Forms     manageduserform.Store
	Provider  ProductionManagedUserIdentityProvider
	Activator ProductionManagedUserActivator
	Sessions  webaccess.SessionStore
	Locator   webaccess.SessionLocator
	Now       func() time.Time
}

type ProductionManagedUserHandler struct {
	config       ProductionManagedUserHandlerConfig
	forms        manageduserform.Store
	provider     ProductionManagedUserIdentityProvider
	activator    ProductionManagedUserActivator
	sessions     webaccess.SessionStore
	locator      webaccess.SessionLocator
	now          func() time.Time
	slots        chan struct{}
	loginPath    string
	activatePath string
}

func NewProductionManagedUserHandler(config ProductionManagedUserHandlerConfig,
	dependencies ProductionManagedUserHandlerDependencies) (*ProductionManagedUserHandler, error) {
	origin, err := url.Parse(config.PublicOrigin)
	routes, routeErr := ProductionLocalRoutes(config.Binding)
	if err != nil || routeErr != nil || config.SchemaVersion != ProductionManagedUserHandlerSchemaVersion ||
		origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Path != "" ||
		origin.RawQuery != "" || origin.Fragment != "" || origin.Host != strings.ToLower(origin.Host) ||
		webaccess.ValidateOrganizationID(config.OrganizationID) != nil || config.Binding.Plane != identityprofile.PlaneUser ||
		len(routes) != 4 || config.FormTTL < time.Minute || config.FormTTL > manageduserform.MaximumTTL ||
		config.MaximumConcurrent < 1 || config.MaximumConcurrent > localmanaged.MaximumConcurrentVerifications ||
		webaccess.ValidateSessionPolicy(config.SessionPolicy) != nil || !validReturnRoute(config.ReturnRoute) ||
		dependencies.Forms == nil || dependencies.Provider == nil || dependencies.Activator == nil ||
		dependencies.Sessions == nil || dependencies.Locator == nil || dependencies.Now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	for _, descriptor := range []webaccess.AdapterDescriptor{dependencies.Forms.Descriptor(), dependencies.Provider.Descriptor(), dependencies.Activator.Descriptor()} {
		if webaccess.ValidateAdapterDescriptor(descriptor) != nil || descriptor.Class != webaccess.ClassProduction {
			return nil, webaccess.ErrInvalidContract
		}
	}
	if dependencies.Provider.Descriptor().Name != localmanaged.AdapterName || dependencies.Activator.Descriptor().Name != localmanaged.AdapterName {
		return nil, webaccess.ErrInvalidContract
	}
	var loginPath, activatePath string
	for _, route := range routes {
		switch route.ID {
		case RouteManagedLogin:
			loginPath = route.Path
		case RouteManagedUserActivate:
			activatePath = route.Path
		}
	}
	if loginPath == "" || activatePath == "" {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProductionManagedUserHandler{config: config, forms: dependencies.Forms, provider: dependencies.Provider,
		activator: dependencies.Activator, sessions: dependencies.Sessions, locator: dependencies.Locator,
		now: dependencies.Now, slots: make(chan struct{}, config.MaximumConcurrent), loginPath: loginPath,
		activatePath: activatePath}, nil
}

func (handler *ProductionManagedUserHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setSecurityHeaders(writer.Header())
	if handler == nil || len(request.URL.Path) > 128 || len(request.URL.RawQuery) > 8192 || handler.verifyPublicRequest(request) != nil {
		writeError(writer, http.StatusForbidden, "forbidden")
		return
	}
	switch request.URL.Path {
	case handler.loginPath:
		handler.credentialRoute(writer, request, manageduserform.KindLogin)
	case handler.activatePath:
		handler.credentialRoute(writer, request, manageduserform.KindActivation)
	case ProductionManagedUserSessionPath:
		handler.session(writer, request)
	case ProductionManagedUserLogoutPath:
		handler.logout(writer, request)
	default:
		writeError(writer, http.StatusNotFound, "not_found")
	}
}

func (handler *ProductionManagedUserHandler) credentialRoute(writer http.ResponseWriter, request *http.Request,
	kind manageduserform.Kind) {
	switch request.Method {
	case http.MethodGet:
		handler.issueForm(writer, request, kind)
	case http.MethodPost:
		select {
		case handler.slots <- struct{}{}:
			defer func() { <-handler.slots }()
		default:
			writer.Header().Set("Retry-After", "1")
			writeError(writer, http.StatusTooManyRequests, "authentication_unavailable")
			return
		}
		if kind == manageduserform.KindLogin {
			handler.consumeLogin(writer, request)
		} else {
			handler.consumeActivation(writer, request)
		}
	default:
		writeError(writer, http.StatusBadRequest, "invalid_request")
	}
}

func (handler *ProductionManagedUserHandler) issueForm(writer http.ResponseWriter, request *http.Request,
	kind manageduserform.Kind) {
	if request.ContentLength > 0 || request.URL.RawQuery != "" {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	formValue, formDigest, formErr := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	bindingValue, bindingDigest, bindingErr := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	if formErr != nil || bindingErr != nil {
		writeError(writer, http.StatusServiceUnavailable, "authentication_unavailable")
		return
	}
	now := handler.canonicalNow()
	prefix := "user-login-"
	if kind == manageduserform.KindActivation {
		prefix = "user-activate-"
	}
	intent := manageduserform.Intent{SchemaVersion: manageduserform.SchemaVersion,
		RequestID: prefix + formDigest.Value[:32], OrganizationID: handler.config.OrganizationID, Kind: kind,
		RequestedAt: now, ExpiresAt: now.Add(handler.config.FormTTL)}
	if err := handler.forms.Put(request.Context(), manageduserform.Record{FormToken: formDigest,
		FormBinding: bindingDigest, Intent: intent}); err != nil {
		writeError(writer, http.StatusServiceUnavailable, "authentication_unavailable")
		return
	}
	handler.setUserCookie(writer, managedUserFormCookieName, bindingValue.Reveal(), intent.ExpiresAt, true)
	view := struct {
		Title, Action, FormToken, Submit string
		Login, Activation                bool
	}{Title: "Sign in", Action: handler.loginPath, FormToken: formValue.Reveal(), Submit: "Sign in", Login: true}
	if kind == manageduserform.KindActivation {
		view.Title, view.Action, view.Submit, view.Login, view.Activation = "Activate account", handler.activatePath, "Activate", false, true
	}
	writer.Header().Set("Referrer-Policy", "same-origin")
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_ = productionManagedUserForm.Execute(writer, view)
}

func (handler *ProductionManagedUserHandler) consumeLogin(writer http.ResponseWriter, request *http.Request) {
	values, intent, ok := handler.consumeForm(writer, request, manageduserform.KindLogin,
		[]string{"form_token", "password", "username"})
	if !ok {
		return
	}
	passwordBytes := []byte(values.Get("password"))
	password, err := localmanaged.NewPassword(passwordBytes)
	zeroBytes(passwordBytes)
	values.Set("password", "")
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	defer password.Destroy()
	source, err := managedUserLoginSource(request.RemoteAddr)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	result, err := handler.provider.Authenticate(request.Context(), localmanaged.AuthenticationRequest{
		SchemaVersion: localmanaged.SchemaVersion, OrganizationID: handler.config.OrganizationID,
		Username: values.Get("username"), Password: password, SourceDigest: source, RequestedAt: handler.canonicalNow()})
	if err != nil || handler.establishSession(writer, request, result, intent.RequestID) != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
	}
}

func (handler *ProductionManagedUserHandler) consumeActivation(writer http.ResponseWriter, request *http.Request) {
	values, intent, ok := handler.consumeForm(writer, request, manageduserform.KindActivation,
		[]string{"activation_token", "confirm_password", "form_token", "invitation_id", "new_password"})
	if !ok {
		return
	}
	newBytes, confirmBytes := []byte(values.Get("new_password")), []byte(values.Get("confirm_password"))
	newPassword, newErr := localmanaged.NewPassword(newBytes)
	confirmPassword, confirmErr := localmanaged.NewPassword(confirmBytes)
	zeroBytes(newBytes)
	zeroBytes(confirmBytes)
	capability, capabilityErr := webaccess.ParseOpaqueValue(values.Get("activation_token"))
	values.Set("new_password", "")
	values.Set("confirm_password", "")
	values.Set("activation_token", "")
	confirmed := localmanaged.PasswordsEqual(newPassword, confirmPassword)
	if !confirmed || newErr != nil || confirmErr != nil || capabilityErr != nil {
		if newPassword != nil {
			newPassword.Destroy()
		}
		if confirmPassword != nil {
			confirmPassword.Destroy()
		}
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	defer newPassword.Destroy()
	defer confirmPassword.Destroy()
	now := handler.canonicalNow()
	activated, err := handler.activator.Activate(request.Context(), manageduser.ActivationRequest{
		SchemaVersion: manageduser.SchemaVersion, RequestID: intent.RequestID,
		OrganizationID: handler.config.OrganizationID, InvitationID: values.Get("invitation_id"),
		Capability: capability, NewPassword: newPassword, RequestedAt: now})
	if err != nil || activated.Replayed || localmanaged.ValidatePrincipal(activated.Principal) != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	result, err := localmanaged.AuthenticationResultForPrincipal(activated.Principal, now)
	if err != nil || handler.establishSession(writer, request, result, intent.RequestID) != nil {
		writeError(writer, http.StatusServiceUnavailable, "session_unavailable")
	}
}

func (handler *ProductionManagedUserHandler) consumeForm(writer http.ResponseWriter, request *http.Request,
	kind manageduserform.Kind, fields []string) (url.Values, manageduserform.Intent, bool) {
	defer clearCookie(writer, managedUserFormCookieName, true, http.SameSiteStrictMode)
	if request.URL.RawQuery != "" || request.ContentLength <= 0 || request.ContentLength > maximumLocalFormBytes ||
		request.Header.Get("Origin") != handler.config.PublicOrigin ||
		(request.Header.Get("Sec-Fetch-Site") != "" && request.Header.Get("Sec-Fetch-Site") != "same-origin") {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, manageduserform.Intent{}, false
	}
	mediaType, parameters, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" || len(parameters) != 0 {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, manageduserform.Intent{}, false
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, maximumLocalFormBytes+1))
	if err != nil || len(body) == 0 || len(body) > maximumLocalFormBytes {
		zeroBytes(body)
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, manageduserform.Intent{}, false
	}
	values, err := url.ParseQuery(string(body))
	zeroBytes(body)
	if err != nil || !exactForm(values, fields) {
		clearFormValues(values)
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, manageduserform.Intent{}, false
	}
	form, formErr := webaccess.ParseOpaqueValue(values.Get("form_token"))
	bindingCookie, cookieErr := exactCookie(request, managedUserFormCookieName)
	binding, bindingErr := webaccess.ParseOpaqueValue(valueOrEmpty(bindingCookie))
	values.Set("form_token", "")
	if formErr != nil || cookieErr != nil || bindingErr != nil {
		clearFormValues(values)
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, manageduserform.Intent{}, false
	}
	intent, err := handler.forms.Consume(request.Context(), form, binding, kind, handler.canonicalNow())
	if err != nil || intent.OrganizationID != handler.config.OrganizationID || intent.Kind != kind {
		clearFormValues(values)
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, manageduserform.Intent{}, false
	}
	return values, intent, true
}

func (handler *ProductionManagedUserHandler) establishSession(writer http.ResponseWriter, request *http.Request,
	result localmanaged.AuthenticationResult, requestID string) error {
	if result.ProviderID != localmanaged.AdapterName || result.Principal.OrganizationID != handler.config.OrganizationID ||
		result.Strength != webaccess.StrengthAAL1 || manageduser.ValidateOrdinaryRoles(result.Principal.Roles) != nil ||
		result.CustodyReference.Adapter != localmanaged.AdapterName ||
		!strings.HasPrefix(result.CustodyReference.Value, "production-local-account:") {
		return webaccess.ErrUnauthenticated
	}
	session, sessionDigest, sessionErr := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, csrfDigest, csrfErr := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	if sessionErr != nil || csrfErr != nil {
		return webaccess.ErrUnavailable
	}
	now := handler.canonicalNow()
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionDigest, CSRF: csrfDigest,
		OrganizationID: result.Principal.OrganizationID, Subject: result.Principal.Subject, ProviderID: result.ProviderID,
		Roles: append([]webaccess.Role(nil), result.Principal.Roles...), Strength: result.Strength,
		State: webaccess.SessionActive, CustodyReference: result.CustodyReference, AuthenticatedAt: result.AuthenticatedAt,
		IssuedAt: now, LastSeenAt: now, IdleExpiresAt: now.Add(handler.config.SessionPolicy.IdleTTL),
		AbsoluteExpiresAt: now.Add(handler.config.SessionPolicy.AbsoluteTTL),
		RevocationVersion: result.Principal.RevocationVersion, Version: 1}
	if webaccess.ValidateSessionRecord(record, handler.config.SessionPolicy) != nil ||
		handler.sessions.Create(request.Context(), webaccess.CreateRequest{RequestID: "session-" + requestID, Record: record},
			handler.config.SessionPolicy) != nil {
		return webaccess.ErrUnavailable
	}
	handler.setUserCookie(writer, managedUserSessionCookieName, session.Reveal(), record.AbsoluteExpiresAt, true)
	handler.setUserCookie(writer, managedUserCSRFCookieName, csrf.Reveal(), record.AbsoluteExpiresAt, false)
	http.Redirect(writer, request, handler.config.ReturnRoute, http.StatusSeeOther)
	return nil
}

func (handler *ProductionManagedUserHandler) session(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet || request.ContentLength > 0 || request.URL.RawQuery != "" {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	record, principal, err := handler.authenticate(request)
	if err != nil {
		handler.clearUserCookies(writer)
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(writer).Encode(map[string]any{"authenticated": true,
		"organization_id": principal.OrganizationID, "subject": principal.Subject,
		"roles": principal.Roles, "strength": record.Strength, "expires_at": record.AbsoluteExpiresAt})
}

func (handler *ProductionManagedUserHandler) logout(writer http.ResponseWriter, request *http.Request) {
	defer handler.clearUserCookies(writer)
	if request.Method != http.MethodPost || request.ContentLength > 0 || request.URL.RawQuery != "" ||
		request.Header.Get("Origin") != handler.config.PublicOrigin ||
		(request.Header.Get("Sec-Fetch-Site") != "" && request.Header.Get("Sec-Fetch-Site") != "same-origin") {
		writeError(writer, http.StatusForbidden, "csrf_failed")
		return
	}
	record, _, err := handler.authenticate(request)
	csrfCookie, cookieErr := exactCookie(request, managedUserCSRFCookieName)
	csrfHeader, headerErr := webaccess.ParseOpaqueValue(request.Header.Get("X-PQCScan-CSRF"))
	csrfCookieValue, valueErr := webaccess.ParseOpaqueValue(valueOrEmpty(csrfCookie))
	if err != nil || cookieErr != nil || headerErr != nil || valueErr != nil ||
		!webaccess.MatchCorrelation(csrfHeader, record.CSRF) || !webaccess.MatchCorrelation(csrfCookieValue, record.CSRF) {
		writeError(writer, http.StatusForbidden, "csrf_failed")
		return
	}
	requestID := "user-logout-" + record.Key.Value[:32]
	_, err = handler.sessions.Revoke(request.Context(), record.OrganizationID, record.Key, webaccess.RevocationRequest{
		RequestID: requestID, ExpectedVersion: record.Version, Reason: webaccess.RevocationUserLogout,
		RequestedAt: handler.canonicalNow()}, handler.config.SessionPolicy)
	if err != nil {
		writeError(writer, http.StatusServiceUnavailable, "logout_unavailable")
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (handler *ProductionManagedUserHandler) authenticate(request *http.Request) (webaccess.SessionRecord,
	webaccess.GovernedPrincipal, error) {
	cookie, err := exactCookie(request, managedUserSessionCookieName)
	if err != nil {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	value, err := webaccess.ParseOpaqueValue(cookie.Value)
	if err != nil {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	digest, _ := webaccess.DigestOpaque(value, webaccess.PurposeSession)
	organizationID, err := handler.locator.Locate(request.Context(), digest)
	if err != nil || organizationID != handler.config.OrganizationID {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	record, err := handler.sessions.Load(request.Context(), organizationID, digest)
	if err != nil || record.ProviderID != localmanaged.AdapterName || record.OrganizationID != handler.config.OrganizationID ||
		manageduser.ValidateOrdinaryRoles(record.Roles) != nil || record.CustodyReference.Adapter != localmanaged.AdapterName ||
		!strings.HasPrefix(record.CustodyReference.Value, "production-local-account:") {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	principal, err := handler.provider.ResolveSession(request.Context(), organizationID, record.Subject)
	if err != nil || webaccess.ValidateGovernedPrincipal(principal) != nil || principal.OrganizationID != organizationID ||
		principal.Subject != record.Subject || principal.RevocationVersion != record.RevocationVersion ||
		manageduser.ValidateOrdinaryRoles(principal.Roles) != nil || !rolesEqual(principal.Roles, record.Roles) ||
		webaccess.ValidateSessionForUse(record, handler.config.SessionPolicy, handler.canonicalNow(), principal.RevocationVersion) != nil {
		handler.closeInvalidUserSession(request.Context(), record, webaccess.RevocationRoleChanged)
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	authority := webaccess.CustodyAuthority{OrganizationID: organizationID, SessionKey: record.Key, ProviderID: record.ProviderID}
	if handler.provider.ValidateSession(request.Context(), authority, record.CustodyReference) != nil {
		handler.closeInvalidUserSession(request.Context(), record, webaccess.RevocationSecurity)
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return record, principal, nil
}

func (handler *ProductionManagedUserHandler) verifyPublicRequest(request *http.Request) error {
	origin, _ := url.Parse(handler.config.PublicOrigin)
	if request.TLS == nil || strings.ToLower(request.Host) != origin.Host || request.Header.Get("Forwarded") != "" ||
		request.Header.Get("X-Forwarded-For") != "" || request.Header.Get("X-Forwarded-Host") != "" ||
		request.Header.Get("X-Forwarded-Proto") != "" {
		return webaccess.ErrForbidden
	}
	for _, header := range []string{"X-Organization-ID", "X-User-ID", "X-Roles", "X-PQCScan-Identity"} {
		if request.Header.Get(header) != "" {
			return webaccess.ErrForbidden
		}
	}
	return nil
}

func (handler *ProductionManagedUserHandler) canonicalNow() time.Time {
	return handler.now().UTC().Truncate(time.Microsecond)
}

func (handler *ProductionManagedUserHandler) clearUserCookies(writer http.ResponseWriter) {
	clearCookie(writer, managedUserSessionCookieName, true, http.SameSiteStrictMode)
	clearCookie(writer, managedUserCSRFCookieName, false, http.SameSiteStrictMode)
}

func (handler *ProductionManagedUserHandler) setUserCookie(writer http.ResponseWriter, name, value string,
	expires time.Time, httpOnly bool) {
	maxAge := int(expires.Sub(handler.canonicalNow()).Seconds())
	http.SetCookie(writer, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: httpOnly,
		SameSite: http.SameSiteStrictMode, Expires: expires, MaxAge: maxAge})
}

func (handler *ProductionManagedUserHandler) closeInvalidUserSession(ctx context.Context, record webaccess.SessionRecord,
	reason webaccess.RevocationReason) {
	if record.State != webaccess.SessionActive || record.Version == 0 {
		return
	}
	_, _ = handler.sessions.Revoke(context.WithoutCancel(ctx), record.OrganizationID, record.Key,
		webaccess.RevocationRequest{RequestID: "user-authority-" + record.Key.Value[:32],
			ExpectedVersion: record.Version, Reason: reason, RequestedAt: handler.canonicalNow()}, handler.config.SessionPolicy)
}

func managedUserLoginSource(remoteAddress string) (string, error) {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err != nil {
		return "", webaccess.ErrUnauthenticated
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return "", webaccess.ErrUnauthenticated
	}
	return localmanaged.DigestLoginSource(address)
}

func clearFormValues(values url.Values) {
	for key := range values {
		values.Set(key, "")
	}
}

func NewPublicProductionManagedUserMux(routes []ProductionLocalRoute,
	handler *ProductionManagedUserHandler) (http.Handler, error) {
	if handler == nil || len(routes) != 4 || ValidateProductionLocalRoutes(routes) != nil ||
		routes[0].Plane != identityprofile.PlaneUser {
		return nil, webaccess.ErrInvalidContract
	}
	if routes[0].Path != handler.activatePath || routes[1].Path != handler.loginPath {
		return nil, webaccess.ErrInvalidContract
	}
	mux := http.NewServeMux()
	mux.Handle(handler.activatePath, handler)
	mux.Handle(handler.loginPath, handler)
	mux.Handle(ProductionManagedUserSessionPath, handler)
	mux.Handle(ProductionManagedUserLogoutPath, handler)
	return mux, nil
}

var (
	_ ProductionManagedUserIdentityProvider = (*localmanaged.Provider)(nil)
	_ ProductionManagedUserActivator        = (*manageduser.Service)(nil)
)
