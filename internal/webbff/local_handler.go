package webbff

import (
	"html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

var localCredentialForm = template.Must(template.New("local-credential-form").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}} | PQCScan</title></head>
<body><main><h1>{{.Title}}</h1><p>Evaluation environments only.</p><form method="post" action="{{.Action}}" autocomplete="on">
<input type="hidden" name="form_token" value="{{.FormToken}}">
<label>Username <input name="username" required minlength="3" maxlength="64" autocomplete="username"></label>
{{if .Activation}}<label>Activation credential <input type="password" name="activation_token" required maxlength="128" autocomplete="one-time-code"></label>{{end}}
<label>Password <input type="password" name="password" required minlength="15" maxlength="1024" autocomplete="{{if .Activation}}new-password{{else}}current-password{{end}}"></label>
<button type="submit">{{.Submit}}</button></form>
{{if not .Activation}}<p><a href="` + LocalActivationPath + `">Activate a provisioned account</a></p>{{end}}
</main></body></html>`))

type localFormView struct {
	Title      string
	Action     string
	Submit     string
	FormToken  string
	Activation bool
}

func (handler *Handler) localLogin(writer http.ResponseWriter, request *http.Request) {
	switch request.Method {
	case http.MethodGet:
		handler.issueLocalForm(writer, request, webaccess.LocalFormLogin)
	case http.MethodPost:
		if !handler.acquireLocalSlot() {
			writer.Header().Set("Retry-After", "1")
			writeError(writer, http.StatusTooManyRequests, "authentication_unavailable")
			return
		}
		defer handler.releaseLocalSlot()
		handler.consumeLocalLogin(writer, request)
	default:
		writeError(writer, http.StatusBadRequest, "invalid_request")
	}
}

func (handler *Handler) localActivation(writer http.ResponseWriter, request *http.Request) {
	switch request.Method {
	case http.MethodGet:
		handler.issueLocalForm(writer, request, webaccess.LocalFormActivation)
	case http.MethodPost:
		if !handler.acquireLocalSlot() {
			writer.Header().Set("Retry-After", "1")
			writeError(writer, http.StatusTooManyRequests, "authentication_unavailable")
			return
		}
		defer handler.releaseLocalSlot()
		handler.consumeLocalActivation(writer, request)
	default:
		writeError(writer, http.StatusBadRequest, "invalid_request")
	}
}

func (handler *Handler) issueLocalForm(writer http.ResponseWriter, request *http.Request, kind webaccess.LocalFormKind) {
	query := request.URL.Query()
	if request.ContentLength > 0 || (len(query) != 0 && !exactQuery(query, []string{"return_route"})) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	returnRoute := query.Get("return_route")
	if returnRoute == "" {
		returnRoute = handler.config.DefaultReturnRoute
	}
	if _, exists := handler.config.ReturnRoutes[returnRoute]; !exists {
		writeError(writer, http.StatusBadRequest, "invalid_return_route")
		return
	}
	formValue, formDigest, formErr := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	bindingValue, bindingDigest, bindingErr := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	if formErr != nil || bindingErr != nil {
		writeError(writer, http.StatusServiceUnavailable, "authentication_unavailable")
		return
	}
	now := handler.canonicalNow()
	intent := webaccess.LocalFormIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: localpassword.AdapterName,
		RequestID: "local-form-" + formDigest.Value[:32], Kind: kind, ReturnRouteID: returnRoute,
		FormToken: formDigest, LoginBinding: bindingDigest, RequestedAt: now, ExpiresAt: now.Add(handler.config.LocalFormTTL)}
	if err := handler.localForms.Put(request.Context(), intent); err != nil {
		writeError(writer, http.StatusServiceUnavailable, "authentication_unavailable")
		return
	}
	setCookie(writer, localFormCookieName, bindingValue.Reveal(), intent.ExpiresAt, true, http.SameSiteStrictMode)
	view := localFormView{Title: "Sign in", Action: LoginPath, Submit: "Sign in", FormToken: formValue.Reveal()}
	if kind == webaccess.LocalFormActivation {
		view = localFormView{Title: "Activate account", Action: LocalActivationPath, Submit: "Activate", FormToken: formValue.Reveal(), Activation: true}
	}
	// Fetch serializes the Origin header for a non-CORS form navigation using
	// the response referrer policy. The global no-referrer policy therefore
	// produces Origin: null in real browsers. same-origin retains no cross-site
	// referrer while preserving the exact Origin required by this POST boundary.
	writer.Header().Set("Referrer-Policy", "same-origin")
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_ = localCredentialForm.Execute(writer, view)
}

func (handler *Handler) consumeLocalLogin(writer http.ResponseWriter, request *http.Request) {
	values, intent, ok := handler.consumeLocalForm(writer, request, webaccess.LocalFormLogin,
		[]string{"form_token", "password", "username"})
	if !ok {
		return
	}
	passwordBytes := []byte(values.Get("password"))
	password, err := localpassword.NewPassword(passwordBytes)
	zeroBytes(passwordBytes)
	values.Set("password", "")
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	defer password.Destroy()
	source, err := localLoginSource(request.RemoteAddr)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	result, err := handler.localProvider.Authenticate(request.Context(), localpassword.AuthenticationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: handler.config.LocalOrganizationID, Username: values.Get("username"), Password: password,
		SourceDigest: source, RequestedAt: handler.canonicalNow()})
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	handler.establishLocalSession(writer, request, result, intent.ReturnRouteID)
}

func (handler *Handler) consumeLocalActivation(writer http.ResponseWriter, request *http.Request) {
	values, intent, ok := handler.consumeLocalForm(writer, request, webaccess.LocalFormActivation,
		[]string{"activation_token", "form_token", "password", "username"})
	if !ok {
		return
	}
	passwordBytes := []byte(values.Get("password"))
	password, passwordErr := localpassword.NewPassword(passwordBytes)
	zeroBytes(passwordBytes)
	activation, activationErr := webaccess.ParseOpaqueValue(values.Get("activation_token"))
	values.Set("password", "")
	values.Set("activation_token", "")
	if passwordErr != nil || activationErr != nil {
		if password != nil {
			password.Destroy()
		}
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	defer password.Destroy()
	result, err := handler.localProvider.Activate(request.Context(), localpassword.ActivationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: handler.config.LocalOrganizationID, Username: values.Get("username"), Activation: activation,
		NewPassword: password, RequestedAt: handler.canonicalNow()})
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	handler.establishLocalSession(writer, request, result, intent.ReturnRouteID)
}

func (handler *Handler) consumeLocalForm(writer http.ResponseWriter, request *http.Request, kind webaccess.LocalFormKind, fields []string) (url.Values, webaccess.LocalFormIntent, bool) {
	defer clearCookie(writer, localFormCookieName, true, http.SameSiteStrictMode)
	if request.URL.RawQuery != "" || request.ContentLength > maximumLocalFormBytes || request.Header.Get("Origin") != handler.config.PublicOrigin ||
		(request.Header.Get("Sec-Fetch-Site") != "" && request.Header.Get("Sec-Fetch-Site") != "same-origin") {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, webaccess.LocalFormIntent{}, false
	}
	mediaType, parameters, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" || len(parameters) != 0 {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, webaccess.LocalFormIntent{}, false
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, maximumLocalFormBytes+1))
	if err != nil || len(body) == 0 || len(body) > maximumLocalFormBytes {
		zeroBytes(body)
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, webaccess.LocalFormIntent{}, false
	}
	values, err := url.ParseQuery(string(body))
	zeroBytes(body)
	if err != nil || !exactForm(values, fields) {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, webaccess.LocalFormIntent{}, false
	}
	formToken, tokenErr := webaccess.ParseOpaqueValue(values.Get("form_token"))
	bindingCookie, cookieErr := exactCookie(request, localFormCookieName)
	binding, bindingErr := webaccess.ParseOpaqueValue(valueOrEmpty(bindingCookie))
	if tokenErr != nil || cookieErr != nil || bindingErr != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, webaccess.LocalFormIntent{}, false
	}
	intent, err := handler.localForms.Consume(request.Context(), formToken, binding, kind, handler.canonicalNow())
	if err != nil || intent.ProviderID != localpassword.AdapterName {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, webaccess.LocalFormIntent{}, false
	}
	return values, intent, true
}

func (handler *Handler) establishLocalSession(writer http.ResponseWriter, request *http.Request, result localpassword.AuthenticationResult, returnRoute string) {
	if localpassword.ValidateAuthenticationResult(result) != nil || result.Principal.OrganizationID != handler.config.LocalOrganizationID {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	sessionValue, sessionDigest, sessionErr := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrfValue, csrfDigest, csrfErr := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	if sessionErr != nil || csrfErr != nil {
		writeError(writer, http.StatusServiceUnavailable, "session_unavailable")
		return
	}
	now := handler.canonicalNow()
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionDigest, CSRF: csrfDigest,
		OrganizationID: result.Principal.OrganizationID, Subject: result.Principal.Subject, ProviderID: result.ProviderID,
		Roles: append([]webaccess.Role(nil), result.Principal.Roles...), Strength: result.Strength, State: webaccess.SessionActive,
		CustodyReference: result.CustodyReference, AuthenticatedAt: result.AuthenticatedAt, IssuedAt: now, LastSeenAt: now,
		IdleExpiresAt: now.Add(handler.config.SessionPolicy.IdleTTL), AbsoluteExpiresAt: now.Add(handler.config.SessionPolicy.AbsoluteTTL),
		RevocationVersion: result.Principal.RevocationVersion, Version: 1}
	create := webaccess.CreateRequest{RequestID: "create-" + sessionDigest.Value[:32], Record: record}
	if handler.sessions.Create(request.Context(), create, handler.config.SessionPolicy) != nil {
		writeError(writer, http.StatusServiceUnavailable, "session_unavailable")
		return
	}
	setCookie(writer, sessionCookieName, sessionValue.Reveal(), record.AbsoluteExpiresAt, true, http.SameSiteStrictMode)
	setCookie(writer, csrfCookieName, csrfValue.Reveal(), record.AbsoluteExpiresAt, false, http.SameSiteStrictMode)
	http.Redirect(writer, request, handler.config.ReturnRoutes[returnRoute], http.StatusSeeOther)
}

func (handler *Handler) acquireLocalSlot() bool {
	select {
	case handler.localSlots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (handler *Handler) releaseLocalSlot() { <-handler.localSlots }

func localLoginSource(remoteAddress string) (string, error) {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err != nil {
		return "", webaccess.ErrUnauthenticated
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return "", webaccess.ErrUnauthenticated
	}
	return localpassword.DigestLoginSource(address)
}

func exactForm(values url.Values, allowed []string) bool {
	if len(values) != len(allowed) {
		return false
	}
	want := append([]string(nil), allowed...)
	sort.Strings(want)
	keys := make([]string, 0, len(values))
	for key, entries := range values {
		if len(entries) != 1 || entries[0] == "" || strings.ContainsAny(key, "\x00\r\n") {
			return false
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return strings.Join(keys, "\x00") == strings.Join(want, "\x00")
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
