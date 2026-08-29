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
{{if .Username}}<label>Username <input name="username" required minlength="3" maxlength="64" autocomplete="username"></label>{{end}}
{{if .Activation}}<label>Activation credential <input type="password" name="activation_token" required maxlength="128" autocomplete="one-time-code"></label>{{end}}
{{if .Recovery}}<label>Recovery credential <input type="password" name="recovery_token" required maxlength="128" autocomplete="one-time-code"></label>{{end}}
{{if .CurrentPassword}}<label>Current password <input type="password" name="current_password" required minlength="15" maxlength="1024" autocomplete="current-password"></label>{{end}}
{{if .Password}}<label>Password <input type="password" name="password" required minlength="15" maxlength="1024" autocomplete="{{if .Activation}}new-password{{else}}current-password{{end}}"></label>{{end}}
{{if .NewPassword}}<label>New password <input type="password" name="new_password" required minlength="15" maxlength="1024" autocomplete="new-password"></label>
<label>Confirm new password <input type="password" name="confirm_password" required minlength="15" maxlength="1024" autocomplete="new-password"></label>{{end}}
<button type="submit">{{.Submit}}</button></form>
{{if .Login}}<p><a href="` + LocalActivationPath + `">Activate a provisioned account</a></p><p><a href="` + LocalRecoveryPath + `">Complete operator recovery</a></p>{{end}}
</main></body></html>`))

type localFormView struct {
	Title           string
	Action          string
	Submit          string
	FormToken       string
	Login           bool
	Username        bool
	Password        bool
	Activation      bool
	Recovery        bool
	CurrentPassword bool
	NewPassword     bool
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

func (handler *Handler) localPasswordChange(writer http.ResponseWriter, request *http.Request) {
	switch request.Method {
	case http.MethodGet:
		handler.issueLocalPasswordChangeForm(writer, request)
	case http.MethodPost:
		if !handler.acquireLocalSlot() {
			writer.Header().Set("Retry-After", "1")
			writeError(writer, http.StatusTooManyRequests, "authentication_unavailable")
			return
		}
		defer handler.releaseLocalSlot()
		handler.consumeLocalPasswordChange(writer, request)
	default:
		writeError(writer, http.StatusBadRequest, "invalid_request")
	}
}

func (handler *Handler) localRecovery(writer http.ResponseWriter, request *http.Request) {
	switch request.Method {
	case http.MethodGet:
		handler.issueLocalForm(writer, request, webaccess.LocalFormRecovery)
	case http.MethodPost:
		if !handler.acquireLocalSlot() {
			writer.Header().Set("Retry-After", "1")
			writeError(writer, http.StatusTooManyRequests, "authentication_unavailable")
			return
		}
		defer handler.releaseLocalSlot()
		handler.consumeLocalRecovery(writer, request)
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
	view := localFormView{Title: "Sign in", Action: LoginPath, Submit: "Sign in", FormToken: formValue.Reveal(), Login: true, Username: true, Password: true}
	switch kind {
	case webaccess.LocalFormActivation:
		view = localFormView{Title: "Activate account", Action: LocalActivationPath, Submit: "Activate", FormToken: formValue.Reveal(), Username: true, Activation: true, Password: true}
	case webaccess.LocalFormRecovery:
		view = localFormView{Title: "Complete account recovery", Action: LocalRecoveryPath, Submit: "Recover account", FormToken: formValue.Reveal(), Username: true, Recovery: true, NewPassword: true}
	case webaccess.LocalFormLogin:
	default:
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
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

func (handler *Handler) issueLocalPasswordChangeForm(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	if request.ContentLength > 0 || (len(query) != 0 && !exactQuery(query, []string{"return_route"})) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	record, principal, err := handler.authenticate(request)
	if err != nil || handler.validateSessionCSRF(request, record) != nil {
		clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	status, err := handler.localAccountStatus(request, record, principal)
	if err != nil {
		clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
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
	sessionKey := record.Key
	intent := webaccess.LocalFormIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: localpassword.AdapterName,
		RequestID: "local-form-" + formDigest.Value[:32], Kind: webaccess.LocalFormPasswordChange, ReturnRouteID: returnRoute,
		FormToken: formDigest, LoginBinding: bindingDigest, SessionKey: &sessionKey,
		ExpectedCredentialVersion: status.CredentialVersion, ExpectedLifecycleVersion: status.LifecycleVersion,
		RequestedAt: now, ExpiresAt: now.Add(handler.config.LocalFormTTL)}
	if err := handler.localForms.Put(request.Context(), intent); err != nil {
		writeError(writer, http.StatusServiceUnavailable, "authentication_unavailable")
		return
	}
	setCookie(writer, localFormCookieName, bindingValue.Reveal(), intent.ExpiresAt, true, http.SameSiteStrictMode)
	writer.Header().Set("Referrer-Policy", "same-origin")
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_ = localCredentialForm.Execute(writer, localFormView{Title: "Change password", Action: LocalPasswordPath,
		Submit: "Change password", FormToken: formValue.Reveal(), CurrentPassword: true, NewPassword: true})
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

func (handler *Handler) consumeLocalPasswordChange(writer http.ResponseWriter, request *http.Request) {
	record, principal, err := handler.authenticate(request)
	if err != nil || handler.validateSessionCSRF(request, record) != nil {
		clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	values, intent, ok := handler.consumeLocalForm(writer, request, webaccess.LocalFormPasswordChange,
		[]string{"confirm_password", "current_password", "form_token", "new_password"})
	if !ok {
		return
	}
	if intent.SessionKey == nil || *intent.SessionKey != record.Key {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	status, err := handler.localAccountStatus(request, record, principal)
	if err != nil || status.CredentialVersion != intent.ExpectedCredentialVersion || status.LifecycleVersion != intent.ExpectedLifecycleVersion {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	currentBytes := []byte(values.Get("current_password"))
	newBytes := []byte(values.Get("new_password"))
	confirmBytes := []byte(values.Get("confirm_password"))
	values.Set("current_password", "")
	values.Set("new_password", "")
	values.Set("confirm_password", "")
	currentPassword, currentErr := localpassword.NewPassword(currentBytes)
	newPassword, newErr := localpassword.NewPassword(newBytes)
	confirmPassword, confirmErr := localpassword.NewPassword(confirmBytes)
	zeroBytes(currentBytes)
	zeroBytes(newBytes)
	zeroBytes(confirmBytes)
	confirmed := localpassword.PasswordsEqual(newPassword, confirmPassword)
	if !confirmed || currentErr != nil || newErr != nil || confirmErr != nil {
		if currentPassword != nil {
			currentPassword.Destroy()
		}
		if newPassword != nil {
			newPassword.Destroy()
		}
		if confirmPassword != nil {
			confirmPassword.Destroy()
		}
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	defer currentPassword.Destroy()
	defer newPassword.Destroy()
	defer confirmPassword.Destroy()
	source, err := localLoginSource(request.RemoteAddr)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	result, err := handler.localProvider.ChangePassword(request.Context(), localpassword.PasswordChangeRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: status.OrganizationID, AccountID: status.AccountID, Username: status.Username,
		ApplicationSubject: status.ApplicationSubject, CurrentPassword: currentPassword, NewPassword: newPassword,
		SourceDigest: source, ExpectedCredentialVersion: status.CredentialVersion, ExpectedLifecycleVersion: status.LifecycleVersion,
		RequestedAt: handler.canonicalNow()})
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	if handler.rotateLocalSession(writer, request, record, result, intent.ReturnRouteID) != nil {
		clearSessionCookies(writer)
		writeError(writer, http.StatusServiceUnavailable, "session_unavailable")
	}
}

func (handler *Handler) consumeLocalRecovery(writer http.ResponseWriter, request *http.Request) {
	values, intent, ok := handler.consumeLocalForm(writer, request, webaccess.LocalFormRecovery,
		[]string{"confirm_password", "form_token", "new_password", "recovery_token", "username"})
	if !ok {
		return
	}
	newBytes := []byte(values.Get("new_password"))
	confirmBytes := []byte(values.Get("confirm_password"))
	recovery, recoveryErr := webaccess.ParseOpaqueValue(values.Get("recovery_token"))
	values.Set("new_password", "")
	values.Set("confirm_password", "")
	values.Set("recovery_token", "")
	newPassword, passwordErr := localpassword.NewPassword(newBytes)
	confirmPassword, confirmErr := localpassword.NewPassword(confirmBytes)
	zeroBytes(newBytes)
	zeroBytes(confirmBytes)
	confirmed := localpassword.PasswordsEqual(newPassword, confirmPassword)
	if !confirmed || recoveryErr != nil || passwordErr != nil || confirmErr != nil {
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
	result, err := handler.localProvider.CompleteRecovery(request.Context(), localpassword.RecoveryRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: handler.config.LocalOrganizationID, Username: values.Get("username"), Recovery: recovery,
		NewPassword: newPassword, RequestedAt: handler.canonicalNow()})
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

func (handler *Handler) localAccountStatus(request *http.Request, record webaccess.SessionRecord, principal webaccess.GovernedPrincipal) (localpassword.AccountStatus, error) {
	const prefix = "local-account:"
	if record.ProviderID != localpassword.AdapterName || record.CustodyReference.Adapter != localpassword.AdapterName ||
		!strings.HasPrefix(record.CustodyReference.Value, prefix) {
		return localpassword.AccountStatus{}, webaccess.ErrUnauthenticated
	}
	accountID := strings.TrimPrefix(record.CustodyReference.Value, prefix)
	if accountID == "" {
		return localpassword.AccountStatus{}, webaccess.ErrUnauthenticated
	}
	status, err := handler.localProvider.AccountStatus(request.Context(), record.OrganizationID, accountID)
	if err != nil || localpassword.ValidateAccountStatus(status) != nil || status.OrganizationID != record.OrganizationID ||
		status.ApplicationSubject != principal.Subject || status.State != localpassword.AccountActive ||
		status.CredentialVersion != record.CustodyReference.Version || status.RevocationVersion != principal.RevocationVersion {
		return localpassword.AccountStatus{}, webaccess.ErrUnauthenticated
	}
	return status, nil
}

func (handler *Handler) validateSessionCSRF(request *http.Request, record webaccess.SessionRecord) error {
	cookie, err := exactCookie(request, csrfCookieName)
	if err != nil {
		return webaccess.ErrUnauthenticated
	}
	value, err := webaccess.ParseOpaqueValue(cookie.Value)
	if err != nil || !webaccess.MatchCorrelation(value, record.CSRF) {
		return webaccess.ErrUnauthenticated
	}
	return nil
}

func (handler *Handler) rotateLocalSession(writer http.ResponseWriter, request *http.Request, current webaccess.SessionRecord,
	result localpassword.AuthenticationResult, returnRoute string) error {
	if localpassword.ValidateAuthenticationResult(result) != nil || result.Principal.OrganizationID != current.OrganizationID ||
		result.Principal.Subject != current.Subject || result.ProviderID != localpassword.AdapterName {
		return webaccess.ErrUnauthenticated
	}
	sessionValue, sessionDigest, sessionErr := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrfValue, csrfDigest, csrfErr := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	if sessionErr != nil || csrfErr != nil {
		return webaccess.ErrUnavailable
	}
	now := handler.canonicalNow()
	next := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionDigest, CSRF: csrfDigest,
		OrganizationID: result.Principal.OrganizationID, Subject: result.Principal.Subject, ProviderID: result.ProviderID,
		Roles: append([]webaccess.Role(nil), result.Principal.Roles...), Strength: result.Strength, State: webaccess.SessionActive,
		CustodyReference: result.CustodyReference, AuthenticatedAt: result.AuthenticatedAt, IssuedAt: now, LastSeenAt: now,
		IdleExpiresAt: now.Add(handler.config.SessionPolicy.IdleTTL), AbsoluteExpiresAt: now.Add(handler.config.SessionPolicy.AbsoluteTTL),
		RevocationVersion: result.Principal.RevocationVersion, Version: current.Version + 1}
	rotation := webaccess.RotationRequest{RequestID: "password-" + current.Key.Value[:32], ExpectedVersion: current.Version,
		RequestedAt: now, Next: next}
	if err := handler.sessions.Rotate(request.Context(), current.OrganizationID, current.Key, rotation, handler.config.SessionPolicy); err != nil {
		return err
	}
	setCookie(writer, sessionCookieName, sessionValue.Reveal(), next.AbsoluteExpiresAt, true, http.SameSiteStrictMode)
	setCookie(writer, csrfCookieName, csrfValue.Reveal(), next.AbsoluteExpiresAt, false, http.SameSiteStrictMode)
	http.Redirect(writer, request, handler.config.ReturnRoutes[returnRoute], http.StatusSeeOther)
	return nil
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
