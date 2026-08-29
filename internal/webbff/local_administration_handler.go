package webbff

import (
	"errors"
	"html/template"
	"net/http"

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

var localAdministratorsPage = template.Must(template.New("local-administrators").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Administrators | PQCScan</title></head><body><main><h1>Administrators</h1><p>Evaluation environments only. Every mutation requires current-password verification.</p><p><a href="` + LocalAdministratorAddPath + `">Add administrator</a></p><table><thead><tr><th>Account</th><th>Username</th><th>Subject</th><th>State</th><th>Version</th><th>Actions</th></tr></thead><tbody>{{range .}}<tr><td>{{.AccountID}}</td><td>{{.Username}}</td><td>{{.ApplicationSubject}}</td><td>{{.State}}</td><td>{{.LifecycleVersion}}</td><td>{{if eq .State "ACTIVE"}}<a href="` + LocalAdministratorDisablePath + `?account_id={{.AccountID}}">Disable</a> {{end}}{{if ne .State "PENDING_ACTIVATION"}}<a href="` + LocalAdministratorRemovePath + `?account_id={{.AccountID}}">Remove</a>{{end}}</td></tr>{{end}}</tbody></table></main></body></html>`))

var localAdministratorForm = template.Must(template.New("local-administrator-form").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}} | PQCScan</title></head><body><main><h1>{{.Title}}</h1><p>Evaluation environments only.</p><form method="post" action="{{.Action}}"><input type="hidden" name="form_token" value="{{.FormToken}}">{{if .Add}}<label>Account ID <input name="account_id" required maxlength="128"></label><label>Username <input name="username" required minlength="3" maxlength="64"></label><label>Application subject <input name="subject" required maxlength="256"></label>{{else}}<p>Target account: <strong>{{.TargetAccountID}}</strong></p><label>Type {{.Confirmation}} <input name="confirmation" required autocomplete="off"></label>{{end}}<label>Current password <input type="password" name="current_password" required minlength="15" maxlength="1024" autocomplete="current-password"></label><button type="submit">{{.Submit}}</button></form><p><a href="` + LocalAdministratorsPath + `">Cancel</a></p></main></body></html>`))

var localActivationHandoff = template.Must(template.New("local-activation-handoff").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Administrator added | PQCScan</title></head><body><main><h1>Administrator added</h1><p>This evaluation activation credential is shown once. Deliver it through an approved temporary channel and do not store it in tickets or chat.</p><label>Activation credential <input name="activation_credential" readonly value="{{.Activation}}" autocomplete="off"></label><p><a href="` + LocalAdministratorsPath + `">Return to administrators</a></p></main></body></html>`))

type localAdministratorFormView struct {
	Title, Action, Submit, FormToken, TargetAccountID, Confirmation string
	Add                                                             bool
}

func (handler *Handler) localAdministrators(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet || request.ContentLength > 0 || request.URL.RawQuery != "" {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	record, principal, err := handler.authenticate(request)
	if err != nil || handler.validateSessionCSRF(request, record) != nil {
		clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if !principalHasRole(principal, webaccess.RoleOrganizationAdministrator) {
		writeError(writer, http.StatusForbidden, "forbidden")
		return
	}
	values, err := handler.localProvider.ListAdministrators(request.Context(), record.OrganizationID, 100)
	if err != nil {
		writeError(writer, http.StatusServiceUnavailable, "administration_unavailable")
		return
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_ = localAdministratorsPage.Execute(writer, values)
}

func (handler *Handler) localAdministratorMutation(writer http.ResponseWriter, request *http.Request, action localpassword.AdministratorAction) {
	kind, ok := localAdministratorFormKind(action)
	if !ok {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	switch request.Method {
	case http.MethodGet:
		handler.issueLocalAdministratorForm(writer, request, action, kind)
	case http.MethodPost:
		if !handler.acquireLocalSlot() {
			writer.Header().Set("Retry-After", "1")
			writeError(writer, http.StatusTooManyRequests, "administration_unavailable")
			return
		}
		defer handler.releaseLocalSlot()
		handler.consumeLocalAdministratorMutation(writer, request, action, kind)
	default:
		writeError(writer, http.StatusBadRequest, "invalid_request")
	}
}

func (handler *Handler) issueLocalAdministratorForm(writer http.ResponseWriter, request *http.Request, action localpassword.AdministratorAction, kind webaccess.LocalFormKind) {
	query := request.URL.Query()
	if request.ContentLength > 0 || (action == localpassword.AdministratorAdd && len(query) != 0) ||
		(action != localpassword.AdministratorAdd && !exactQuery(query, []string{"account_id"})) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	record, principal, err := handler.authenticate(request)
	if err != nil || handler.validateSessionCSRF(request, record) != nil {
		clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if !principalHasRole(principal, webaccess.RoleOrganizationAdministrator) {
		writeError(writer, http.StatusForbidden, "forbidden")
		return
	}
	actor, err := handler.localAccountStatus(request, record, principal)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	var target localpassword.AccountStatus
	if action != localpassword.AdministratorAdd {
		target, err = handler.localProvider.AccountStatus(request.Context(), record.OrganizationID, query.Get("account_id"))
		if err != nil || target.AccountID == actor.AccountID {
			writeError(writer, http.StatusConflict, "state_conflict")
			return
		}
	}
	formValue, formDigest, formErr := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	bindingValue, bindingDigest, bindingErr := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	if formErr != nil || bindingErr != nil {
		writeError(writer, http.StatusServiceUnavailable, "administration_unavailable")
		return
	}
	now := handler.canonicalNow()
	sessionKey := record.Key
	intent := webaccess.LocalFormIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: localpassword.AdapterName,
		RequestID: "admin-form-" + formDigest.Value[:32], Kind: kind, ReturnRouteID: handler.config.DefaultReturnRoute,
		FormToken: formDigest, LoginBinding: bindingDigest, SessionKey: &sessionKey,
		ExpectedCredentialVersion: actor.CredentialVersion, ExpectedLifecycleVersion: actor.LifecycleVersion,
		TargetAccountID: target.AccountID, ExpectedTargetLifecycleVersion: target.LifecycleVersion,
		RequestedAt: now, ExpiresAt: now.Add(handler.config.LocalFormTTL)}
	if err := handler.localForms.Put(request.Context(), intent); err != nil {
		writeError(writer, http.StatusServiceUnavailable, "administration_unavailable")
		return
	}
	setCookie(writer, localFormCookieName, bindingValue.Reveal(), intent.ExpiresAt, true, http.SameSiteStrictMode)
	view := localAdministratorFormView{Title: "Add administrator", Action: LocalAdministratorAddPath, Submit: "Add administrator", FormToken: formValue.Reveal(), Add: true}
	if action == localpassword.AdministratorDisable {
		view = localAdministratorFormView{Title: "Disable administrator", Action: LocalAdministratorDisablePath, Submit: "Disable", FormToken: formValue.Reveal(), TargetAccountID: target.AccountID, Confirmation: "DISABLE"}
	} else if action == localpassword.AdministratorRemove {
		view = localAdministratorFormView{Title: "Remove administrator", Action: LocalAdministratorRemovePath, Submit: "Remove", FormToken: formValue.Reveal(), TargetAccountID: target.AccountID, Confirmation: "REMOVE"}
	}
	writer.Header().Set("Referrer-Policy", "same-origin")
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_ = localAdministratorForm.Execute(writer, view)
}

func (handler *Handler) consumeLocalAdministratorMutation(writer http.ResponseWriter, request *http.Request, action localpassword.AdministratorAction, kind webaccess.LocalFormKind) {
	record, principal, err := handler.authenticate(request)
	if err != nil || handler.validateSessionCSRF(request, record) != nil {
		clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	if !principalHasRole(principal, webaccess.RoleOrganizationAdministrator) {
		writeError(writer, http.StatusForbidden, "forbidden")
		return
	}
	fields := []string{"account_id", "current_password", "form_token", "subject", "username"}
	if action != localpassword.AdministratorAdd {
		fields = []string{"confirmation", "current_password", "form_token"}
	}
	values, intent, ok := handler.consumeLocalForm(writer, request, kind, fields)
	if !ok || intent.SessionKey == nil || *intent.SessionKey != record.Key {
		return
	}
	actor, err := handler.localAccountStatus(request, record, principal)
	if err != nil || actor.CredentialVersion != intent.ExpectedCredentialVersion || actor.LifecycleVersion != intent.ExpectedLifecycleVersion {
		writeError(writer, http.StatusConflict, "state_conflict")
		return
	}
	passwordBytes := []byte(values.Get("current_password"))
	password, passwordErr := localpassword.NewPassword(passwordBytes)
	zeroBytes(passwordBytes)
	values.Set("current_password", "")
	if passwordErr != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	defer password.Destroy()
	source, err := localLoginSource(request.RemoteAddr)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	stepUp, err := handler.localProvider.Authenticate(request.Context(), localpassword.AuthenticationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: record.OrganizationID, Username: actor.Username, Password: password, SourceDigest: source, RequestedAt: handler.canonicalNow()})
	if err != nil || stepUp.Principal.Subject != principal.Subject || stepUp.CustodyReference != record.CustodyReference {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	now := handler.canonicalNow()
	mutation := localpassword.AdministratorMutationRequest{SchemaVersion: localpassword.SchemaVersion, OrganizationID: record.OrganizationID,
		RequestID: intent.RequestID, Action: action, ActorAccountID: actor.AccountID, ActorSubject: actor.ApplicationSubject,
		ExpectedActorCredentialVersion: actor.CredentialVersion, ExpectedActorLifecycleVersion: actor.LifecycleVersion,
		ExpectedActorRevocationVersion: actor.RevocationVersion, TargetAccountID: intent.TargetAccountID,
		ExpectedTargetLifecycleVersion: intent.ExpectedTargetLifecycleVersion, RequestedAt: now}
	var activation webaccess.OpaqueValue
	if action == localpassword.AdministratorAdd {
		username, normalizeErr := localpassword.NormalizeUsername(values.Get("username"))
		activationValue, activationDigest, activationErr := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
		if normalizeErr != nil || activationErr != nil {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		activation = activationValue
		mutation.TargetAccountID, mutation.TargetUsername, mutation.TargetSubject = values.Get("account_id"), username, values.Get("subject")
		mutation.ActivationDigest, mutation.ActivationExpiresAt = activationDigest, now.Add(localpassword.ActivationTTL)
	} else {
		expected := string(action)
		if values.Get("confirmation") != expected {
			writeError(writer, http.StatusUnauthorized, "authentication_failed")
			return
		}
	}
	result, err := handler.localProvider.ApplyAdministratorMutation(request.Context(), mutation)
	if err != nil {
		if errors.Is(err, webaccess.ErrConflict) {
			writeError(writer, http.StatusConflict, "state_conflict")
		} else {
			writeError(writer, http.StatusServiceUnavailable, "administration_unavailable")
		}
		return
	}
	if action == localpassword.AdministratorAdd {
		if result.Replayed {
			writeError(writer, http.StatusConflict, "activation_already_issued")
			return
		}
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		writer.WriteHeader(http.StatusOK)
		_ = localActivationHandoff.Execute(writer, map[string]string{"Activation": activation.Reveal()})
		return
	}
	http.Redirect(writer, request, LocalAdministratorsPath, http.StatusSeeOther)
}

func localAdministratorFormKind(action localpassword.AdministratorAction) (webaccess.LocalFormKind, bool) {
	switch action {
	case localpassword.AdministratorAdd:
		return webaccess.LocalFormAdministratorAdd, true
	case localpassword.AdministratorDisable:
		return webaccess.LocalFormAdministratorDisable, true
	case localpassword.AdministratorRemove:
		return webaccess.LocalFormAdministratorRemove, true
	default:
		return "", false
	}
}

func principalHasRole(principal webaccess.GovernedPrincipal, role webaccess.Role) bool {
	for _, value := range principal.Roles {
		if value == role {
			return true
		}
	}
	return false
}
