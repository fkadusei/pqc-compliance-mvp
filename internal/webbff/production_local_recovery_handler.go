package webbff

import (
	"context"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/recoveryissuance"
	"github.com/example/pqcscan/internal/webaccess"
)

const ProductionRecoveryHandlerSchemaVersion = "1.0.0"

type RecoveryBeginFormIntent struct {
	SchemaVersion                  string
	RequestID                      string
	OrganizationID                 string
	SessionKey                     webaccess.CorrelationDigest
	ExpectedActorCredentialVersion uint64
	ExpectedActorLifecycleVersion  uint64
	ExpectedActorRevocationVersion uint64
	TargetAccountID                string
	ExpectedTargetLifecycleVersion uint64
	RequestedAt                    time.Time
	ExpiresAt                      time.Time
}

type RecoveryCompleteFormIntent struct {
	SchemaVersion             string
	RecoveryRequestID         string
	CompletionRequestID       string
	OrganizationID            string
	AccountID                 string
	Username                  string
	ExpectedCredentialVersion uint64
	ExpectedLifecycleVersion  uint64
	ExpectedRevocationVersion uint64
	RequestedAt               time.Time
	ExpiresAt                 time.Time
}

type RecoveryFormAuthority interface {
	Descriptor() webaccess.AdapterDescriptor
	ConsumeRecoveryBegin(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, time.Time) (RecoveryBeginFormIntent, error)
	ConsumeRecoveryComplete(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, time.Time) (RecoveryCompleteFormIntent, error)
}

type RecoverySessionRequest struct {
	Session         webaccess.OpaqueValue
	CSRF            webaccess.OpaqueValue
	CurrentPassword *localmanaged.Password `json:"-"`
	SourceDigest    string
	RequestedAt     time.Time
}

type RecoveryActor struct {
	OrganizationID    string
	AccountID         string
	Subject           string
	Roles             []webaccess.Role
	SessionKey        webaccess.CorrelationDigest
	CredentialVersion uint64
	LifecycleVersion  uint64
	RevocationVersion uint64
}

type RecoverySessionAuthority interface {
	Descriptor() webaccess.AdapterDescriptor
	AuthorizeRecoveryBegin(context.Context, RecoverySessionRequest) (RecoveryActor, error)
}

type RecoveryWorkflow interface {
	Begin(context.Context, recoveryissuance.BeginRequest) error
	Complete(context.Context, recoveryissuance.CompleteRequest) error
}

type ProductionRecoveryHandlerConfig struct {
	SchemaVersion     string
	PublicOrigin      string
	OrganizationID    string
	PrivateOnly       bool
	MaximumConcurrent int
}

type ProductionRecoveryHandlerDependencies struct {
	Forms    RecoveryFormAuthority
	Sessions RecoverySessionAuthority
	Workflow RecoveryWorkflow
	Now      func() time.Time
}

type ProductionRecoveryHandler struct {
	config   ProductionRecoveryHandlerConfig
	forms    RecoveryFormAuthority
	sessions RecoverySessionAuthority
	workflow RecoveryWorkflow
	now      func() time.Time
	slots    chan struct{}
}

func NewProductionRecoveryHandler(config ProductionRecoveryHandlerConfig, dependencies ProductionRecoveryHandlerDependencies) (*ProductionRecoveryHandler, error) {
	origin, err := url.Parse(config.PublicOrigin)
	if err != nil || config.SchemaVersion != ProductionRecoveryHandlerSchemaVersion || origin.Scheme != "https" || origin.Host == "" ||
		origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" ||
		webaccess.ValidateOrganizationID(config.OrganizationID) != nil || !config.PrivateOnly || config.MaximumConcurrent < 1 ||
		config.MaximumConcurrent > localmanaged.MaximumConcurrentVerifications || dependencies.Forms == nil || dependencies.Sessions == nil ||
		dependencies.Workflow == nil || dependencies.Now == nil || !productionAdapter(dependencies.Forms.Descriptor()) ||
		!productionAdapter(dependencies.Sessions.Descriptor()) || dependencies.Sessions.Descriptor().Name != localmanaged.AdapterName {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProductionRecoveryHandler{config: config, forms: dependencies.Forms, sessions: dependencies.Sessions,
		workflow: dependencies.Workflow, now: dependencies.Now, slots: make(chan struct{}, config.MaximumConcurrent)}, nil
}

func (handler *ProductionRecoveryHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setSecurityHeaders(writer.Header())
	if request.Method != http.MethodPost {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	if !handler.acquire() {
		writer.Header().Set("Retry-After", "1")
		writeError(writer, http.StatusTooManyRequests, "recovery_unavailable")
		return
	}
	defer handler.release()
	switch request.URL.Path {
	case "/admin/local-managed/recovery/begin":
		handler.begin(writer, request)
	case "/auth/local-managed/recovery/complete":
		handler.complete(writer, request)
	default:
		writeError(writer, http.StatusNotFound, "not_found")
	}
}

func (handler *ProductionRecoveryHandler) begin(writer http.ResponseWriter, request *http.Request) {
	values, form, binding, ok := handler.consumeBody(writer, request, []string{"current_password", "form_token"})
	if !ok {
		return
	}
	intent, err := handler.forms.ConsumeRecoveryBegin(request.Context(), form, binding, handler.canonicalNow())
	if err != nil || validateRecoveryBeginIntent(intent, handler.config.OrganizationID, handler.canonicalNow()) != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	session, csrf, err := productionRecoveryCookies(request)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	currentBytes := []byte(values.Get("current_password"))
	values.Set("current_password", "")
	currentPassword, err := localmanaged.NewPassword(currentBytes)
	zeroBytes(currentBytes)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	defer currentPassword.Destroy()
	sourceDigest, err := managedRecoverySource(request.RemoteAddr)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	actor, err := handler.sessions.AuthorizeRecoveryBegin(request.Context(), RecoverySessionRequest{Session: session, CSRF: csrf,
		CurrentPassword: currentPassword, SourceDigest: sourceDigest, RequestedAt: intent.RequestedAt})
	if err != nil || validateRecoveryActor(actor, intent) != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	begin := recoveryissuance.BeginRequest{SchemaVersion: recoveryissuance.SchemaVersion, RequestID: intent.RequestID,
		OrganizationID: actor.OrganizationID, ActorAccountID: actor.AccountID, ActorSubject: actor.Subject,
		ExpectedActorCredentialVersion: actor.CredentialVersion, ExpectedActorLifecycleVersion: actor.LifecycleVersion,
		ExpectedActorRevocationVersion: actor.RevocationVersion, TargetAccountID: intent.TargetAccountID,
		ExpectedTargetLifecycleVersion: intent.ExpectedTargetLifecycleVersion, RequestedAt: intent.RequestedAt}
	if err = handler.workflow.Begin(request.Context(), begin); err != nil {
		writeError(writer, http.StatusServiceUnavailable, "recovery_unavailable")
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (handler *ProductionRecoveryHandler) complete(writer http.ResponseWriter, request *http.Request) {
	values, form, binding, ok := handler.consumeBody(writer, request,
		[]string{"confirm_password", "form_token", "new_password", "recovery_token"})
	if !ok {
		return
	}
	intent, err := handler.forms.ConsumeRecoveryComplete(request.Context(), form, binding, handler.canonicalNow())
	if err != nil || validateRecoveryCompleteIntent(intent, handler.config.OrganizationID, handler.canonicalNow()) != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	recovery, recoveryErr := webaccess.ParseOpaqueValue(values.Get("recovery_token"))
	newBytes, confirmBytes := []byte(values.Get("new_password")), []byte(values.Get("confirm_password"))
	values.Set("recovery_token", "")
	values.Set("new_password", "")
	values.Set("confirm_password", "")
	newPassword, newErr := localmanaged.NewPassword(newBytes)
	confirmPassword, confirmErr := localmanaged.NewPassword(confirmBytes)
	zeroBytes(newBytes)
	zeroBytes(confirmBytes)
	confirmed := localmanaged.PasswordsEqual(newPassword, confirmPassword)
	if recoveryErr != nil || newErr != nil || confirmErr != nil || !confirmed {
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
	complete := recoveryissuance.CompleteRequest{SchemaVersion: recoveryissuance.SchemaVersion,
		RecoveryRequestID: intent.RecoveryRequestID, CompletionRequestID: intent.CompletionRequestID,
		OrganizationID: intent.OrganizationID, AccountID: intent.AccountID, Username: intent.Username,
		ExpectedCredentialVersion: intent.ExpectedCredentialVersion, ExpectedLifecycleVersion: intent.ExpectedLifecycleVersion,
		ExpectedRevocationVersion: intent.ExpectedRevocationVersion, Recovery: recovery, NewPassword: newPassword,
		RequestedAt: intent.RequestedAt}
	if err = handler.workflow.Complete(request.Context(), complete); err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (handler *ProductionRecoveryHandler) consumeBody(writer http.ResponseWriter, request *http.Request, fields []string) (url.Values, webaccess.OpaqueValue, webaccess.OpaqueValue, bool) {
	defer clearCookie(writer, localFormCookieName, true, http.SameSiteStrictMode)
	if request.URL.RawQuery != "" || request.ContentLength <= 0 || request.ContentLength > maximumLocalFormBytes ||
		request.Header.Get("Origin") != handler.config.PublicOrigin ||
		(request.Header.Get("Sec-Fetch-Site") != "" && request.Header.Get("Sec-Fetch-Site") != "same-origin") {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, webaccess.OpaqueValue{}, webaccess.OpaqueValue{}, false
	}
	mediaType, parameters, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" || len(parameters) != 0 {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, webaccess.OpaqueValue{}, webaccess.OpaqueValue{}, false
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, maximumLocalFormBytes+1))
	if err != nil || len(body) == 0 || len(body) > maximumLocalFormBytes {
		zeroBytes(body)
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, webaccess.OpaqueValue{}, webaccess.OpaqueValue{}, false
	}
	values, err := url.ParseQuery(string(body))
	zeroBytes(body)
	if err != nil || !exactForm(values, fields) {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, webaccess.OpaqueValue{}, webaccess.OpaqueValue{}, false
	}
	form, formErr := webaccess.ParseOpaqueValue(values.Get("form_token"))
	bindingCookie, cookieErr := exactCookie(request, localFormCookieName)
	binding, bindingErr := webaccess.ParseOpaqueValue(valueOrEmpty(bindingCookie))
	values.Set("form_token", "")
	if formErr != nil || cookieErr != nil || bindingErr != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return nil, webaccess.OpaqueValue{}, webaccess.OpaqueValue{}, false
	}
	return values, form, binding, true
}

func productionRecoveryCookies(request *http.Request) (webaccess.OpaqueValue, webaccess.OpaqueValue, error) {
	sessionCookie, sessionErr := exactCookie(request, sessionCookieName)
	csrfCookie, csrfErr := exactCookie(request, csrfCookieName)
	session, parseSessionErr := webaccess.ParseOpaqueValue(valueOrEmpty(sessionCookie))
	csrf, parseCSRFErr := webaccess.ParseOpaqueValue(valueOrEmpty(csrfCookie))
	if sessionErr != nil || csrfErr != nil || parseSessionErr != nil || parseCSRFErr != nil {
		return webaccess.OpaqueValue{}, webaccess.OpaqueValue{}, webaccess.ErrUnauthenticated
	}
	return session, csrf, nil
}

func validateRecoveryActor(actor RecoveryActor, intent RecoveryBeginFormIntent) error {
	if webaccess.ValidateOrganizationID(actor.OrganizationID) != nil || localmanaged.ValidateAccountID(actor.AccountID) != nil ||
		webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: actor.OrganizationID, Subject: actor.Subject,
			Roles: append([]webaccess.Role(nil), actor.Roles...), RevocationVersion: actor.RevocationVersion}) != nil ||
		len(actor.Roles) != 1 || actor.Roles[0] != webaccess.RoleOrganizationAdministrator ||
		actor.SessionKey.Purpose != webaccess.PurposeSession || webaccess.ValidateCorrelationDigest(actor.SessionKey) != nil ||
		actor.OrganizationID != intent.OrganizationID || actor.SessionKey != intent.SessionKey ||
		actor.CredentialVersion != intent.ExpectedActorCredentialVersion || actor.LifecycleVersion != intent.ExpectedActorLifecycleVersion ||
		actor.RevocationVersion != intent.ExpectedActorRevocationVersion || actor.AccountID == intent.TargetAccountID {
		return webaccess.ErrUnauthenticated
	}
	return nil
}

func validateRecoveryBeginIntent(intent RecoveryBeginFormIntent, organizationID string, now time.Time) error {
	if intent.SchemaVersion != ProductionRecoveryHandlerSchemaVersion || intent.OrganizationID != organizationID ||
		intent.SessionKey.Purpose != webaccess.PurposeSession || webaccess.ValidateCorrelationDigest(intent.SessionKey) != nil ||
		len(intent.RequestID) > 96 || localmanaged.ValidateAccountID(intent.RequestID) != nil ||
		localmanaged.ValidateAccountID(intent.TargetAccountID) != nil || intent.ExpectedActorCredentialVersion == 0 ||
		intent.ExpectedActorLifecycleVersion == 0 || intent.ExpectedActorRevocationVersion == 0 ||
		intent.ExpectedTargetLifecycleVersion == 0 || !validRecoveryFormTime(intent.RequestedAt, intent.ExpiresAt, now) {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func validateRecoveryCompleteIntent(intent RecoveryCompleteFormIntent, organizationID string, now time.Time) error {
	want, requestErr := recoveryissuance.CompletionRequestID(intent.RecoveryRequestID)
	username, usernameErr := localmanaged.NormalizeUsername(intent.Username)
	if intent.SchemaVersion != ProductionRecoveryHandlerSchemaVersion || intent.OrganizationID != organizationID || requestErr != nil ||
		intent.CompletionRequestID != want || localmanaged.ValidateAccountID(intent.AccountID) != nil || usernameErr != nil ||
		username != intent.Username || intent.ExpectedCredentialVersion == 0 || intent.ExpectedLifecycleVersion == 0 ||
		intent.ExpectedRevocationVersion == 0 || !validRecoveryFormTime(intent.RequestedAt, intent.ExpiresAt, now) {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func validRecoveryFormTime(requestedAt, expiresAt, now time.Time) bool {
	return !requestedAt.IsZero() && requestedAt.Location() == time.UTC && !expiresAt.IsZero() && expiresAt.Location() == time.UTC &&
		expiresAt.After(requestedAt) && expiresAt.Sub(requestedAt) <= 10*time.Minute && !now.Before(requestedAt) && now.Before(expiresAt)
}

func managedRecoverySource(remoteAddress string) (string, error) {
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

func productionAdapter(descriptor webaccess.AdapterDescriptor) bool {
	return webaccess.ValidateAdapterDescriptor(descriptor) == nil && descriptor.Class == webaccess.ClassProduction
}

func (handler *ProductionRecoveryHandler) canonicalNow() time.Time {
	return handler.now().UTC().Truncate(time.Microsecond)
}

func (handler *ProductionRecoveryHandler) acquire() bool {
	select {
	case handler.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (handler *ProductionRecoveryHandler) release() { <-handler.slots }
