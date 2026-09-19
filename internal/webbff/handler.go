// Package webbff implements the strict same-origin browser authentication
// boundary selected by ADR 0104. It is not a general reverse proxy.
package webbff

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	LoginPath                     = "/auth/login"
	CallbackPath                  = "/auth/callback"
	LocalActivationPath           = "/auth/local/activate"
	LocalPasswordPath             = "/auth/local/password"
	LocalRecoveryPath             = "/auth/local/recover"
	LocalAdministratorsPath       = "/admin/local/administrators"
	LocalAdministratorAddPath     = "/admin/local/administrators/add"
	LocalAdministratorDisablePath = "/admin/local/administrators/disable"
	LocalAdministratorRemovePath  = "/admin/local/administrators/remove"
	AdministrationPath            = "/admin"
	AdministrationStatusPath      = "/v1/administration/status"
	AdministrationReturnRoute     = "administration"
	SessionPath                   = "/auth/session"
	LogoutPath                    = "/auth/logout"

	loginCookieName       = "__Host-pqcscan-login"
	userLoginCookieName   = "__Host-pqcscan-user-login"
	localFormCookieName   = "__Host-pqcscan-local-form"
	sessionCookieName     = "__Host-pqcscan-session"
	userSessionCookieName = "__Host-pqcscan-user-session"
	csrfCookieName        = "__Host-pqcscan-csrf"
	userCSRFCookieName    = "__Host-pqcscan-user-csrf"
	maximumLocalFormBytes = 4096
)

type Config struct {
	Mode                     webaccess.DeploymentMode
	PublicOrigin             string
	GatewayPolicy            webaccess.GatewayPolicy
	ProviderName             string
	CustodyName              string
	IntentStoreName          string
	IdentityOrganizationID   string
	IdentityAccessPlane      webaccess.AuthenticationAccessPlane
	DashboardReaderName      string
	AdministrationReaderName string
	DefaultReturnRoute       string
	ReturnRoutes             map[string]string
	IntentTTL                time.Duration
	LocalFormStoreName       string
	LocalFormTTL             time.Duration
	LocalMaximumConcurrent   int
	LocalOrganizationID      string
	SessionPolicy            webaccess.SessionPolicy
}

type Dependencies struct {
	Providers             []webaccess.IdentityProvider
	Custodies             []webaccess.TokenCustody
	IntentStores          []webaccess.AuthenticationIntentStore
	LocalProviders        []LocalIdentityProvider
	LocalFormStores       []webaccess.LocalFormIntentStore
	DashboardReaders      []DashboardReader
	AdministrationReaders []AdministrationReader
	Sessions              webaccess.SessionStore
	SessionLocator        webaccess.SessionLocator
	Governance            webaccess.GovernanceResolver
	SessionAuthority      webaccess.SessionPrincipalResolver
	Now                   func() time.Time
}

type Handler struct {
	config           Config
	provider         webaccess.IdentityProvider
	localProvider    LocalIdentityProvider
	custody          webaccess.TokenCustody
	intents          webaccess.AuthenticationIntentStore
	localForms       webaccess.LocalFormIntentStore
	localSlots       chan struct{}
	dashboard        DashboardReader
	administration   AdministrationReader
	sessions         webaccess.SessionStore
	locator          webaccess.SessionLocator
	governance       webaccess.GovernanceResolver
	sessionAuthority webaccess.SessionPrincipalResolver
	now              func() time.Time
}

func New(config Config, dependencies Dependencies) (*Handler, error) {
	if validateConfig(config) != nil || dependencies.Sessions == nil || dependencies.SessionLocator == nil || dependencies.Now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	var provider webaccess.IdentityProvider
	var localProvider LocalIdentityProvider
	var custody webaccess.TokenCustody
	var intents webaccess.AuthenticationIntentStore
	var localForms webaccess.LocalFormIntentStore
	var sessionAuthority webaccess.SessionPrincipalResolver
	var err error
	if config.ProviderName == localpassword.AdapterName {
		if len(dependencies.Providers) != 0 || len(dependencies.Custodies) != 0 || len(dependencies.IntentStores) != 0 ||
			dependencies.Governance != nil || dependencies.SessionAuthority != nil || config.CustodyName != "" || config.IntentStoreName != "" {
			return nil, webaccess.ErrInvalidContract
		}
		localProvider, err = selectLocalIdentityProvider(config.ProviderName, config.Mode, dependencies.LocalProviders)
		if err != nil {
			return nil, err
		}
		localForms, err = webaccess.SelectLocalFormIntentStore(config.LocalFormStoreName, config.Mode, dependencies.LocalFormStores)
		if err != nil {
			return nil, err
		}
		sessionAuthority = localProvider
	} else {
		if len(dependencies.LocalProviders) != 0 || len(dependencies.LocalFormStores) != 0 || config.LocalFormStoreName != "" ||
			config.LocalFormTTL != 0 || config.LocalMaximumConcurrent != 0 || dependencies.Governance == nil || dependencies.SessionAuthority == nil {
			return nil, webaccess.ErrInvalidContract
		}
		provider, err = webaccess.SelectIdentityProvider(config.ProviderName, config.Mode, dependencies.Providers)
		if err != nil {
			return nil, err
		}
		custody, err = webaccess.SelectTokenCustody(config.CustodyName, config.Mode, dependencies.Custodies)
		if err != nil {
			return nil, err
		}
		if config.Mode == webaccess.ModeProduction {
			bound, ok := custody.(webaccess.BoundTokenCustody)
			if !ok || bound.Scope() != (webaccess.SessionTokenCustodyScope{SchemaVersion: webaccess.SchemaVersion,
				OrganizationID: config.IdentityOrganizationID, AccessPlane: config.IdentityAccessPlane,
				BrowserOrigin: config.PublicOrigin, ProviderID: provider.Descriptor().Name}) {
				return nil, webaccess.ErrUnavailable
			}
		}
		intents, err = webaccess.SelectAuthenticationIntentStore(config.IntentStoreName, config.Mode, dependencies.IntentStores)
		if err != nil {
			return nil, err
		}
		if config.Mode == webaccess.ModeProduction {
			scoped, ok := intents.(webaccess.ScopedAuthenticationIntentStore)
			if !ok || scoped.Scope() != (webaccess.AuthenticationIntentScope{SchemaVersion: webaccess.SchemaVersion,
				OrganizationID: config.IdentityOrganizationID, AccessPlane: config.IdentityAccessPlane,
				BrowserOrigin: config.PublicOrigin, ProviderID: provider.Descriptor().Name}) {
				return nil, webaccess.ErrUnavailable
			}
		}
		sessionAuthority = dependencies.SessionAuthority
	}
	var dashboard DashboardReader
	if config.DashboardReaderName == "" {
		if len(dependencies.DashboardReaders) != 0 {
			return nil, webaccess.ErrInvalidContract
		}
	} else {
		dashboard, err = SelectDashboardReader(config.DashboardReaderName, config.Mode, dependencies.DashboardReaders)
		if err != nil {
			return nil, err
		}
	}
	var administrationReader AdministrationReader
	if config.AdministrationReaderName == "" {
		if len(dependencies.AdministrationReaders) != 0 {
			return nil, webaccess.ErrInvalidContract
		}
	} else {
		administrationReader, err = SelectAdministrationReader(config.AdministrationReaderName, config.Mode, dependencies.AdministrationReaders)
		if err != nil {
			return nil, err
		}
	}
	handler := &Handler{config: cloneConfig(config), provider: provider, localProvider: localProvider, custody: custody, intents: intents,
		localForms: localForms, dashboard: dashboard, administration: administrationReader, sessions: dependencies.Sessions, locator: dependencies.SessionLocator,
		governance: dependencies.Governance, sessionAuthority: sessionAuthority, now: dependencies.Now}
	if localProvider != nil {
		handler.localSlots = make(chan struct{}, config.LocalMaximumConcurrent)
	}
	return handler, nil
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setSecurityHeaders(writer.Header())
	if len(request.URL.Path) > 128 || len(request.URL.RawQuery) > 8192 {
		writeError(writer, http.StatusRequestURITooLong, "request_too_large")
		return
	}
	if handler.verifyGateway(request) != nil {
		writeError(writer, http.StatusForbidden, "forbidden")
		return
	}
	switch request.URL.Path {
	case AdministrationPath:
		handler.administrationShell(writer, request)
	case AdministrationStatusPath:
		handler.administrationStatus(writer, request)
	case LoginPath:
		handler.login(writer, request)
	case CallbackPath:
		if handler.provider == nil {
			writeError(writer, http.StatusNotFound, "not_found")
		} else {
			handler.callback(writer, request)
		}
	case LocalActivationPath:
		if handler.localProvider == nil {
			writeError(writer, http.StatusNotFound, "not_found")
		} else {
			handler.localActivation(writer, request)
		}
	case LocalPasswordPath:
		if handler.localProvider == nil {
			writeError(writer, http.StatusNotFound, "not_found")
		} else {
			handler.localPasswordChange(writer, request)
		}
	case LocalRecoveryPath:
		if handler.localProvider == nil {
			writeError(writer, http.StatusNotFound, "not_found")
		} else {
			handler.localRecovery(writer, request)
		}
	case LocalAdministratorsPath:
		if handler.localProvider == nil {
			writeError(writer, http.StatusNotFound, "not_found")
		} else {
			handler.localAdministrators(writer, request)
		}
	case LocalAdministratorAddPath:
		if handler.localProvider == nil {
			writeError(writer, http.StatusNotFound, "not_found")
		} else {
			handler.localAdministratorMutation(writer, request, localpassword.AdministratorAdd)
		}
	case LocalAdministratorDisablePath:
		if handler.localProvider == nil {
			writeError(writer, http.StatusNotFound, "not_found")
		} else {
			handler.localAdministratorMutation(writer, request, localpassword.AdministratorDisable)
		}
	case LocalAdministratorRemovePath:
		if handler.localProvider == nil {
			writeError(writer, http.StatusNotFound, "not_found")
		} else {
			handler.localAdministratorMutation(writer, request, localpassword.AdministratorRemove)
		}
	case SessionPath:
		handler.session(writer, request)
	case LogoutPath:
		handler.logout(writer, request)
	default:
		if !handler.dashboardRead(writer, request) {
			writeError(writer, http.StatusNotFound, "not_found")
		}
	}
}

func (handler *Handler) login(writer http.ResponseWriter, request *http.Request) {
	if handler.localProvider != nil {
		handler.localLogin(writer, request)
		return
	}
	handler.oidcLogin(writer, request)
}

func (handler *Handler) oidcLogin(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	if request.Method != http.MethodGet || request.ContentLength > 0 || (len(query) != 0 && !exactQuery(query, []string{"return_route"})) {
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
	state, stateDigest, stateErr := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	nonce, nonceDigest, nonceErr := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	binding, bindingDigest, bindingErr := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	verifier, challenge, pkceErr := webaccess.IssuePKCE()
	if stateErr != nil || nonceErr != nil || bindingErr != nil || pkceErr != nil {
		writeError(writer, http.StatusServiceUnavailable, "authentication_unavailable")
		return
	}
	now := handler.canonicalNow()
	intent := webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: handler.provider.Descriptor().Name,
		RequestID: "login-" + stateDigest.Value[:32], CallbackID: "oidc-callback", ReturnRouteID: returnRoute,
		State: state, StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest, LoginBinding: bindingDigest,
		CodeVerifier: verifier, CodeChallenge: challenge, RequestedAt: now, ExpiresAt: now.Add(handler.config.IntentTTL)}
	plan, err := handler.provider.Begin(request.Context(), intent)
	if err != nil || handler.intents.Put(request.Context(), intent) != nil {
		writeError(writer, http.StatusServiceUnavailable, "authentication_unavailable")
		return
	}
	setCookie(writer, handler.loginCookieName(), binding.Reveal(), intent.ExpiresAt, true, http.SameSiteLaxMode)
	http.Redirect(writer, request, plan.AuthorizationURL.Reveal(), http.StatusSeeOther)
}

func (handler *Handler) callback(writer http.ResponseWriter, request *http.Request) {
	clearCookie(writer, handler.loginCookieName(), true, http.SameSiteLaxMode)
	if request.Method != http.MethodGet || request.ContentLength > 0 || !exactQuery(request.URL.Query(), []string{"code", "state"}) {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	bindingCookie, err := exactCookie(request, handler.loginCookieName())
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	state, stateErr := webaccess.ParseOpaqueValue(request.URL.Query().Get("state"))
	binding, bindingErr := webaccess.ParseOpaqueValue(bindingCookie.Value)
	if stateErr != nil || bindingErr != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	now := handler.canonicalNow()
	intent, err := handler.intents.Consume(request.Context(), state, binding, now)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	code, err := webaccess.NewCallbackPayload(request.URL.Query().Get("code"))
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	callback := webaccess.AuthenticationCallback{SchemaVersion: webaccess.SchemaVersion, RequestID: intent.RequestID,
		Kind: webaccess.CallbackOIDCCode, Payload: code, State: state, ReceivedAt: now}
	result, err := handler.provider.Complete(request.Context(), intent, callback)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	principal, err := handler.governance.Resolve(request.Context(), result.Identity)
	if err != nil || webaccess.ValidateGovernedPrincipal(principal) != nil ||
		(handler.config.Mode == webaccess.ModeProduction && principal.OrganizationID != handler.config.IdentityOrganizationID) {
		writeError(writer, http.StatusForbidden, "identity_not_governed")
		return
	}
	sessionValue, sessionDigest, sessionErr := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrfValue, csrfDigest, csrfErr := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	if sessionErr != nil || csrfErr != nil {
		writeError(writer, http.StatusServiceUnavailable, "session_unavailable")
		return
	}
	authority := webaccess.CustodyAuthority{OrganizationID: principal.OrganizationID, SessionKey: sessionDigest, ProviderID: result.Identity.ProviderID}
	reference, err := handler.custody.Store(request.Context(), authority, result.Tokens)
	if err != nil {
		writeError(writer, http.StatusServiceUnavailable, "session_unavailable")
		return
	}
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionDigest, CSRF: csrfDigest,
		OrganizationID: principal.OrganizationID, Subject: principal.Subject, ProviderID: result.Identity.ProviderID,
		ProviderSession: result.Identity.ProviderSession, Roles: append([]webaccess.Role(nil), principal.Roles...), Strength: result.Identity.Strength,
		State: webaccess.SessionActive, CustodyReference: reference, AuthenticatedAt: result.Identity.AuthenticatedAt, IssuedAt: now, LastSeenAt: now,
		IdleExpiresAt: now.Add(handler.config.SessionPolicy.IdleTTL), AbsoluteExpiresAt: now.Add(handler.config.SessionPolicy.AbsoluteTTL),
		RevocationVersion: principal.RevocationVersion, Version: 1}
	create := webaccess.CreateRequest{RequestID: "create-" + sessionDigest.Value[:32], Record: record}
	if handler.sessions.Create(request.Context(), create, handler.config.SessionPolicy) != nil {
		_ = handler.custody.Delete(context.WithoutCancel(request.Context()), authority, reference)
		writeError(writer, http.StatusServiceUnavailable, "session_unavailable")
		return
	}
	if handler.config.Mode == webaccess.ModeProduction {
		bound, ok := handler.custody.(webaccess.BoundTokenCustody)
		bindAt := handler.canonicalNow()
		if !ok || bound.Bind(request.Context(), authority, reference, bindAt) != nil {
			cleanupContext := context.WithoutCancel(request.Context())
			_, _ = handler.sessions.Revoke(cleanupContext, record.OrganizationID, record.Key,
				webaccess.RevocationRequest{RequestID: "custody-bind-" + record.Key.Value[:32], ExpectedVersion: record.Version,
					Reason: webaccess.RevocationSecurity, RequestedAt: bindAt}, handler.config.SessionPolicy)
			_ = handler.custody.Delete(cleanupContext, authority, reference)
			writeError(writer, http.StatusServiceUnavailable, "session_unavailable")
			return
		}
	}
	setCookie(writer, handler.sessionCookieName(), sessionValue.Reveal(), record.AbsoluteExpiresAt, true, http.SameSiteStrictMode)
	setCookie(writer, handler.csrfCookieName(), csrfValue.Reveal(), record.AbsoluteExpiresAt, false, http.SameSiteStrictMode)
	http.Redirect(writer, request, handler.config.ReturnRoutes[intent.ReturnRouteID], http.StatusSeeOther)
}

func (handler *Handler) session(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet || request.ContentLength > 0 || !exactQuery(request.URL.Query(), nil) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	record, principal, err := handler.authenticate(request)
	if err != nil {
		handler.clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(writer).Encode(map[string]any{"authenticated": true, "organization_id": principal.OrganizationID,
		"subject": principal.Subject, "roles": principal.Roles, "strength": record.Strength, "expires_at": record.AbsoluteExpiresAt})
}

func (handler *Handler) logout(writer http.ResponseWriter, request *http.Request) {
	defer handler.clearSessionCookies(writer)
	if request.Method != http.MethodPost || !exactQuery(request.URL.Query(), nil) || request.ContentLength > 0 ||
		request.Header.Get("Origin") != handler.config.PublicOrigin || (request.Header.Get("Sec-Fetch-Site") != "" && request.Header.Get("Sec-Fetch-Site") != "same-origin") {
		writeError(writer, http.StatusForbidden, "csrf_failed")
		return
	}
	record, _, err := handler.authenticate(request)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	csrfCookie, cookieErr := exactCookie(request, handler.csrfCookieName())
	csrfHeader, headerErr := webaccess.ParseOpaqueValue(request.Header.Get("X-PQCScan-CSRF"))
	csrfCookieValue, valueErr := webaccess.ParseOpaqueValue(valueOrEmpty(csrfCookie))
	if cookieErr != nil || headerErr != nil || valueErr != nil || !webaccess.MatchCorrelation(csrfHeader, record.CSRF) || !webaccess.MatchCorrelation(csrfCookieValue, record.CSRF) {
		writeError(writer, http.StatusForbidden, "csrf_failed")
		return
	}
	now := handler.canonicalNow()
	revoke := webaccess.RevocationRequest{RequestID: "logout-" + record.Key.Value[:32], ExpectedVersion: record.Version,
		Reason: webaccess.RevocationUserLogout, RequestedAt: now}
	if _, err := handler.sessions.Revoke(request.Context(), record.OrganizationID, record.Key, revoke, handler.config.SessionPolicy); err != nil {
		writeError(writer, http.StatusServiceUnavailable, "logout_unavailable")
		return
	}
	authority := webaccess.CustodyAuthority{OrganizationID: record.OrganizationID, SessionKey: record.Key, ProviderID: record.ProviderID}
	if err := handler.deleteSessionReference(context.WithoutCancel(request.Context()), authority, record.CustodyReference); err != nil && !errors.Is(err, webaccess.ErrNotFound) {
		writeError(writer, http.StatusServiceUnavailable, "logout_cleanup_pending")
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (handler *Handler) authenticate(request *http.Request) (webaccess.SessionRecord, webaccess.GovernedPrincipal, error) {
	cookie, err := exactCookie(request, handler.sessionCookieName())
	if err != nil {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	value, err := webaccess.ParseOpaqueValue(cookie.Value)
	if err != nil {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	digest, _ := webaccess.DigestOpaque(value, webaccess.PurposeSession)
	organizationID, err := handler.locator.Locate(request.Context(), digest)
	if err != nil {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	record, err := handler.sessions.Load(request.Context(), organizationID, digest)
	if err != nil {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	principal, err := handler.sessionAuthority.ResolveSession(request.Context(), organizationID, record.Subject)
	if err != nil {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	if webaccess.ValidateGovernedPrincipal(principal) != nil || principal.OrganizationID != record.OrganizationID || principal.Subject != record.Subject ||
		principal.RevocationVersion != record.RevocationVersion || !rolesEqual(principal.Roles, record.Roles) {
		handler.closeInvalidSession(request.Context(), record, webaccess.RevocationRoleChanged)
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	if webaccess.ValidateSessionForUse(record, handler.config.SessionPolicy, handler.canonicalNow(), principal.RevocationVersion) != nil {
		handler.closeInvalidSession(request.Context(), record, webaccess.RevocationSecurity)
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	authority := webaccess.CustodyAuthority{OrganizationID: record.OrganizationID, SessionKey: record.Key, ProviderID: record.ProviderID}
	if err := handler.validateSessionReference(request.Context(), authority, record.CustodyReference); err != nil {
		handler.closeInvalidSession(request.Context(), record, webaccess.RevocationSecurity)
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return record, principal, nil
}

func (handler *Handler) closeInvalidSession(ctx context.Context, record webaccess.SessionRecord, reason webaccess.RevocationReason) {
	if record.Version == 0 || record.State != webaccess.SessionActive {
		return
	}
	now := handler.canonicalNow()
	request := webaccess.RevocationRequest{RequestID: "authority-" + record.Key.Value[:32], ExpectedVersion: record.Version,
		Reason: reason, RequestedAt: now}
	_, _ = handler.sessions.Revoke(context.WithoutCancel(ctx), record.OrganizationID, record.Key, request, handler.config.SessionPolicy)
	authority := webaccess.CustodyAuthority{OrganizationID: record.OrganizationID, SessionKey: record.Key, ProviderID: record.ProviderID}
	_ = handler.deleteSessionReference(context.WithoutCancel(ctx), authority, record.CustodyReference)
}

func (handler *Handler) validateSessionReference(ctx context.Context, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) error {
	if handler.localProvider != nil {
		return handler.localProvider.ValidateSession(ctx, authority, reference)
	}
	if handler.custody == nil {
		return webaccess.ErrUnauthenticated
	}
	return handler.custody.Validate(ctx, authority, reference)
}

func (handler *Handler) deleteSessionReference(ctx context.Context, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) error {
	if handler.localProvider != nil {
		if webaccess.ValidateCustodyAuthority(authority) != nil || webaccess.ValidateCustodyReference(reference) != nil ||
			authority.ProviderID != localpassword.AdapterName || reference.Adapter != localpassword.AdapterName || !strings.HasPrefix(reference.Value, "local-account:") {
			return webaccess.ErrNotFound
		}
		return nil
	}
	if handler.custody == nil {
		return webaccess.ErrNotFound
	}
	return handler.custody.Delete(ctx, authority, reference)
}

func (handler *Handler) verifyGateway(request *http.Request) error {
	remoteHost, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		return webaccess.ErrForbidden
	}
	address, err := netip.ParseAddr(remoteHost)
	if err != nil {
		return webaccess.ErrForbidden
	}
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	identityHeaders := make([]string, 0)
	for _, name := range []string{"X-Organization-ID", "X-User-ID", "X-Roles", "X-PQCScan-Identity"} {
		if request.Header.Get(name) != "" {
			identityHeaders = append(identityHeaders, name)
		}
	}
	if request.Header.Get("Forwarded") != "" || request.Header.Get("X-Forwarded-For") != "" {
		return webaccess.ErrForbidden
	}
	proxyID := ""
	if handler.config.GatewayPolicy.Mode == webaccess.GatewayTrustedProxy {
		authority, ok := webaccess.AuthenticatedGatewayTransportFromContext(request.Context())
		if !ok {
			return webaccess.ErrForbidden
		}
		proxyID = authority.GatewayID
	}
	_, err = webaccess.VerifyGatewayRequest(handler.config.GatewayPolicy, webaccess.GatewayRequest{RemoteAddress: address, TLS: request.TLS != nil,
		ProxyID: proxyID, Host: strings.ToLower(request.Host), Scheme: scheme, ForwardedHost: request.Header.Get("X-Forwarded-Host"),
		ForwardedScheme: request.Header.Get("X-Forwarded-Proto"), Route: webaccess.RouteBrowser, PresentedIdentityHeaders: identityHeaders})
	return err
}

func (handler *Handler) canonicalNow() time.Time {
	return handler.now().UTC().Truncate(time.Microsecond)
}

func validateConfig(config Config) error {
	if (config.DashboardReaderName != "" && webaccess.ValidateAdapterDescriptor(webaccess.AdapterDescriptor{Name: config.DashboardReaderName, Class: webaccess.ClassEvaluation}) != nil) ||
		(config.AdministrationReaderName != "" && webaccess.ValidateAdapterDescriptor(webaccess.AdapterDescriptor{Name: config.AdministrationReaderName, Class: webaccess.ClassEvaluation}) != nil) {
		return webaccess.ErrInvalidContract
	}
	parsed, err := url.Parse(config.PublicOrigin)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Host != strings.ToLower(parsed.Host) || !containsString(config.GatewayPolicy.AllowedHosts, parsed.Host) || !containsRoute(config.GatewayPolicy.AllowedRoutes, webaccess.RouteBrowser) ||
		webaccess.ValidateSessionPolicy(config.SessionPolicy) != nil || webaccess.ValidateGatewayPolicy(config.GatewayPolicy) != nil ||
		(config.GatewayPolicy.Mode == webaccess.GatewayTrustedProxy && config.Mode != webaccess.ModeProduction) ||
		len(config.ReturnRoutes) < 1 || len(config.ReturnRoutes) > 64 {
		return webaccess.ErrInvalidContract
	}
	if config.ProviderName == localpassword.AdapterName {
		if config.Mode != webaccess.ModeEvaluation || config.CustodyName != "" || config.IntentStoreName != "" || config.IntentTTL != 0 ||
			config.LocalFormStoreName == "" || config.LocalFormTTL < time.Minute || config.LocalFormTTL > 10*time.Minute ||
			config.LocalMaximumConcurrent < 1 || config.LocalMaximumConcurrent > 64 || webaccess.ValidateOrganizationID(config.LocalOrganizationID) != nil {
			return webaccess.ErrInvalidContract
		}
	} else if config.ProviderName == "" || config.CustodyName == "" || config.IntentStoreName == "" ||
		config.IntentTTL < time.Minute || config.IntentTTL > 10*time.Minute || config.LocalFormStoreName != "" ||
		config.LocalFormTTL != 0 || config.LocalMaximumConcurrent != 0 || config.LocalOrganizationID != "" {
		return webaccess.ErrInvalidContract
	}
	if config.ProviderName != localpassword.AdapterName {
		if config.Mode == webaccess.ModeProduction {
			if webaccess.ValidateAuthenticationIntentScope(webaccess.AuthenticationIntentScope{SchemaVersion: webaccess.SchemaVersion,
				OrganizationID: config.IdentityOrganizationID, AccessPlane: config.IdentityAccessPlane,
				BrowserOrigin: config.PublicOrigin, ProviderID: config.ProviderName}) != nil {
				return webaccess.ErrInvalidContract
			}
		} else if config.IdentityOrganizationID != "" || config.IdentityAccessPlane != "" {
			return webaccess.ErrInvalidContract
		}
	}
	if _, exists := config.ReturnRoutes[config.DefaultReturnRoute]; !exists {
		return webaccess.ErrInvalidContract
	}
	for identifier, route := range config.ReturnRoutes {
		if identifier == "" || !validReturnRoute(route) {
			return webaccess.ErrInvalidContract
		}
	}
	return nil
}

func containsString(values []string, value string) bool {
	index := sort.SearchStrings(values, value)
	return index < len(values) && values[index] == value
}

func containsRoute(values []webaccess.RouteClass, value webaccess.RouteClass) bool {
	index := sort.Search(len(values), func(index int) bool { return values[index] >= value })
	return index < len(values) && values[index] == value
}

func validReturnRoute(route string) bool {
	parsed, err := url.Parse(route)
	return err == nil && strings.HasPrefix(route, "/") && !strings.HasPrefix(route, "//") && parsed.IsAbs() == false &&
		parsed.Host == "" && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.Path == route
}

func exactQuery(values url.Values, allowed []string) bool {
	if len(values) != len(allowed) {
		return false
	}
	want := append([]string(nil), allowed...)
	sort.Strings(want)
	keys := make([]string, 0, len(values))
	for key, entries := range values {
		if len(entries) != 1 || entries[0] == "" {
			return false
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return strings.Join(keys, "\x00") == strings.Join(want, "\x00")
}

func exactCookie(request *http.Request, name string) (*http.Cookie, error) {
	var found *http.Cookie
	for _, cookie := range request.Cookies() {
		if cookie.Name != name {
			continue
		}
		if found != nil || cookie.Value == "" {
			return nil, webaccess.ErrUnauthenticated
		}
		copyCookie := *cookie
		found = &copyCookie
	}
	if found == nil {
		return nil, webaccess.ErrUnauthenticated
	}
	return found, nil
}

func setCookie(writer http.ResponseWriter, name, value string, expires time.Time, httpOnly bool, sameSite http.SameSite) {
	http.SetCookie(writer, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: httpOnly,
		SameSite: sameSite, Expires: expires, MaxAge: int(time.Until(expires).Seconds())})
}

func clearCookie(writer http.ResponseWriter, name string, httpOnly bool, sameSite http.SameSite) {
	http.SetCookie(writer, &http.Cookie{Name: name, Value: "", Path: "/", Secure: true, HttpOnly: httpOnly,
		SameSite: sameSite, Expires: time.Unix(1, 0).UTC(), MaxAge: -1})
}

func clearSessionCookies(writer http.ResponseWriter) {
	clearCookie(writer, sessionCookieName, true, http.SameSiteStrictMode)
	clearCookie(writer, csrfCookieName, false, http.SameSiteStrictMode)
}

func (handler *Handler) loginCookieName() string {
	if handler != nil && handler.config.Mode == webaccess.ModeProduction &&
		handler.config.IdentityAccessPlane == webaccess.AuthenticationPlaneUser {
		return userLoginCookieName
	}
	return loginCookieName
}

func (handler *Handler) sessionCookieName() string {
	if handler != nil && handler.config.Mode == webaccess.ModeProduction &&
		handler.config.IdentityAccessPlane == webaccess.AuthenticationPlaneUser {
		return userSessionCookieName
	}
	return sessionCookieName
}

func (handler *Handler) csrfCookieName() string {
	if handler != nil && handler.config.Mode == webaccess.ModeProduction &&
		handler.config.IdentityAccessPlane == webaccess.AuthenticationPlaneUser {
		return userCSRFCookieName
	}
	return csrfCookieName
}

func (handler *Handler) clearSessionCookies(writer http.ResponseWriter) {
	clearCookie(writer, handler.sessionCookieName(), true, http.SameSiteStrictMode)
	clearCookie(writer, handler.csrfCookieName(), false, http.SameSiteStrictMode)
}

func setSecurityHeaders(header http.Header) {
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

func writeError(writer http.ResponseWriter, status int, code string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(map[string]any{"error": map[string]string{"code": code, "message": "the request could not be completed"}})
}

func rolesEqual(left, right []webaccess.Role) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func valueOrEmpty(cookie *http.Cookie) string {
	if cookie == nil {
		return ""
	}
	return cookie.Value
}

func cloneConfig(config Config) Config {
	copyConfig := config
	copyConfig.GatewayPolicy.AllowedHosts = append([]string(nil), config.GatewayPolicy.AllowedHosts...)
	copyConfig.GatewayPolicy.AllowedRoutes = append([]webaccess.RouteClass(nil), config.GatewayPolicy.AllowedRoutes...)
	copyConfig.GatewayPolicy.TrustedProxyIDs = append([]string(nil), config.GatewayPolicy.TrustedProxyIDs...)
	copyConfig.ReturnRoutes = make(map[string]string, len(config.ReturnRoutes))
	for key, value := range config.ReturnRoutes {
		copyConfig.ReturnRoutes[key] = value
	}
	return copyConfig
}
