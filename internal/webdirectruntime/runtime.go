// Package webdirectruntime composes the production-shaped direct-TLS browser
// runtime. It joins existing identity, PostgreSQL, custody, reconciliation and
// separated-listener boundaries without reading configuration or secret files.
package webdirectruntime

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/example/pqcscan/internal/administration"
	authintent "github.com/example/pqcscan/internal/authintent/production"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/materialcustody/vaulttransitkv"
	sessioncustody "github.com/example/pqcscan/internal/sessioncustody/production"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
	"github.com/example/pqcscan/internal/webcustody"
	"github.com/example/pqcscan/internal/webdelivery"
)

var (
	ErrInvalidConfiguration = errors.New("direct web runtime: configuration invalid")
	ErrAlreadyServed        = errors.New("direct web runtime: instance already served")
	ErrRuntimeUnavailable   = errors.New("direct web runtime: service unavailable")
)

type PlaneDependencies struct {
	Provider             webaccess.IdentityProvider
	DashboardReader      webbff.DashboardReader
	AdministrationReader webbff.AdministrationReader
	Governance           webaccess.GovernanceResolver
	SessionAuthority     webaccess.SessionPrincipalResolver
}

type SupervisorSettings struct {
	PollInterval        time.Duration
	InitialErrorBackoff time.Duration
	MaximumErrorBackoff time.Duration
	ShutdownGrace       time.Duration
	ShutdownAbortWait   time.Duration
	Jitter              func(time.Duration) time.Duration
	Observer            webcustody.LifecycleObserver
}

type Config struct {
	OrganizationID string
	Database       *sql.DB
	Material       *vaulttransitkv.Store

	PublicListener   webdelivery.ListenerConfig
	PrivateListener  webdelivery.ListenerConfig
	PublicTLS        *tls.Config
	PrivateTLS       *tls.Config
	PublicBFF        webbff.Config
	PrivateBFF       webbff.Config
	Public           PlaneDependencies
	Private          PlaneDependencies
	PrivateProviders *webbff.ProductionProviderBoundary

	IntentCleanupTimeout     time.Duration
	TokenOperationTimeout    time.Duration
	ReconciliationTimeout    time.Duration
	MaximumIntentBatch       int
	MaximumSessionBatch      int
	Supervisor               SupervisorSettings
	RuntimeShutdownTimeout   time.Duration
	DatabasePreflightTimeout time.Duration
	Now                      func() time.Time
}

type RuntimeStatus struct {
	Running bool
	Ready   bool
}

type Runtime struct {
	pair              deliveryPair
	supervisor        *webcustody.Supervisor
	material          *vaulttransitkv.Store
	database          *sql.DB
	state             *runtimeState
	shutdown          time.Duration
	databasePreflight time.Duration

	mu     sync.Mutex
	served bool
}

type deliveryPair interface {
	ListenAndServe(context.Context) error
	Serve(context.Context, net.Listener, net.Listener) error
}

type runtimeState struct {
	running    atomic.Bool
	supervisor *webcustody.Supervisor
}

func New(config Config) (*Runtime, error) {
	return newRuntime(config, webaccess.GatewayDirectTLS, webdelivery.GatewayPeers{})
}

// NewAuthenticatedGateway composes the same D2/D3/D4 authority graph behind
// two mTLS-authenticated deployment gateway peers. It does not permit a
// gateway fallback in direct mode or a direct bypass in gateway mode.
func NewAuthenticatedGateway(config Config, peers webdelivery.GatewayPeers) (*Runtime, error) {
	return newRuntime(config, webaccess.GatewayTrustedProxy, peers)
}

func newRuntime(config Config, gatewayMode webaccess.GatewayMode, peers webdelivery.GatewayPeers) (*Runtime, error) {
	if validateBaseConfig(config) != nil || validatePlane(config.PublicBFF, config.PublicListener,
		config.Public, webaccess.AuthenticationPlaneUser, gatewayMode, peers.PublicUser.GatewayID) != nil || validatePlane(config.PrivateBFF,
		config.PrivateListener, config.Private, webaccess.AuthenticationPlaneAdministration, gatewayMode, peers.PrivateAdmin.GatewayID) != nil {
		return nil, ErrInvalidConfiguration
	}
	store, err := postgres.New(config.Database)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	sessionMaterial, err := vaulttransitkv.NewSessionStore(config.Material)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	publicHandler, publicReconciler, err := buildPlane(config.OrganizationID, config.PublicListener,
		config.PublicBFF, config.Public, store, config.Material, sessionMaterial, config)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	privateHandler, privateReconciler, err := buildPlane(config.OrganizationID, config.PrivateListener,
		config.PrivateBFF, config.Private, store, config.Material, sessionMaterial, config)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	runner, err := newJoinedRunner(publicReconciler, privateReconciler, config.ReconciliationTimeout)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	supervisor, err := webcustody.NewSupervisor(webcustody.SupervisorConfig{Runner: runner,
		Observer: config.Supervisor.Observer, PollInterval: config.Supervisor.PollInterval,
		InitialErrorBackoff: config.Supervisor.InitialErrorBackoff,
		MaximumErrorBackoff: config.Supervisor.MaximumErrorBackoff,
		ShutdownGrace:       config.Supervisor.ShutdownGrace, ShutdownAbortWait: config.Supervisor.ShutdownAbortWait,
		Jitter: config.Supervisor.Jitter})
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	state := &runtimeState{supervisor: supervisor}
	handlers := webdelivery.Handlers{PublicUser: &probeHandler{state: state, next: publicHandler},
		PrivateAdmin: &probeHandler{state: state, next: privateHandler}, PrivateProviders: config.PrivateProviders}
	var pair deliveryPair
	if gatewayMode == webaccess.GatewayDirectTLS {
		pair, err = webdelivery.NewPair(config.PublicListener, config.PrivateListener, handlers, config.PublicTLS, config.PrivateTLS)
	} else if gatewayMode == webaccess.GatewayTrustedProxy {
		pair, err = webdelivery.NewAuthenticatedGatewayPair(config.PublicListener, config.PrivateListener, handlers,
			config.PublicTLS, config.PrivateTLS, peers)
	} else {
		return nil, ErrInvalidConfiguration
	}
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return &Runtime{pair: pair, supervisor: supervisor, material: config.Material, database: config.Database,
		state: state, shutdown: config.RuntimeShutdownTimeout, databasePreflight: config.DatabasePreflightTimeout}, nil
}

func (runtime *Runtime) Status() RuntimeStatus {
	if runtime == nil || runtime.state == nil || runtime.supervisor == nil {
		return RuntimeStatus{}
	}
	running := runtime.state.running.Load()
	supervisor := runtime.supervisor.Status()
	return RuntimeStatus{Running: running, Ready: running && supervisor.Running && supervisor.Ready}
}

func (runtime *Runtime) ListenAndServe(ctx context.Context) error {
	return runtime.serve(ctx, func(runContext context.Context) error {
		return runtime.pair.ListenAndServe(runContext)
	})
}

func (runtime *Runtime) Serve(ctx context.Context, publicListener, privateListener net.Listener) error {
	return runtime.serve(ctx, func(runContext context.Context) error {
		return runtime.pair.Serve(runContext, publicListener, privateListener)
	})
}

func (runtime *Runtime) serve(ctx context.Context, delivery func(context.Context) error) error {
	if runtime == nil || runtime.pair == nil || runtime.supervisor == nil || runtime.material == nil ||
		runtime.state == nil || ctx == nil || delivery == nil {
		return ErrRuntimeUnavailable
	}
	runtime.mu.Lock()
	if runtime.served {
		runtime.mu.Unlock()
		return ErrAlreadyServed
	}
	runtime.served = true
	runtime.mu.Unlock()
	defer runtime.material.Destroy()
	if ctx.Err() != nil {
		return ErrRuntimeUnavailable
	}
	preflightContext, preflightCancel := context.WithTimeout(ctx, runtime.databasePreflight)
	preflightErr := validateRuntimeDatabase(preflightContext, runtime.database)
	preflightCancel()
	if preflightErr != nil {
		return ErrRuntimeUnavailable
	}
	runContext, cancel := context.WithCancel(ctx)
	defer cancel()
	runtime.state.running.Store(true)
	defer runtime.state.running.Store(false)
	type componentResult struct {
		name string
		err  error
	}
	results := make(chan componentResult, 2)
	go func() { results <- componentResult{name: "custody", err: runtime.supervisor.Serve(runContext)} }()
	go func() { results <- componentResult{name: "delivery", err: delivery(runContext)} }()
	first := <-results
	cancel()
	timer := time.NewTimer(runtime.shutdown)
	defer stopTimer(timer)
	var second componentResult
	select {
	case second = <-results:
	case <-timer.C:
		return ErrRuntimeUnavailable
	}
	if first.err != nil || second.err != nil {
		return ErrRuntimeUnavailable
	}
	if ctx.Err() != nil {
		return nil
	}
	return ErrRuntimeUnavailable
}

func validateBaseConfig(config Config) error {
	if webaccess.ValidateOrganizationID(config.OrganizationID) != nil || config.Database == nil || config.Material == nil ||
		config.PrivateProviders == nil || config.Now == nil || config.PublicListener.OrganizationID != config.OrganizationID ||
		config.PrivateListener.OrganizationID != config.OrganizationID || config.IntentCleanupTimeout < time.Second ||
		config.IntentCleanupTimeout > 30*time.Second || config.TokenOperationTimeout < time.Second ||
		config.TokenOperationTimeout > 30*time.Second || config.ReconciliationTimeout < time.Second ||
		config.ReconciliationTimeout > 30*time.Second || config.MaximumIntentBatch < 1 ||
		config.MaximumIntentBatch > authintent.MaximumReconciliationBatch || config.MaximumSessionBatch < 1 ||
		config.MaximumSessionBatch > sessioncustody.MaximumReconciliationBatch || config.RuntimeShutdownTimeout < time.Second ||
		config.RuntimeShutdownTimeout > 2*time.Minute || config.DatabasePreflightTimeout < time.Second ||
		config.DatabasePreflightTimeout > 10*time.Second || config.Supervisor.ShutdownGrace+config.Supervisor.ShutdownAbortWait >= config.RuntimeShutdownTimeout {
		return ErrInvalidConfiguration
	}
	return nil
}

func validateRuntimeDatabase(ctx context.Context, database *sql.DB) error {
	if ctx == nil || ctx.Err() != nil || database == nil {
		return ErrRuntimeUnavailable
	}
	var role, rowSecurity string
	var elevated, intentUnsafe, tokenUnsafe, sessionUnsafe bool
	err := database.QueryRowContext(ctx, `SELECT current_user,current_setting('row_security'),
		coalesce((SELECT rolsuper OR rolbypassrls OR rolinherit FROM pg_catalog.pg_roles WHERE rolname=current_user),true),
		pg_catalog.has_table_privilege(current_user,'web_authentication_intents','DELETE') OR
		 pg_catalog.has_table_privilege(current_user,'web_authentication_intents','TRUNCATE') OR
		 pg_catalog.has_table_privilege(current_user,'web_authentication_intents','REFERENCES') OR
		 pg_catalog.has_table_privilege(current_user,'web_authentication_intents','TRIGGER'),
		pg_catalog.has_table_privilege(current_user,'web_session_token_custody','DELETE') OR
		 pg_catalog.has_table_privilege(current_user,'web_session_token_custody','TRUNCATE') OR
		 pg_catalog.has_table_privilege(current_user,'web_session_token_custody','REFERENCES') OR
		 pg_catalog.has_table_privilege(current_user,'web_session_token_custody','TRIGGER'),
		pg_catalog.has_table_privilege(current_user,'web_sessions','DELETE') OR
		 pg_catalog.has_table_privilege(current_user,'web_sessions','TRUNCATE') OR
		 pg_catalog.has_table_privilege(current_user,'web_sessions','REFERENCES') OR
		 pg_catalog.has_table_privilege(current_user,'web_sessions','TRIGGER')`).Scan(
		&role, &rowSecurity, &elevated, &intentUnsafe, &tokenUnsafe, &sessionUnsafe)
	if err != nil || role != "pqcscan_app" || rowSecurity != "on" || elevated || intentUnsafe || tokenUnsafe || sessionUnsafe {
		return ErrRuntimeUnavailable
	}
	return nil
}

func validatePlane(config webbff.Config, listener webdelivery.ListenerConfig, dependencies PlaneDependencies,
	plane webaccess.AuthenticationAccessPlane, gatewayMode webaccess.GatewayMode, gatewayID string) error {
	if config.Mode != webaccess.ModeProduction || config.PublicOrigin != listener.Origin ||
		config.IdentityOrganizationID != listener.OrganizationID || config.IdentityAccessPlane != plane ||
		config.CustodyName != sessioncustody.AdapterName || config.IntentStoreName != authintent.AdapterName ||
		config.ProviderName == "" || interfaceIsNil(dependencies.Provider) || interfaceIsNil(dependencies.Governance) ||
		interfaceIsNil(dependencies.SessionAuthority) || validateGateway(config.GatewayPolicy, listener.Origin, gatewayMode, gatewayID) != nil {
		return ErrInvalidConfiguration
	}
	descriptor := dependencies.Provider.Descriptor()
	if webaccess.ValidateIdentityProviderDescriptor(descriptor) != nil || descriptor.Name != config.ProviderName ||
		descriptor.Class != webaccess.ClassProduction || (descriptor.Protocol != webaccess.ProtocolOIDC &&
		descriptor.Protocol != webaccess.ProtocolSAMLBrokered) || providerProfile(descriptor.Protocol) != listener.Profile.PrimaryIdentity {
		return ErrInvalidConfiguration
	}
	if plane == webaccess.AuthenticationPlaneUser {
		dashboardDescriptor := webaccess.AdapterDescriptor{}
		if !interfaceIsNil(dependencies.DashboardReader) {
			dashboardDescriptor = dependencies.DashboardReader.Descriptor()
		}
		if config.AdministrationReaderName != "" || !interfaceIsNil(dependencies.AdministrationReader) ||
			config.DashboardReaderName == "" || interfaceIsNil(dependencies.DashboardReader) ||
			webaccess.ValidateAdapterDescriptor(dashboardDescriptor) != nil || dashboardDescriptor.Name != config.DashboardReaderName ||
			dashboardDescriptor.Class != webaccess.ClassProduction {
			return ErrInvalidConfiguration
		}
	} else if plane == webaccess.AuthenticationPlaneAdministration {
		administrationDescriptor := webaccess.AdapterDescriptor{}
		if !interfaceIsNil(dependencies.AdministrationReader) {
			administrationDescriptor = dependencies.AdministrationReader.Descriptor()
		}
		if config.DashboardReaderName != "" || !interfaceIsNil(dependencies.DashboardReader) ||
			config.AdministrationReaderName == "" || interfaceIsNil(dependencies.AdministrationReader) ||
			webaccess.ValidateAdapterDescriptor(administrationDescriptor) != nil || administrationDescriptor.Name != config.AdministrationReaderName ||
			administrationDescriptor.Class != webaccess.ClassProduction {
			return ErrInvalidConfiguration
		}
	} else {
		return ErrInvalidConfiguration
	}
	return nil
}

func validateGateway(policy webaccess.GatewayPolicy, rawOrigin string, mode webaccess.GatewayMode, gatewayID string) error {
	origin, err := url.Parse(rawOrigin)
	want := webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion, Mode: mode,
		AllowedHosts: []string{originHost(origin)}, AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}}
	if mode == webaccess.GatewayTrustedProxy {
		want.TrustedProxyIDs = []string{gatewayID}
	} else if mode != webaccess.GatewayDirectTLS || gatewayID != "" {
		return ErrInvalidConfiguration
	}
	if err != nil || origin == nil || !reflect.DeepEqual(policy, want) {
		return ErrInvalidConfiguration
	}
	return nil
}

func originHost(origin *url.URL) string {
	if origin == nil {
		return ""
	}
	return origin.Host
}

func providerProfile(protocol webaccess.IdentityProtocol) identityprofile.PrimaryIdentityProfile {
	switch protocol {
	case webaccess.ProtocolOIDC:
		return identityprofile.IdentityOIDC
	case webaccess.ProtocolSAMLBrokered:
		return identityprofile.IdentitySAMLBrokered
	default:
		return ""
	}
}

func buildPlane(organizationID string, listener webdelivery.ListenerConfig, config webbff.Config,
	dependencies PlaneDependencies, store *postgres.Store, material *vaulttransitkv.Store,
	sessionMaterial *vaulttransitkv.SessionStore, runtimeConfig Config) (*webbff.Handler, *webcustody.Reconciler, error) {
	intentScope := webaccess.AuthenticationIntentScope{SchemaVersion: webaccess.SchemaVersion,
		OrganizationID: organizationID, AccessPlane: config.IdentityAccessPlane,
		BrowserOrigin: listener.Origin, ProviderID: config.ProviderName}
	sessionScope := webaccess.SessionTokenCustodyScope{SchemaVersion: webaccess.SchemaVersion,
		OrganizationID: organizationID, AccessPlane: config.IdentityAccessPlane,
		BrowserOrigin: listener.Origin, ProviderID: config.ProviderName}
	intentLedger, err := postgres.NewProductionAuthenticationIntentLedger(store, intentScope)
	if err != nil {
		return nil, nil, err
	}
	intentStore, err := authintent.New(intentLedger, material, runtimeConfig.Now, runtimeConfig.IntentCleanupTimeout)
	if err != nil {
		return nil, nil, err
	}
	sessionLedger, err := postgres.NewProductionSessionTokenCustodyLedger(store, sessionScope)
	if err != nil {
		return nil, nil, err
	}
	tokenStore, err := sessioncustody.New(sessionLedger, sessionMaterial, runtimeConfig.Now,
		runtimeConfig.TokenOperationTimeout)
	if err != nil {
		return nil, nil, err
	}
	provider, err := newFrozenProvider(dependencies.Provider)
	if err != nil {
		return nil, nil, err
	}
	bffDependencies := webbff.Dependencies{Providers: []webaccess.IdentityProvider{provider},
		Custodies: []webaccess.TokenCustody{tokenStore}, IntentStores: []webaccess.AuthenticationIntentStore{intentStore},
		Sessions: store, SessionLocator: store, Governance: dependencies.Governance,
		SessionAuthority: dependencies.SessionAuthority, Now: runtimeConfig.Now}
	if dependencies.DashboardReader != nil {
		reader, err := newFrozenDashboardReader(dependencies.DashboardReader)
		if err != nil {
			return nil, nil, err
		}
		bffDependencies.DashboardReaders = []webbff.DashboardReader{reader}
	}
	if dependencies.AdministrationReader != nil {
		reader, err := newFrozenAdministrationReader(dependencies.AdministrationReader)
		if err != nil {
			return nil, nil, err
		}
		bffDependencies.AdministrationReaders = []webbff.AdministrationReader{reader}
	}
	handler, err := webbff.New(config, bffDependencies)
	if err != nil {
		return nil, nil, err
	}
	reconciler, err := webcustody.NewReconciler(webcustody.ReconcilerConfig{Profile: material,
		AuthenticationIntents: intentStore, SessionTokens: tokenStore,
		MaximumIntentBatch: runtimeConfig.MaximumIntentBatch, MaximumSessionBatch: runtimeConfig.MaximumSessionBatch,
		CycleTimeout: runtimeConfig.ReconciliationTimeout})
	if err != nil {
		return nil, nil, err
	}
	return handler, reconciler, nil
}

type joinedRunner struct {
	public, private *webcustody.Reconciler
	profileAge      time.Duration
	timeout         time.Duration
}

func newJoinedRunner(public, private *webcustody.Reconciler, timeout time.Duration) (*joinedRunner, error) {
	if public == nil || private == nil || public.MaximumProfileAge() == 0 ||
		public.MaximumProfileAge() != private.MaximumProfileAge() || timeout < time.Second || timeout > 30*time.Second {
		return nil, ErrInvalidConfiguration
	}
	return &joinedRunner{public: public, private: private, profileAge: public.MaximumProfileAge(), timeout: timeout}, nil
}

func (runner *joinedRunner) MaximumProfileAge() time.Duration {
	if runner == nil {
		return 0
	}
	return runner.profileAge
}
func (runner *joinedRunner) ProfileReady() bool {
	return runner != nil && runner.public.MaximumProfileAge() == runner.profileAge &&
		runner.private.MaximumProfileAge() == runner.profileAge && runner.public.ProfileReady() && runner.private.ProfileReady()
}
func (runner *joinedRunner) RunOnce(ctx context.Context, at time.Time) (webcustody.CycleResult, error) {
	if runner == nil || ctx == nil || ctx.Err() != nil || runner.public.MaximumProfileAge() != runner.profileAge ||
		runner.private.MaximumProfileAge() != runner.profileAge {
		return webcustody.CycleResult{}, webcustody.ErrCycleUnavailable
	}
	cycleContext, cancel := context.WithTimeout(ctx, runner.timeout)
	defer cancel()
	_, publicErr := runner.public.RunOnce(cycleContext, at)
	_, privateErr := runner.private.RunOnce(cycleContext, at)
	if publicErr != nil || privateErr != nil || !runner.ProfileReady() {
		return webcustody.CycleResult{}, webcustody.ErrCycleUnavailable
	}
	return webcustody.CycleResult{}, nil
}

type probeHandler struct {
	state *runtimeState
	next  http.Handler
}

func (handler *probeHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if handler == nil || handler.state == nil || interfaceIsNil(handler.next) || request == nil || request.URL == nil {
		writeProbeFailure(writer, http.StatusServiceUnavailable)
		return
	}
	if request.URL.Path != "/livez" && request.URL.Path != "/readyz" {
		handler.next.ServeHTTP(writer, request)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	if request.Method != http.MethodGet || request.URL.RawQuery != "" || request.URL.RawPath != "" ||
		request.ContentLength > 0 || len(request.TransferEncoding) != 0 || len(request.Header.Values("Cookie")) != 0 {
		writeProbeFailure(writer, http.StatusBadRequest)
		return
	}
	if request.URL.Path == "/livez" {
		if handler.state.running.Load() {
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		writeProbeFailure(writer, http.StatusServiceUnavailable)
		return
	}
	status := handler.state.supervisor.Status()
	if handler.state.running.Load() && status.Running && status.Ready {
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	writeProbeFailure(writer, http.StatusServiceUnavailable)
}

func writeProbeFailure(writer http.ResponseWriter, status int) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(`{"error":{"code":"service_unavailable","message":"the request could not be completed"}}`))
}

type frozenProvider struct {
	source     webaccess.IdentityProvider
	descriptor webaccess.IdentityProviderDescriptor
}

func newFrozenProvider(source webaccess.IdentityProvider) (*frozenProvider, error) {
	if interfaceIsNil(source) {
		return nil, ErrInvalidConfiguration
	}
	descriptor := source.Descriptor()
	if webaccess.ValidateIdentityProviderDescriptor(descriptor) != nil || descriptor.Class != webaccess.ClassProduction {
		return nil, ErrInvalidConfiguration
	}
	return &frozenProvider{source: source, descriptor: descriptor}, nil
}
func (provider *frozenProvider) Descriptor() webaccess.IdentityProviderDescriptor {
	return provider.descriptor
}
func (provider *frozenProvider) Begin(ctx context.Context,
	intent webaccess.AuthenticationIntent) (webaccess.AuthorizationPlan, error) {
	if provider == nil || ctx == nil || ctx.Err() != nil || provider.source.Descriptor() != provider.descriptor ||
		webaccess.ValidateAuthenticationIntent(intent) != nil || intent.ProviderID != provider.descriptor.Name {
		return webaccess.AuthorizationPlan{}, webaccess.ErrUnavailable
	}
	plan, err := provider.source.Begin(ctx, intent)
	if err != nil || webaccess.ValidateAuthorizationPlanForIntent(provider.descriptor, intent, plan) != nil {
		return webaccess.AuthorizationPlan{}, webaccess.ErrUnavailable
	}
	return plan, nil
}
func (provider *frozenProvider) Complete(ctx context.Context, intent webaccess.AuthenticationIntent,
	callback webaccess.AuthenticationCallback) (webaccess.AuthenticationResult, error) {
	if provider == nil || ctx == nil || ctx.Err() != nil || provider.source.Descriptor() != provider.descriptor ||
		webaccess.ValidateCallbackForProvider(provider.descriptor, intent, callback) != nil {
		return webaccess.AuthenticationResult{}, webaccess.ErrUnavailable
	}
	result, err := provider.source.Complete(ctx, intent, callback)
	if err != nil || webaccess.ValidateAuthenticationResultForProvider(provider.descriptor, result) != nil {
		return webaccess.AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	return result, nil
}
func (provider *frozenProvider) Logout(ctx context.Context, identity webaccess.ExternalIdentity,
	reference webaccess.CustodyReference) error {
	if provider == nil || ctx == nil || ctx.Err() != nil || provider.source.Descriptor() != provider.descriptor ||
		webaccess.ValidateExternalIdentity(identity) != nil || webaccess.ValidateCustodyReference(reference) != nil ||
		identity.ProviderID != provider.descriptor.Name || identity.Protocol != provider.descriptor.Protocol ||
		identity.Issuer != provider.descriptor.Issuer {
		return webaccess.ErrUnauthenticated
	}
	if err := provider.source.Logout(ctx, identity, reference); err != nil {
		return webaccess.ErrUnavailable
	}
	return nil
}

type frozenDashboardReader struct {
	source     webbff.DashboardReader
	descriptor webaccess.AdapterDescriptor
}

func newFrozenDashboardReader(source webbff.DashboardReader) (*frozenDashboardReader, error) {
	if interfaceIsNil(source) {
		return nil, ErrInvalidConfiguration
	}
	descriptor := source.Descriptor()
	if webaccess.ValidateAdapterDescriptor(descriptor) != nil || descriptor.Class != webaccess.ClassProduction {
		return nil, ErrInvalidConfiguration
	}
	return &frozenDashboardReader{source: source, descriptor: descriptor}, nil
}
func (reader *frozenDashboardReader) Descriptor() webaccess.AdapterDescriptor {
	return reader.descriptor
}
func (reader *frozenDashboardReader) Read(ctx context.Context, principal webaccess.GovernedPrincipal,
	request webbff.DashboardReadRequest) (webbff.DashboardReadResponse, error) {
	if reader == nil || ctx == nil || ctx.Err() != nil || reader.source.Descriptor() != reader.descriptor ||
		webaccess.ValidateGovernedPrincipal(principal) != nil ||
		webbff.ValidateDashboardReadRequest(request) != nil {
		return webbff.DashboardReadResponse{}, webaccess.ErrUnavailable
	}
	response, err := reader.source.Read(ctx, principal, request)
	if err != nil || webbff.ValidateDashboardReadResponse(response) != nil {
		return webbff.DashboardReadResponse{}, webaccess.ErrUnavailable
	}
	return response.DefensiveCopy(), nil
}

type frozenAdministrationReader struct {
	source     webbff.AdministrationReader
	descriptor webaccess.AdapterDescriptor
}

func newFrozenAdministrationReader(source webbff.AdministrationReader) (*frozenAdministrationReader, error) {
	if interfaceIsNil(source) {
		return nil, ErrInvalidConfiguration
	}
	descriptor := source.Descriptor()
	if webaccess.ValidateAdapterDescriptor(descriptor) != nil || descriptor.Class != webaccess.ClassProduction {
		return nil, ErrInvalidConfiguration
	}
	return &frozenAdministrationReader{source: source, descriptor: descriptor}, nil
}
func (reader *frozenAdministrationReader) Descriptor() webaccess.AdapterDescriptor {
	return reader.descriptor
}
func (reader *frozenAdministrationReader) Read(ctx context.Context, principal webaccess.GovernedPrincipal,
	request webbff.AdministrationReadRequest) (administration.StatusSnapshot, error) {
	if reader == nil || ctx == nil || ctx.Err() != nil || reader.source.Descriptor() != reader.descriptor ||
		webaccess.ValidateGovernedPrincipal(principal) != nil ||
		webbff.ValidateAdministrationReadRequest(request) != nil {
		return administration.StatusSnapshot{}, webaccess.ErrUnavailable
	}
	response, err := reader.source.Read(ctx, principal, request)
	if err != nil || administration.ValidateStatusSnapshot(response) != nil || response.Scope != request.Scope ||
		response.OrganizationID != request.OrganizationID {
		return administration.StatusSnapshot{}, webaccess.ErrUnavailable
	}
	return response.DefensiveCopy(), nil
}

func interfaceIsNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

func stopTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

var _ webaccess.IdentityProvider = (*frozenProvider)(nil)
var _ webbff.DashboardReader = (*frozenDashboardReader)(nil)
var _ webbff.AdministrationReader = (*frozenAdministrationReader)(nil)
var _ webcustody.CycleRunner = (*joinedRunner)(nil)
