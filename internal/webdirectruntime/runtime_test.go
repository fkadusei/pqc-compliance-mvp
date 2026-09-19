package webdirectruntime

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/example/pqcscan/internal/administration"
	authintent "github.com/example/pqcscan/internal/authintent/production"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/materialcustody/vaulttransitkv"
	"github.com/example/pqcscan/internal/providermanagement"
	sessioncustody "github.com/example/pqcscan/internal/sessioncustody/production"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
	"github.com/example/pqcscan/internal/webcustody"
	"github.com/example/pqcscan/internal/webdelivery"
)

type providerFixture struct {
	descriptor webaccess.IdentityProviderDescriptor
	mutate     bool
	calls      atomic.Int32
}

func (provider *providerFixture) Descriptor() webaccess.IdentityProviderDescriptor {
	if provider.mutate {
		changed := provider.descriptor
		changed.Name = "changed-provider"
		return changed
	}
	return provider.descriptor
}
func (provider *providerFixture) Begin(_ context.Context,
	intent webaccess.AuthenticationIntent) (webaccess.AuthorizationPlan, error) {
	provider.calls.Add(1)
	authorizationURL, _ := webaccess.NewAuthorizationURL(provider.descriptor.AuthorizationOrigin + "/authorize?state=" +
		url.QueryEscape(intent.State.Reveal()))
	return webaccess.AuthorizationPlan{ProviderID: provider.descriptor.Name, AuthorizationURL: authorizationURL,
		RequestID: intent.RequestID}, nil
}
func (provider *providerFixture) Complete(_ context.Context, _ webaccess.AuthenticationIntent,
	callback webaccess.AuthenticationCallback) (webaccess.AuthenticationResult, error) {
	provider.calls.Add(1)
	subject, _ := webaccess.NewSensitiveValue("subject-001")
	access, _ := webaccess.NewSensitiveValue("access-token-direct-runtime-canary")
	refresh, _ := webaccess.NewSensitiveValue("refresh-token-direct-runtime-canary")
	return webaccess.AuthenticationResult{Identity: webaccess.ExternalIdentity{ProviderID: provider.descriptor.Name,
		Protocol: provider.descriptor.Protocol, Issuer: provider.descriptor.Issuer, Subject: subject,
		AuthenticatedAt: callback.ReceivedAt, Strength: webaccess.StrengthAAL2},
		Tokens: webaccess.TokenBundle{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
			Scopes: []string{"openid"}, ExpiresAt: callback.ReceivedAt.Add(time.Hour)}}, nil
}
func (provider *providerFixture) Logout(context.Context, webaccess.ExternalIdentity, webaccess.CustodyReference) error {
	provider.calls.Add(1)
	return nil
}

type principalFixture struct {
	principal webaccess.GovernedPrincipal
}

func (fixture principalFixture) Resolve(context.Context, webaccess.ExternalIdentity) (webaccess.GovernedPrincipal, error) {
	return fixture.principal, nil
}
func (fixture principalFixture) ResolveSession(context.Context, string, string) (webaccess.GovernedPrincipal, error) {
	return fixture.principal, nil
}

type dashboardFixture struct {
	descriptor webaccess.AdapterDescriptor
	mutate     bool
	calls      atomic.Int32
}

func (reader *dashboardFixture) Descriptor() webaccess.AdapterDescriptor {
	if reader.mutate {
		return webaccess.AdapterDescriptor{Name: "changed-reader", Class: webaccess.ClassProduction}
	}
	return reader.descriptor
}
func (reader *dashboardFixture) Read(context.Context, webaccess.GovernedPrincipal,
	webbff.DashboardReadRequest) (webbff.DashboardReadResponse, error) {
	reader.calls.Add(1)
	return webbff.DashboardReadResponse{StatusCode: http.StatusOK, Body: []byte(`{"schema_version":"test"}`)}, nil
}

type administrationFixture struct {
	descriptor webaccess.AdapterDescriptor
	mutate     bool
	now        time.Time
}

func (reader *administrationFixture) Descriptor() webaccess.AdapterDescriptor {
	if reader.mutate {
		return webaccess.AdapterDescriptor{Name: "changed-reader", Class: webaccess.ClassProduction}
	}
	return reader.descriptor
}
func (reader *administrationFixture) Read(_ context.Context, _ webaccess.GovernedPrincipal,
	request webbff.AdministrationReadRequest) (administration.StatusSnapshot, error) {
	return administration.BuildOrganizationStatusSnapshot(request.OrganizationID, reader.now,
		administration.OrganizationStatusFacts{AuditAvailable: true})
}

type admissionFixture struct{}

func (admissionFixture) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-direct-provider-admission", Class: webaccess.ClassProduction}
}
func (admissionFixture) AdmitProviderIngress(context.Context, webaccess.OpaqueValue,
	providermanagement.IngressOperation, time.Time) (providermanagement.IngressDecision, error) {
	return providermanagement.IngressDecision{Allowed: true}, nil
}

type unusedVaultTransport struct{}

func (unusedVaultTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("vault unavailable")
}

func TestDirectRuntimeConstructionJoinsExactProductionPlanes(t *testing.T) {
	config, cleanup := validConfig(t)
	defer cleanup()
	runtime, err := New(config)
	if err != nil || runtime == nil || runtime.Status() != (RuntimeStatus{}) {
		t.Fatalf("runtime=%T status=%+v error=%v", runtime, runtime.Status(), err)
	}
	if runtime.material != config.Material || runtime.supervisor == nil || runtime.pair == nil {
		t.Fatal("runtime did not retain the exact joined graph")
	}
}

func TestAuthenticatedGatewayRuntimeUsesSameJoinedAuthorityWithoutDirectFallback(t *testing.T) {
	config, cleanup := validConfig(t)
	defer cleanup()
	_, publicRoots := serverTLSWithRoots(t, 3001)
	_, privateRoots := serverTLSWithRoots(t, 3002)
	config.PublicTLS.ClientAuth, config.PublicTLS.ClientCAs = tls.RequireAndVerifyClientCert, publicRoots
	config.PrivateTLS.ClientAuth, config.PrivateTLS.ClientCAs = tls.RequireAndVerifyClientCert, privateRoots
	peers := webdelivery.GatewayPeers{PublicUser: webdelivery.GatewayPeerConfig{SchemaVersion: webdelivery.SchemaVersion,
		GatewayID: "gateway-public", SPIFFEID: "spiffe://pqcscan.example/gateways/public",
		CertificateSHA384Hex: []string{strings.Repeat("a", 96)}},
		PrivateAdmin: webdelivery.GatewayPeerConfig{SchemaVersion: webdelivery.SchemaVersion,
			GatewayID: "gateway-private", SPIFFEID: "spiffe://pqcscan.example/gateways/private",
			CertificateSHA384Hex: []string{strings.Repeat("b", 96)}}}
	config.PublicBFF.GatewayPolicy = webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion,
		Mode: webaccess.GatewayTrustedProxy, AllowedHosts: config.PublicBFF.GatewayPolicy.AllowedHosts,
		AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}, TrustedProxyIDs: []string{"gateway-public"}}
	config.PrivateBFF.GatewayPolicy = webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion,
		Mode: webaccess.GatewayTrustedProxy, AllowedHosts: config.PrivateBFF.GatewayPolicy.AllowedHosts,
		AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}, TrustedProxyIDs: []string{"gateway-private"}}
	runtime, err := NewAuthenticatedGateway(config, peers)
	if err != nil || runtime == nil {
		t.Fatalf("runtime=%T error=%v", runtime, err)
	}
	if _, err := New(config); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("gateway configuration entered direct profile: %v", err)
	}
	config.PublicBFF.GatewayPolicy.TrustedProxyIDs = []string{"gateway-substituted"}
	if _, err := NewAuthenticatedGateway(config, peers); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("substituted gateway entered runtime: %v", err)
	}
}

func TestDirectRuntimeRejectsPlaneAuthorityAndAdapterSubstitution(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"organization": func(config *Config) { config.PublicBFF.IdentityOrganizationID = "org-other" },
		"gateway":      func(config *Config) { config.PublicBFF.GatewayPolicy.Mode = webaccess.GatewayTrustedProxy },
		"plane":        func(config *Config) { config.PrivateBFF.IdentityAccessPlane = webaccess.AuthenticationPlaneUser },
		"custody":      func(config *Config) { config.PublicBFF.CustodyName = "other-custody" },
		"intent":       func(config *Config) { config.PrivateBFF.IntentStoreName = "other-intents" },
		"provider":     func(config *Config) { config.PublicBFF.ProviderName = "other-provider" },
		"profile": func(config *Config) {
			config.PublicListener.Profile.PrimaryIdentity = identityprofile.IdentityLocalManaged
		},
		"public admin reader": func(config *Config) {
			config.PublicBFF.AdministrationReaderName = config.PrivateBFF.AdministrationReaderName
		},
		"private dashboard reader": func(config *Config) {
			config.PrivateBFF.DashboardReaderName = config.PublicBFF.DashboardReaderName
		},
		"evaluation provider": func(config *Config) {
			config.Public.Provider.(*providerFixture).descriptor.Class = webaccess.ClassEvaluation
		},
		"evaluation reader": func(config *Config) {
			config.Public.DashboardReader.(*dashboardFixture).descriptor.Class = webaccess.ClassEvaluation
		},
		"missing governance": func(config *Config) { config.Private.Governance = nil },
		"shutdown too short": func(config *Config) { config.RuntimeShutdownTimeout = 100 * time.Millisecond },
	} {
		t.Run(name, func(t *testing.T) {
			config, cleanup := validConfig(t)
			defer cleanup()
			mutate(&config)
			if _, err := New(config); !errors.Is(err, ErrInvalidConfiguration) {
				t.Fatalf("unsafe configuration error=%v", err)
			}
		})
	}
}

func TestFrozenProviderAndReadersCloseDescriptorMutation(t *testing.T) {
	config, cleanup := validConfig(t)
	defer cleanup()
	provider := config.Public.Provider.(*providerFixture)
	frozen, err := newFrozenProvider(provider)
	if err != nil {
		t.Fatal(err)
	}
	intent := testIntent(t, provider.descriptor.Name, testNow())
	provider.mutate = true
	if _, err := frozen.Begin(t.Context(), intent); !errors.Is(err, webaccess.ErrUnavailable) || provider.calls.Load() != 0 {
		t.Fatalf("mutable provider error=%v calls=%d", err, provider.calls.Load())
	}
	dashboard := config.Public.DashboardReader.(*dashboardFixture)
	frozenDashboard, _ := newFrozenDashboardReader(dashboard)
	dashboard.mutate = true
	request := webbff.DashboardReadRequest{SchemaVersion: webbff.DashboardReadSchemaVersion,
		Operation: webbff.DashboardPortfolioSummary, OrganizationID: "org-direct"}
	if _, err := frozenDashboard.Read(t.Context(), principal(false), request); !errors.Is(err, webaccess.ErrUnavailable) || dashboard.calls.Load() != 0 {
		t.Fatalf("mutable dashboard error=%v calls=%d", err, dashboard.calls.Load())
	}
	admin := config.Private.AdministrationReader.(*administrationFixture)
	frozenAdmin, _ := newFrozenAdministrationReader(admin)
	admin.mutate = true
	if _, err := frozenAdmin.Read(t.Context(), principal(true), webbff.AdministrationReadRequest{
		SchemaVersion: webbff.AdministrationReadSchemaVersion, Scope: administration.ScopeOrganization,
		OrganizationID: "org-direct"}); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("mutable administration error=%v", err)
	}
}

func TestDirectRuntimeFailureStopsBothPlanesDestroysVaultAndCannotRestart(t *testing.T) {
	config, cleanup := validConfig(t)
	defer cleanup()
	runtime, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	publicListener := failingListener{address: staticAddress(config.PublicListener.ListenAddress)}
	privateListener := failingListener{address: staticAddress(config.PrivateListener.ListenAddress)}
	if err := runtime.Serve(t.Context(), publicListener, privateListener); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("runtime failure error=%v", err)
	}
	if runtime.Status() != (RuntimeStatus{}) || config.Material.Ready() {
		t.Fatalf("status=%+v material-ready=%t", runtime.Status(), config.Material.Ready())
	}
	if err := runtime.ListenAndServe(t.Context()); !errors.Is(err, ErrAlreadyServed) {
		t.Fatalf("second serve error=%v", err)
	}
}

type readyRunner struct{ ready atomic.Bool }

func (*readyRunner) MaximumProfileAge() time.Duration { return 5 * time.Second }
func (runner *readyRunner) ProfileReady() bool        { return runner.ready.Load() }
func (runner *readyRunner) RunOnce(context.Context, time.Time) (webcustody.CycleResult, error) {
	runner.ready.Store(true)
	return webcustody.CycleResult{}, nil
}

func TestProbeHandlerProjectsOnlyCurrentJoinedReadiness(t *testing.T) {
	runner := &readyRunner{}
	supervisor, err := webcustody.NewSupervisor(webcustody.SupervisorConfig{Runner: runner,
		PollInterval: 100 * time.Millisecond, InitialErrorBackoff: 100 * time.Millisecond,
		MaximumErrorBackoff: 200 * time.Millisecond, ShutdownGrace: 100 * time.Millisecond,
		ShutdownAbortWait: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	state := &runtimeState{supervisor: supervisor}
	state.running.Store(true)
	var forwarded atomic.Int32
	handler := &probeHandler{state: state, next: http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		forwarded.Add(1)
		writer.WriteHeader(http.StatusAccepted)
	})}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- supervisor.Serve(ctx) }()
	deadline := time.Now().Add(time.Second)
	for !supervisor.Status().Ready && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	for path, status := range map[string]int{"/livez": http.StatusNoContent, "/readyz": http.StatusNoContent, "/other": http.StatusAccepted} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://users.example.test"+path, nil))
		if response.Code != status {
			t.Fatalf("path=%s status=%d want=%d", path, response.Code, status)
		}
	}
	badMethod := httptest.NewRecorder()
	handler.ServeHTTP(badMethod, httptest.NewRequest(http.MethodPost, "https://users.example.test/readyz", nil))
	withCookie := httptest.NewRecorder()
	cookieRequest := httptest.NewRequest(http.MethodGet, "https://users.example.test/readyz", nil)
	cookieRequest.Header.Set("Cookie", "session=not-authority")
	handler.ServeHTTP(withCookie, cookieRequest)
	if badMethod.Code != http.StatusBadRequest || withCookie.Code != http.StatusBadRequest || forwarded.Load() != 1 {
		t.Fatalf("bad-method=%d cookie=%d forwarded=%d", badMethod.Code, withCookie.Code, forwarded.Load())
	}
	runner.ready.Store(false)
	unready := httptest.NewRecorder()
	handler.ServeHTTP(unready, httptest.NewRequest(http.MethodGet, "https://users.example.test/readyz", nil))
	if unready.Code != http.StatusServiceUnavailable || strings.Contains(unready.Body.String(), "tenant") {
		t.Fatalf("unready status=%d body=%s", unready.Code, unready.Body.String())
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func validConfig(t *testing.T) (Config, func()) {
	t.Helper()
	now := testNow()
	database, err := sql.Open("pgx", "postgres://invalid@127.0.0.1:1/invalid?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	material, err := vaulttransitkv.New(vaulttransitkv.Config{BaseURL: "https://vault.example",
		AuthMount: "pqcscan-cert", Role: "pqcscan-web", TransitMount: "transit", TransitKey: "pqcscan-web-material",
		KVMount: "secret", KVPathPrefix: "pqcscan/web", ExpectedTokenPolicies: []string{"default", "pqcscan-web-custody"},
		MaximumPreflightAge: 2 * time.Minute, RequestTimeout: time.Second,
		MaximumResponseBytes: vaulttransitkv.DefaultMaximumResponseBytes, TokenRefreshBefore: 5 * time.Second},
		unusedVaultTransport{}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	publicListener := listenerConfig("public-direct", "127.0.0.1:18443", "https://127.0.0.1:18443",
		identityprofile.DeploymentProductionUser, identityprofile.IdentityOIDC)
	privateListener := listenerConfig("private-direct", "127.0.0.1:19443", "https://127.0.0.1:19443",
		identityprofile.DeploymentProductionAdmin, identityprofile.IdentityOIDC)
	publicTLS := serverTLS(t, 1001)
	privateTLS := serverTLS(t, 1002)
	publicProvider := productionProvider("user-oidc")
	privateProvider := productionProvider("admin-oidc")
	publicReader := &dashboardFixture{descriptor: webaccess.AdapterDescriptor{Name: "production-dashboard", Class: webaccess.ClassProduction}}
	privateReader := &administrationFixture{descriptor: webaccess.AdapterDescriptor{Name: "production-administration", Class: webaccess.ClassProduction}, now: now}
	providerBoundary, err := webbff.NewProductionProviderBoundary(webbff.ProductionProviderBoundaryConfig{
		PrivateOrigin: privateListener.Origin, OrganizationID: "org-direct", RequestTimeout: 2 * time.Second},
		admissionFixture{}, http.NotFoundHandler(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	config := Config{OrganizationID: "org-direct", Database: database, Material: material,
		PublicListener: publicListener, PrivateListener: privateListener, PublicTLS: publicTLS, PrivateTLS: privateTLS,
		PublicBFF: bffConfig(publicListener.Origin, publicProvider.descriptor.Name, webaccess.AuthenticationPlaneUser,
			publicReader.descriptor.Name),
		PrivateBFF: bffConfig(privateListener.Origin, privateProvider.descriptor.Name,
			webaccess.AuthenticationPlaneAdministration, privateReader.descriptor.Name),
		Public: PlaneDependencies{Provider: publicProvider, DashboardReader: publicReader,
			Governance: principalFixture{principal(false)}, SessionAuthority: principalFixture{principal(false)}},
		Private: PlaneDependencies{Provider: privateProvider, AdministrationReader: privateReader,
			Governance: principalFixture{principal(true)}, SessionAuthority: principalFixture{principal(true)}},
		PrivateProviders: providerBoundary, IntentCleanupTimeout: time.Second, TokenOperationTimeout: time.Second,
		ReconciliationTimeout: 2 * time.Second, MaximumIntentBatch: 10, MaximumSessionBatch: 10,
		Supervisor: SupervisorSettings{PollInterval: time.Second, InitialErrorBackoff: 100 * time.Millisecond,
			MaximumErrorBackoff: 200 * time.Millisecond, ShutdownGrace: 100 * time.Millisecond,
			ShutdownAbortWait: 100 * time.Millisecond, Jitter: func(value time.Duration) time.Duration { return value },
			Observer: webcustody.ObserverFunc(func(webcustody.LifecycleEvent) {})},
		RuntimeShutdownTimeout: 2 * time.Second, DatabasePreflightTimeout: time.Second,
		Now: func() time.Time { return now }}
	return config, func() { material.Destroy(); _ = database.Close() }
}

func listenerConfig(id, address, origin string, deployment identityprofile.DeploymentProfile,
	primary identityprofile.PrimaryIdentityProfile) webdelivery.ListenerConfig {
	return webdelivery.ListenerConfig{SchemaVersion: webdelivery.SchemaVersion, ListenerID: id,
		OrganizationID: "org-direct", ListenAddress: address, Origin: origin,
		Profile: identityprofile.Contract{SchemaVersion: identityprofile.SchemaVersion, Deployment: deployment,
			PrimaryIdentity: primary, MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline,
			Activation: identityprofile.ActivationProductionActive},
		ReadHeaderTimeout: time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
		IdleTimeout: 10 * time.Second, ShutdownTimeout: time.Second, MaximumHeaderBytes: 8 << 10}
}

func bffConfig(origin, provider string, plane webaccess.AuthenticationAccessPlane, reader string) webbff.Config {
	config := webbff.Config{Mode: webaccess.ModeProduction, PublicOrigin: origin,
		GatewayPolicy: webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion, Mode: webaccess.GatewayDirectTLS,
			AllowedHosts: []string{strings.TrimPrefix(origin, "https://")}, AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}},
		ProviderName: provider, CustodyName: sessioncustody.AdapterName, IntentStoreName: authintent.AdapterName,
		IdentityOrganizationID: "org-direct", IdentityAccessPlane: plane, IntentTTL: time.Minute,
		SessionPolicy: webaccess.SessionPolicy{IdleTTL: 5 * time.Minute, AbsoluteTTL: time.Hour}}
	if plane == webaccess.AuthenticationPlaneUser {
		config.DashboardReaderName = reader
		config.DefaultReturnRoute = "portfolio"
		config.ReturnRoutes = map[string]string{"portfolio": "/"}
	} else {
		config.AdministrationReaderName = reader
		config.DefaultReturnRoute = webbff.AdministrationReturnRoute
		config.ReturnRoutes = map[string]string{webbff.AdministrationReturnRoute: webbff.AdministrationPath}
	}
	return config
}

func productionProvider(name string) *providerFixture {
	return &providerFixture{descriptor: webaccess.IdentityProviderDescriptor{Name: name, Class: webaccess.ClassProduction,
		Protocol: webaccess.ProtocolOIDC, Issuer: "https://idp.example.test", AuthorizationOrigin: "https://idp.example.test"}}
}

func principal(admin bool) webaccess.GovernedPrincipal {
	role := webaccess.RoleSecurityAnalyst
	if admin {
		role = webaccess.RoleOrganizationAdministrator
	}
	return webaccess.GovernedPrincipal{OrganizationID: "org-direct", Subject: "subject-001",
		Roles: []webaccess.Role{role}, RevocationVersion: 1}
}

func testIntent(t *testing.T, provider string, now time.Time) webaccess.AuthenticationIntent {
	t.Helper()
	state, stateDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	nonce, nonceDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	_, bindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	verifier, challenge, _ := webaccess.IssuePKCE()
	return webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: provider,
		RequestID: "request-001", CallbackID: "oidc-callback", ReturnRouteID: "portfolio", State: state,
		StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest, LoginBinding: bindingDigest,
		CodeVerifier: verifier, CodeChallenge: challenge, RequestedAt: now, ExpiresAt: now.Add(time.Minute)}
}

func serverTLS(t *testing.T, serial int64) *tls.Config {
	config, _ := serverTLSWithRoots(t, serial)
	return config
}

func serverTLSWithRoots(t *testing.T, serial int64) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(certificate)
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos: []string{"h2", "http/1.1"}}, roots
}

type staticAddress string

func (address staticAddress) Network() string { return "tcp" }
func (address staticAddress) String() string  { return string(address) }

type failingListener struct{ address net.Addr }

func (listener failingListener) Accept() (net.Conn, error) {
	return nil, errors.New("listener unavailable")
}
func (listener failingListener) Close() error   { return nil }
func (listener failingListener) Addr() net.Addr { return listener.address }

func testNow() time.Time { return time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC) }
