package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/example/pqcscan/internal/app"
	localintentmemory "github.com/example/pqcscan/internal/authintent/localmemory"
	intentmemory "github.com/example/pqcscan/internal/authintent/memory"
	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/identityprovider/oidc"
	custodymemory "github.com/example/pqcscan/internal/sessioncustody/memory"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/transporttls"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webapp"
	"github.com/example/pqcscan/internal/webbff"
	"github.com/example/pqcscan/internal/webgovernance"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type runtimeComposition struct {
	handler   http.Handler
	tlsConfig *tls.Config
	database  *sql.DB
}

func buildRuntime(ctx context.Context, config fileConfig, secrets runtimeSecrets) (*runtimeComposition, error) {
	if ctx == nil || ctx.Err() != nil || validateFileConfig(config) != nil || secrets.PostgresDSN == "" || len(secrets.ControlPlaneToken.Reveal()) < 32 ||
		len(secrets.PlatformControlPlaneToken.Reveal()) < 32 || secrets.ControlPlaneToken.Reveal() == secrets.PlatformControlPlaneToken.Reveal() ||
		(config.IdentityProfile == oidcIdentityProfile && len(secrets.OIDCClientSecret.Reveal()) < 1) {
		return nil, errors.New("pqcscan-web runtime: configuration unavailable")
	}
	database, err := sql.Open("pgx", secrets.PostgresDSN)
	if err != nil {
		return nil, errors.New("pqcscan-web runtime: PostgreSQL unavailable")
	}
	database.SetMaxOpenConns(8)
	database.SetMaxIdleConns(2)
	database.SetConnMaxLifetime(30 * time.Minute)
	connectContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := database.PingContext(connectContext); err != nil {
		database.Close()
		return nil, errors.New("pqcscan-web runtime: PostgreSQL unavailable")
	}
	store, err := postgres.New(database)
	if err != nil {
		database.Close()
		return nil, errors.New("pqcscan-web runtime: session store unavailable")
	}

	static, err := webapp.LoadStatic(webapp.StaticConfig{Root: config.Static.Directory, MaximumFiles: config.Static.MaximumFiles,
		MaximumFileBytes: config.Static.MaximumFileBytes, MaximumTotalBytes: config.Static.MaximumTotalBytes})
	if err != nil {
		database.Close()
		return nil, errors.New("pqcscan-web runtime: static application unavailable")
	}
	serverHost, _, _ := net.SplitHostPort(config.ListenAddress)
	serverTLS, err := transporttls.LoadBrowserServer(config.TLS.CertificateFile, config.TLS.PrivateKeyFile, serverHost, time.Now)
	if err != nil {
		database.Close()
		return nil, errors.New("pqcscan-web runtime: browser TLS unavailable")
	}

	controlClient, err := controlPlaneHTTPClient(config.ControlPlane)
	if err != nil {
		database.Close()
		return nil, errors.New("pqcscan-web runtime: control-plane transport unavailable")
	}
	dashboard, err := webbff.NewEvaluationDashboardReader(webbff.EvaluationDashboardReaderConfig{OrganizationID: config.ControlPlane.OrganizationID,
		BaseURL: config.ControlPlane.BaseURL, Credential: secrets.ControlPlaneToken, MaximumBodyBytes: config.ControlPlane.MaximumBodyBytes}, controlClient)
	if err != nil {
		database.Close()
		return nil, errors.New("pqcscan-web runtime: dashboard reader unavailable")
	}
	administrationReader, err := webbff.NewEvaluationControlPlaneAdministrationReader(webbff.EvaluationControlPlaneAdministrationReaderConfig{
		OrganizationID: config.ControlPlane.OrganizationID, BaseURL: config.ControlPlane.BaseURL, Credential: secrets.ControlPlaneToken,
		PlatformCredential:           secrets.PlatformControlPlaneToken,
		IdentityConfigurationVersion: webConfigSchemaVersion, ProductVersion: app.Version,
		MaximumBodyBytes: 32 << 10, Now: time.Now}, controlClient)
	if err != nil {
		database.Close()
		return nil, errors.New("pqcscan-web runtime: administration reader unavailable")
	}

	policy := webaccess.SessionPolicy{IdleTTL: time.Duration(config.Session.IdleTTLSeconds) * time.Second,
		AbsoluteTTL: time.Duration(config.Session.AbsoluteTTLSeconds) * time.Second}
	bffConfig := webbff.Config{Mode: webaccess.ModeEvaluation, PublicOrigin: config.PublicOrigin,
		GatewayPolicy: webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion, Mode: webaccess.GatewayDirectTLS,
			AllowedHosts: []string{config.ListenAddress}, AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}},
		DashboardReaderName: webbff.EvaluationDashboardReaderName, AdministrationReaderName: webbff.EvaluationControlPlaneAdministrationReaderName,
		DefaultReturnRoute: "portfolio", ReturnRoutes: map[string]string{"portfolio": "/", webbff.AdministrationReturnRoute: webbff.AdministrationPath},
		SessionPolicy: policy}
	dependencies := webbff.Dependencies{DashboardReaders: []webbff.DashboardReader{dashboard}, AdministrationReaders: []webbff.AdministrationReader{administrationReader},
		Sessions: store, SessionLocator: store, Now: time.Now}
	if config.IdentityProfile == oidcIdentityProfile {
		oidcClient, clientErr := rootHTTPClient(config.OIDC.ServerCAFile, config.OIDC.ServerName, time.Duration(config.OIDC.RequestTimeoutSeconds)*time.Second)
		if clientErr != nil {
			database.Close()
			return nil, errors.New("pqcscan-web runtime: OIDC transport unavailable")
		}
		strength, _ := authenticationStrength(config.OIDC.AuthenticationStrength)
		provider, providerErr := oidc.New(ctx, oidc.Config{Name: oidc.AdapterName, Issuer: config.OIDC.Issuer,
			AuthorizationEndpoint: config.OIDC.AuthorizationEndpoint, TokenEndpoint: config.OIDC.TokenEndpoint, JWKSURI: config.OIDC.JWKSURI,
			ClientID: config.OIDC.ClientID, ClientSecret: secrets.OIDCClientSecret, RedirectURI: config.OIDC.RedirectURI,
			Scopes: append([]string(nil), config.OIDC.Scopes...), SupportedSigningAlgorithms: append([]string(nil), config.OIDC.SupportedSigningAlgorithms...), Strength: strength}, oidcClient, time.Now)
		if providerErr != nil {
			database.Close()
			return nil, errors.New("pqcscan-web runtime: OIDC provider unavailable")
		}
		roles, _ := parseRoles(config.Governance.Roles)
		principal := webaccess.GovernedPrincipal{OrganizationID: config.ControlPlane.OrganizationID, Subject: config.Governance.ApplicationSubject,
			Roles: roles, RevocationVersion: config.Governance.RevocationVersion}
		governance, governanceErr := webgovernance.NewStaticEvaluationResolver(webaccess.ModeEvaluation, []webgovernance.Mapping{{ProviderID: oidc.AdapterName,
			Issuer: config.OIDC.Issuer, ProviderSubject: config.Governance.ProviderSubject, Principal: principal}})
		if governanceErr != nil {
			database.Close()
			return nil, errors.New("pqcscan-web runtime: governance mapping unavailable")
		}
		intents, intentErr := intentmemory.New(config.Session.MaximumPendingIntents)
		custody, custodyErr := custodymemory.New(config.Session.MaximumCustodyEntries, time.Now)
		if intentErr != nil || custodyErr != nil {
			database.Close()
			return nil, errors.New("pqcscan-web runtime: authentication state unavailable")
		}
		bffConfig.ProviderName = oidc.AdapterName
		bffConfig.CustodyName = custodymemory.AdapterName
		bffConfig.IntentStoreName = intentmemory.AdapterName
		bffConfig.IntentTTL = time.Duration(config.Session.IntentTTLSeconds) * time.Second
		dependencies.Providers = []webaccess.IdentityProvider{provider}
		dependencies.Custodies = []webaccess.TokenCustody{custody}
		dependencies.IntentStores = []webaccess.AuthenticationIntentStore{intents}
		dependencies.Governance = governance
		dependencies.SessionAuthority = governance
	} else {
		provider, providerErr := localpassword.New(webaccess.ModeEvaluation, store)
		forms, formErr := localintentmemory.New(config.LocalIdentity.MaximumPendingForms)
		if providerErr != nil || formErr != nil {
			database.Close()
			return nil, errors.New("pqcscan-web runtime: local identity unavailable")
		}
		bffConfig.ProviderName = localpassword.AdapterName
		bffConfig.LocalFormStoreName = localintentmemory.AdapterName
		bffConfig.LocalFormTTL = time.Duration(config.LocalIdentity.FormTTLSeconds) * time.Second
		bffConfig.LocalMaximumConcurrent = config.LocalIdentity.MaximumConcurrent
		bffConfig.LocalOrganizationID = config.LocalIdentity.OrganizationID
		dependencies.LocalProviders = []webbff.LocalIdentityProvider{provider}
		dependencies.LocalFormStores = []webaccess.LocalFormIntentStore{forms}
	}
	bff, err := webbff.New(bffConfig, dependencies)
	if err != nil {
		database.Close()
		return nil, errors.New("pqcscan-web runtime: BFF unavailable")
	}
	application, err := webapp.New(bff, static, func(readyContext context.Context) bool { return database.PingContext(readyContext) == nil })
	if err != nil {
		database.Close()
		return nil, errors.New("pqcscan-web runtime: composition unavailable")
	}
	return &runtimeComposition{handler: application, tlsConfig: serverTLS, database: database}, nil
}

func (runtime *runtimeComposition) Close() error {
	if runtime == nil || runtime.database == nil {
		return nil
	}
	return runtime.database.Close()
}

func rootHTTPClient(caFile, serverName string, timeout time.Duration) (*http.Client, error) {
	if timeout < time.Second || timeout > 30*time.Second {
		return nil, webaccess.ErrInvalidContract
	}
	config, err := transporttls.LoadRootClient(caFile, serverName)
	if err != nil {
		return nil, err
	}
	transport, err := transporttls.NewRootHTTPTransport(config)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: transport, Timeout: timeout}, nil
}

func controlPlaneHTTPClient(config controlPlaneFileConfig) (*http.Client, error) {
	timeout := time.Duration(config.RequestTimeoutSeconds) * time.Second
	parsed, err := url.Parse(config.BaseURL)
	if err != nil || timeout < time.Second || timeout > 30*time.Second {
		return nil, webaccess.ErrInvalidContract
	}
	if parsed.Scheme == "https" {
		return rootHTTPClient(config.ServerCAFile, config.ServerName, timeout)
	}
	if parsed.Scheme != "http" || !config.AllowPlaintextLoopback || parsed.Hostname() != "127.0.0.1" {
		return nil, webaccess.ErrInvalidContract
	}
	return &http.Client{Transport: &http.Transport{Proxy: nil, MaxIdleConns: 8, MaxIdleConnsPerHost: 4,
		IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: timeout}, Timeout: timeout}, nil
}
