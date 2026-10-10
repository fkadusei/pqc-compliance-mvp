package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/controlplane"
	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/transporttls"
	_ "github.com/jackc/pgx/v5/stdlib"
)

const maxCredentialFileBytes = 1 << 20

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type serviceConfig struct {
	listenAddress         string
	dsn                   string
	issuerDSN             string
	receiverDSN           string
	authenticator         controlplane.Authenticator
	workloadAuthenticator controlplane.WorkloadAuthenticator
	tlsConfig             *tls.Config
	compatibility         execution.CompatibilityPolicy
	maxBodyBytes          int64
	maxJobAttempts        uint64
	githubDiscoveryHooks  []discovery.GitHubHook
	githubWebhookSecrets  discovery.WebhookSecretResolver
	discoveryMaxInFlight  int
	discoveryRateLimit    int
	discoveryRateWindow   time.Duration
}

func run(ctx context.Context, output io.Writer) error {
	config, err := loadConfig()
	if err != nil {
		return err
	}
	if destroyer, ok := config.githubWebhookSecrets.(interface{ Destroy() }); ok {
		defer destroyer.Destroy()
	}
	database, err := sql.Open("pgx", config.dsn)
	if err != nil {
		return fmt.Errorf("open PostgreSQL runtime connection: %w", err)
	}
	defer database.Close()
	database.SetMaxOpenConns(16)
	database.SetMaxIdleConns(4)
	database.SetConnMaxLifetime(30 * time.Minute)
	connectContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := database.PingContext(connectContext); err != nil {
		return fmt.Errorf("connect to PostgreSQL runtime database: %w", err)
	}
	issuer, err := postgres.OpenJobIssuerDatabase(config.issuerDSN)
	if err != nil {
		return err
	}
	defer issuer.Close()
	receiver, err := postgres.OpenResultReceiverDatabase(config.receiverDSN)
	if err != nil {
		return err
	}
	defer receiver.Close()
	for _, pool := range []*sql.DB{issuer, receiver} {
		pool.SetMaxOpenConns(8)
		pool.SetMaxIdleConns(2)
		pool.SetConnMaxLifetime(30 * time.Minute)
	}
	store, err := postgres.NewWithCreationDatabases(connectContext, database, issuer, receiver)
	if err != nil {
		return err
	}
	var discoveryHandler http.Handler
	var discoveryMetrics *discovery.HTTPIngress
	if len(config.githubDiscoveryHooks) > 0 {
		adapter, adapterErr := discovery.NewGovernedGitHubAdapter(config.githubDiscoveryHooks, config.githubWebhookSecrets, store)
		if adapterErr != nil {
			return adapterErr
		}
		ingress, ingressErr := discovery.NewHTTPIngress(discovery.IngressConfig{Adapters: map[string]discovery.ProviderAdapter{"github": adapter},
			Store: store, MaxInFlight: config.discoveryMaxInFlight, RateLimit: config.discoveryRateLimit,
			RateWindow: config.discoveryRateWindow, RateAuthority: store})
		if ingressErr != nil {
			return ingressErr
		}
		discoveryHandler = ingress
		discoveryMetrics = ingress
	}
	handler, err := controlplane.NewServer(controlplane.Config{Authenticator: config.authenticator,
		WorkloadAuthenticator: config.workloadAuthenticator, Store: store,
		DiscoveryHandler: discoveryHandler, Compatibility: config.compatibility,
		MaxBodyBytes: config.maxBodyBytes, MaxJobAttempts: config.maxJobAttempts})
	if err != nil {
		return err
	}
	server := &http.Server{Addr: config.listenAddress, Handler: newServiceHandler(handler, database, discoveryMetrics), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 32 << 10, TLSConfig: config.tlsConfig}

	serverErrors := make(chan error, 1)
	go func() {
		protocol := "http"
		if config.tlsConfig != nil {
			protocol = "https"
		}
		fmt.Fprintf(output, "pqcscan-api %s listening on %s://%s\n", app.Version, protocol, config.listenAddress)
		if config.tlsConfig != nil {
			serverErrors <- server.ListenAndServeTLS("", "")
		} else {
			serverErrors <- server.ListenAndServe()
		}
	}()
	select {
	case err := <-serverErrors:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve control-plane API: %w", err)
	case <-ctx.Done():
		shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		if err := server.Shutdown(shutdownContext); err != nil {
			return fmt.Errorf("shutdown control-plane API: %w", err)
		}
		return nil
	}
}

func loadConfig() (serviceConfig, error) {
	listenAddress := envOrDefault("PQC_API_LISTEN", "127.0.0.1:8080")
	dsn := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_DSN"))
	if dsn == "" {
		return serviceConfig{}, errors.New("PQC_POSTGRES_APP_DSN is required")
	}
	issuerDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_JOB_ISSUER_DSN"))
	receiverDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_RESULT_RECEIVER_DSN"))
	if issuerDSN == "" || receiverDSN == "" || len(issuerDSN) > 4096 || len(receiverDSN) > 4096 || issuerDSN == dsn || receiverDSN == dsn || issuerDSN == receiverDSN {
		return serviceConfig{}, errors.New("distinct job-issuer and result-receiver database sources are required")
	}
	credentialPath := strings.TrimSpace(os.Getenv("PQC_API_CREDENTIALS_FILE"))
	if credentialPath == "" {
		return serviceConfig{}, errors.New("PQC_API_CREDENTIALS_FILE is required")
	}
	credentials, err := loadCredentials(credentialPath)
	if err != nil {
		return serviceConfig{}, err
	}
	defer func() {
		for index := range credentials {
			credentials[index].Token = ""
		}
	}()
	var workloadAuthenticator controlplane.WorkloadAuthenticator
	var serverTLS *tls.Config
	workloadIdentityPath := strings.TrimSpace(os.Getenv("PQC_API_MTLS_IDENTITIES_FILE"))
	tlsCertificatePath := strings.TrimSpace(os.Getenv("PQC_API_TLS_CERT_FILE"))
	tlsPrivateKeyPath := strings.TrimSpace(os.Getenv("PQC_API_TLS_KEY_FILE"))
	tlsClientCAPath := strings.TrimSpace(os.Getenv("PQC_API_TLS_CLIENT_CA_FILE"))
	tlsClientCRLPath := strings.TrimSpace(os.Getenv("PQC_API_TLS_CLIENT_CRL_FILE"))
	mtlsValues := []string{workloadIdentityPath, tlsCertificatePath, tlsPrivateKeyPath, tlsClientCAPath}
	configuredMTLSValues := 0
	for _, value := range mtlsValues {
		if value != "" {
			configuredMTLSValues++
		}
	}
	if configuredMTLSValues != 0 && configuredMTLSValues != len(mtlsValues) {
		return serviceConfig{}, errors.New("mTLS workload identity requires identities, server certificate, private key, and client CA files together")
	}
	if tlsClientCRLPath != "" && configuredMTLSValues != len(mtlsValues) {
		return serviceConfig{}, errors.New("client certificate revocation requires complete mTLS workload identity configuration")
	}
	if configuredMTLSValues == len(mtlsValues) {
		for _, credential := range credentials {
			if credential.Principal.Type != controlplane.PrincipalUser && credential.Principal.Type != controlplane.PrincipalPlatformHealthReader {
				return serviceConfig{}, errors.New("mTLS workload identity mode forbids static workload tokens except the tenant-free platform health reader")
			}
		}
		reloadSeconds, boundsErr := boundedInt64Env("PQC_API_TLS_RELOAD_INTERVAL_SECONDS", 30, 1, 3600)
		if boundsErr != nil {
			return serviceConfig{}, boundsErr
		}
		refreshBeforeSeconds, boundsErr := boundedInt64Env("PQC_API_TLS_REFRESH_BEFORE_SECONDS", 300, 1, 86400)
		if boundsErr != nil {
			return serviceConfig{}, boundsErr
		}
		maxStalenessSeconds, boundsErr := boundedInt64Env("PQC_API_TLS_MAX_STALENESS_SECONDS", 120, 1, 86400)
		if boundsErr != nil {
			return serviceConfig{}, boundsErr
		}
		workloadSource := controlplane.FileWorkloadIdentitySource{Path: workloadIdentityPath}
		workloadAuthenticator, err = controlplane.NewRefreshingMTLSWorkloadAuthenticator(context.Background(), workloadSource,
			controlplane.WorkloadIdentityLifecycleConfig{ReloadInterval: time.Duration(reloadSeconds) * time.Second,
				MaxStaleness: time.Duration(maxStalenessSeconds) * time.Second, Now: time.Now})
		if err != nil {
			return serviceConfig{}, err
		}
		serverManager, lifecycleErr := transporttls.NewServerLifecycle(context.Background(), transporttls.FileServerSource{
			CertificateFile: tlsCertificatePath, PrivateKeyFile: tlsPrivateKeyPath, ClientCAFile: tlsClientCAPath},
			transporttls.LifecycleConfig{ReloadInterval: time.Duration(reloadSeconds) * time.Second,
				RefreshBefore: time.Duration(refreshBeforeSeconds) * time.Second,
				MaxStaleness:  time.Duration(maxStalenessSeconds) * time.Second, Now: time.Now})
		if lifecycleErr != nil {
			return serviceConfig{}, lifecycleErr
		}
		if tlsClientCRLPath == "" {
			serverTLS, err = serverManager.ServerTLSConfig()
		} else {
			revocations, revocationErr := transporttls.NewRevocationLifecycle(context.Background(),
				transporttls.FileRevocationSource{Path: tlsClientCRLPath}, transporttls.RevocationLifecycleConfig{
					ReloadInterval: time.Duration(reloadSeconds) * time.Second,
					MaxStaleness:   time.Duration(maxStalenessSeconds) * time.Second, Now: time.Now})
			if revocationErr != nil {
				return serviceConfig{}, revocationErr
			}
			serverTLS, err = serverManager.ServerTLSConfigWithRevocation(revocations)
		}
		if err != nil {
			return serviceConfig{}, err
		}
	}
	if err := validateListenAddress(listenAddress, os.Getenv("PQC_API_ALLOW_PLAINTEXT_NON_LOOPBACK") == "true", serverTLS != nil); err != nil {
		return serviceConfig{}, err
	}
	authenticator, err := controlplane.NewStaticAuthenticator(credentials)
	if err != nil {
		return serviceConfig{}, err
	}
	maxBodyBytes, err := boundedInt64Env("PQC_API_MAX_BODY_BYTES", 2<<20, 1024, 16<<20)
	if err != nil {
		return serviceConfig{}, err
	}
	clockSkewSeconds, err := boundedInt64Env("PQC_API_MAX_CLOCK_SKEW_SECONDS", 30, 0, 300)
	if err != nil {
		return serviceConfig{}, err
	}
	maxJobAttempts, err := boundedInt64Env("PQC_API_MAX_JOB_ATTEMPTS", 3, 1, 100)
	if err != nil {
		return serviceConfig{}, err
	}
	var githubHooks []discovery.GitHubHook
	var githubWebhookSecrets discovery.WebhookSecretResolver
	githubDiscoveryPath := strings.TrimSpace(os.Getenv("PQC_API_GITHUB_DISCOVERY_FILE"))
	if githubDiscoveryPath != "" {
		githubHooks, err = loadGitHubDiscoveryHooks(githubDiscoveryPath)
		if err != nil {
			return serviceConfig{}, err
		}
		switch strings.TrimSpace(os.Getenv("PQC_API_GITHUB_WEBHOOK_SECRET_ADAPTER")) {
		case "development_file":
			secretPath := strings.TrimSpace(os.Getenv("PQC_API_GITHUB_WEBHOOK_SECRETS_FILE"))
			if secretPath == "" {
				return serviceConfig{}, errors.New("development webhook secret adapter requires PQC_API_GITHUB_WEBHOOK_SECRETS_FILE")
			}
			githubWebhookSecrets, err = loadDevelopmentWebhookSecrets(secretPath)
		case "vault_kv_v2_cert":
			vaultPath := strings.TrimSpace(os.Getenv("PQC_API_GITHUB_WEBHOOK_VAULT_FILE"))
			if vaultPath == "" {
				return serviceConfig{}, errors.New("Vault webhook secret adapter requires PQC_API_GITHUB_WEBHOOK_VAULT_FILE")
			}
			githubWebhookSecrets, err = loadVaultWebhookSecrets(vaultPath)
		default:
			return serviceConfig{}, errors.New("GitHub discovery requires an explicit supported webhook secret custody adapter")
		}
		if err != nil {
			return serviceConfig{}, err
		}
		if _, validationErr := discovery.NewGovernedGitHubAdapter(githubHooks, githubWebhookSecrets,
			discovery.WebhookSecretReferenceAuthorityFunc(func(context.Context, discovery.SourceIdentity,
				time.Time) ([]discovery.WebhookSecretReference, error) {
				return nil, discovery.ErrWebhookSecretUnavailable
			})); validationErr != nil {
			return serviceConfig{}, validationErr
		}
	}
	discoveryMaxInFlight, err := boundedInt64Env("PQC_API_DISCOVERY_MAX_IN_FLIGHT", 32, 1, 1024)
	if err != nil {
		return serviceConfig{}, err
	}
	discoveryRateLimit, err := boundedInt64Env("PQC_API_DISCOVERY_RATE_LIMIT", 120, 1, 10000)
	if err != nil {
		return serviceConfig{}, err
	}
	discoveryRateWindowSeconds, err := boundedInt64Env("PQC_API_DISCOVERY_RATE_WINDOW_SECONDS", 60, 1, 3600)
	if err != nil {
		return serviceConfig{}, err
	}
	resultVersions, err := configuredCompatibilityList("PQC_API_RESULT_SCHEMA_VERSIONS", execution.PolicyResultSchemaVersion+","+execution.ResultSchemaVersion)
	if err != nil {
		return serviceConfig{}, err
	}
	reportVersions, err := configuredCompatibilityList("PQC_API_REPORT_SCHEMA_VERSIONS", "1.5.0,1.4.0")
	if err != nil {
		return serviceConfig{}, err
	}
	runnerVersions, err := configuredCompatibilityList("PQC_API_RUNNER_VERSIONS", app.Version)
	if err != nil {
		return serviceConfig{}, err
	}
	compatibility := execution.CompatibilityPolicy{
		ResultSchemaVersions: resultVersions,
		ReportSchemaVersions: reportVersions,
		RunnerVersions:       runnerVersions,
		MaxClockSkew:         time.Duration(clockSkewSeconds) * time.Second,
	}
	if execution.ValidateCurrentCompatibility(compatibility) != nil {
		return serviceConfig{}, errors.New("PQC_API compatibility configuration is invalid or unsupported")
	}
	return serviceConfig{listenAddress: listenAddress, dsn: dsn, issuerDSN: issuerDSN, receiverDSN: receiverDSN, authenticator: authenticator,
		workloadAuthenticator: workloadAuthenticator, tlsConfig: serverTLS, maxBodyBytes: maxBodyBytes,
		maxJobAttempts: uint64(maxJobAttempts), githubDiscoveryHooks: githubHooks,
		githubWebhookSecrets: githubWebhookSecrets,
		discoveryMaxInFlight: int(discoveryMaxInFlight), discoveryRateLimit: int(discoveryRateLimit),
		discoveryRateWindow: time.Duration(discoveryRateWindowSeconds) * time.Second,
		compatibility:       compatibility}, nil
}

func loadWorkloadAuthenticator(path string) (controlplane.WorkloadAuthenticator, error) {
	snapshot, err := loadWorkloadIdentitySnapshot(context.Background(), path)
	if err != nil {
		return nil, err
	}
	return controlplane.NewMTLSWorkloadAuthenticator(snapshot.TrustDomain, snapshot.Identities, time.Now)
}

func loadWorkloadIdentitySnapshot(ctx context.Context, path string) (controlplane.WorkloadIdentitySnapshot, error) {
	return (controlplane.FileWorkloadIdentitySource{Path: path}).LoadWorkloadIdentities(ctx)
}

type credentialFile struct {
	Credentials []credentialRecord `json:"credentials"`
}

type credentialRecord struct {
	Token          string                     `json:"token"`
	OrganizationID string                     `json:"organization_id"`
	Subject        string                     `json:"subject"`
	PrincipalType  controlplane.PrincipalType `json:"principal_type"`
	Roles          []string                   `json:"roles"`
}

func loadCredentials(path string) ([]controlplane.StaticCredential, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open API credentials file: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect API credentials file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("API credentials path must be a regular file")
	}
	if info.Size() > maxCredentialFileBytes {
		return nil, errors.New("API credentials file exceeds the 1 MiB limit")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("API credentials file must not be accessible by group or other users (use chmod 600)")
	}
	decoder := json.NewDecoder(io.LimitReader(file, maxCredentialFileBytes+1))
	decoder.DisallowUnknownFields()
	var config credentialFile
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("decode API credentials file: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("API credentials file must contain exactly one JSON value")
	}
	if len(config.Credentials) == 0 {
		return nil, errors.New("API credentials file contains no credentials")
	}
	credentials := make([]controlplane.StaticCredential, 0, len(config.Credentials))
	for _, record := range config.Credentials {
		credentials = append(credentials, controlplane.StaticCredential{Token: record.Token, Principal: controlplane.Principal{
			OrganizationID: record.OrganizationID, Subject: record.Subject, Type: record.PrincipalType, Roles: record.Roles,
		}})
	}
	if _, err := controlplane.NewStaticAuthenticator(credentials); err != nil {
		return nil, err
	}
	return credentials, nil
}

func validateListenAddress(address string, allowNonLoopback, tlsEnabled bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("PQC_API_LISTEN must be host:port: %w", err)
	}
	ip := net.ParseIP(host)
	loopback := ip != nil && ip.IsLoopback()
	if !loopback && !tlsEnabled && !allowNonLoopback {
		return errors.New("non-loopback plaintext API binding requires PQC_API_ALLOW_PLAINTEXT_NON_LOOPBACK=true and a trusted TLS-terminating network boundary")
	}
	return nil
}

func boundedInt64Env(name string, fallback, minimum, maximum int64) (int64, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < minimum || parsed > maximum {
		return 0, fmt.Errorf("%s must be between %d and %d", name, minimum, maximum)
	}
	return parsed, nil
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

// A present but empty compatibility setting is an operator error, never an
// invitation to silently restore the default acceptance profile.
func compatibilityEnv(name, fallback string) string {
	if value, present := os.LookupEnv(name); present {
		return value
	}
	return fallback
}

func configuredCompatibilityList(name, fallback string) ([]string, error) {
	value := compatibilityEnv(name, fallback)
	if len(value) > 512 {
		return nil, errors.New("PQC_API compatibility configuration is invalid or unsupported")
	}
	return splitList(value), nil
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		result = append(result, strings.TrimSpace(part))
	}
	return result
}
