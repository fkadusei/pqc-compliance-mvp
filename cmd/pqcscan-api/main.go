package main

import (
	"bytes"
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
	"path/filepath"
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
const maxWorkloadIdentityFileBytes = 4 << 20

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
	if developmentSecrets, ok := config.githubWebhookSecrets.(*discovery.DevelopmentWebhookSecretResolver); ok {
		defer developmentSecrets.Destroy()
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
	store, err := postgres.New(database)
	if err != nil {
		return err
	}
	var discoveryHandler http.Handler
	var discoveryMetrics *discovery.HTTPIngress
	if len(config.githubDiscoveryHooks) > 0 {
		adapter, adapterErr := discovery.NewGitHubAdapter(config.githubDiscoveryHooks, config.githubWebhookSecrets)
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
	if configuredMTLSValues == len(mtlsValues) {
		for _, credential := range credentials {
			if credential.Principal.Type != controlplane.PrincipalUser {
				return serviceConfig{}, errors.New("mTLS workload identity mode forbids static workload tokens")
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
		workloadSource := controlplane.WorkloadIdentitySourceFunc(func(ctx context.Context) (controlplane.WorkloadIdentitySnapshot, error) {
			return loadWorkloadIdentitySnapshot(ctx, workloadIdentityPath)
		})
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
		serverTLS, err = serverManager.ServerTLSConfig()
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
		if strings.TrimSpace(os.Getenv("PQC_API_GITHUB_WEBHOOK_SECRET_ADAPTER")) != "development_file" {
			return serviceConfig{}, errors.New("GitHub discovery requires an explicit supported webhook secret custody adapter")
		}
		secretPath := strings.TrimSpace(os.Getenv("PQC_API_GITHUB_WEBHOOK_SECRETS_FILE"))
		if secretPath == "" {
			return serviceConfig{}, errors.New("development webhook secret adapter requires PQC_API_GITHUB_WEBHOOK_SECRETS_FILE")
		}
		githubWebhookSecrets, err = loadDevelopmentWebhookSecrets(secretPath)
		if err != nil {
			return serviceConfig{}, err
		}
		if _, validationErr := discovery.NewGitHubAdapter(githubHooks, githubWebhookSecrets); validationErr != nil {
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
	return serviceConfig{listenAddress: listenAddress, dsn: dsn, authenticator: authenticator,
		workloadAuthenticator: workloadAuthenticator, tlsConfig: serverTLS, maxBodyBytes: maxBodyBytes,
		maxJobAttempts: uint64(maxJobAttempts), githubDiscoveryHooks: githubHooks,
		githubWebhookSecrets: githubWebhookSecrets,
		discoveryMaxInFlight: int(discoveryMaxInFlight), discoveryRateLimit: int(discoveryRateLimit),
		discoveryRateWindow: time.Duration(discoveryRateWindowSeconds) * time.Second,
		compatibility: execution.CompatibilityPolicy{
			ResultSchemaVersions: splitList(envOrDefault("PQC_API_RESULT_SCHEMA_VERSIONS", execution.ResultSchemaVersion)),
			ReportSchemaVersions: splitList(envOrDefault("PQC_API_REPORT_SCHEMA_VERSIONS", "1.4.0")),
			RunnerVersions:       splitList(envOrDefault("PQC_API_RUNNER_VERSIONS", app.Version)),
			MaxClockSkew:         time.Duration(clockSkewSeconds) * time.Second,
		}}, nil
}

type workloadIdentityFile struct {
	SchemaVersion string                          `json:"schema_version"`
	TrustDomain   string                          `json:"trust_domain"`
	Identities    []controlplane.WorkloadIdentity `json:"identities"`
}

func loadWorkloadAuthenticator(path string) (controlplane.WorkloadAuthenticator, error) {
	snapshot, err := loadWorkloadIdentitySnapshot(context.Background(), path)
	if err != nil {
		return nil, err
	}
	return controlplane.NewMTLSWorkloadAuthenticator(snapshot.TrustDomain, snapshot.Identities, time.Now)
}

func loadWorkloadIdentitySnapshot(ctx context.Context, path string) (controlplane.WorkloadIdentitySnapshot, error) {
	if err := ctx.Err(); err != nil {
		return controlplane.WorkloadIdentitySnapshot{}, errors.New("workload identity file read cancelled")
	}
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" {
		return controlplane.WorkloadIdentitySnapshot{}, errors.New("resolve workload identity file")
	}
	before, err := os.Lstat(absolute)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() < 1 || before.Size() > maxWorkloadIdentityFileBytes {
		return controlplane.WorkloadIdentitySnapshot{}, errors.New("workload identity file must be bounded, regular, and non-symlink")
	}
	if runtime.GOOS != "windows" && before.Mode().Perm()&0o022 != 0 {
		return controlplane.WorkloadIdentitySnapshot{}, errors.New("workload identity file must not be group/other writable")
	}
	file, err := os.Open(absolute)
	if err != nil {
		return controlplane.WorkloadIdentitySnapshot{}, fmt.Errorf("open workload identity file: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxWorkloadIdentityFileBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maxWorkloadIdentityFileBytes ||
		!os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return controlplane.WorkloadIdentitySnapshot{}, errors.New("workload identity file changed during validation")
	}
	if err := ctx.Err(); err != nil {
		return controlplane.WorkloadIdentitySnapshot{}, errors.New("workload identity file read cancelled")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var document workloadIdentityFile
	if err := decoder.Decode(&document); err != nil {
		return controlplane.WorkloadIdentitySnapshot{}, fmt.Errorf("decode workload identity file: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || document.SchemaVersion != controlplane.WorkloadIdentitySchemaVersion {
		return controlplane.WorkloadIdentitySnapshot{}, errors.New("workload identity file has trailing data or unsupported schema")
	}
	return controlplane.WorkloadIdentitySnapshot{TrustDomain: document.TrustDomain, Identities: document.Identities}, nil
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

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
