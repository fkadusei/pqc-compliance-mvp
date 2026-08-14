package main

import (
	"context"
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
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/storage/postgres"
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
	listenAddress  string
	dsn            string
	authenticator  *controlplane.StaticAuthenticator
	compatibility  execution.CompatibilityPolicy
	maxBodyBytes   int64
	maxJobAttempts uint64
}

func run(ctx context.Context, output io.Writer) error {
	config, err := loadConfig()
	if err != nil {
		return err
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
	handler, err := controlplane.NewServer(controlplane.Config{Authenticator: config.authenticator, Store: store,
		Compatibility: config.compatibility, MaxBodyBytes: config.maxBodyBytes, MaxJobAttempts: config.maxJobAttempts})
	if err != nil {
		return err
	}
	server := &http.Server{Addr: config.listenAddress, Handler: newServiceHandler(handler, database), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 32 << 10}

	serverErrors := make(chan error, 1)
	go func() {
		fmt.Fprintf(output, "pqcscan-api %s listening on %s\n", app.Version, config.listenAddress)
		serverErrors <- server.ListenAndServe()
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
	if err := validateListenAddress(listenAddress, os.Getenv("PQC_API_ALLOW_PLAINTEXT_NON_LOOPBACK") == "true"); err != nil {
		return serviceConfig{}, err
	}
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
	authenticator, err := controlplane.NewStaticAuthenticator(credentials)
	for index := range credentials {
		credentials[index].Token = ""
	}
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
	return serviceConfig{listenAddress: listenAddress, dsn: dsn, authenticator: authenticator, maxBodyBytes: maxBodyBytes,
		maxJobAttempts: uint64(maxJobAttempts),
		compatibility: execution.CompatibilityPolicy{
			ResultSchemaVersions: splitList(envOrDefault("PQC_API_RESULT_SCHEMA_VERSIONS", execution.ResultSchemaVersion)),
			ReportSchemaVersions: splitList(envOrDefault("PQC_API_REPORT_SCHEMA_VERSIONS", "1.4.0")),
			RunnerVersions:       splitList(envOrDefault("PQC_API_RUNNER_VERSIONS", app.Version)),
			MaxClockSkew:         time.Duration(clockSkewSeconds) * time.Second,
		}}, nil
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

func validateListenAddress(address string, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("PQC_API_LISTEN must be host:port: %w", err)
	}
	ip := net.ParseIP(host)
	loopback := ip != nil && ip.IsLoopback()
	if !loopback && !allowNonLoopback {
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
