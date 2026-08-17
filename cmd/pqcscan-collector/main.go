package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/example/pqcscan/internal/app"
	collectorworker "github.com/example/pqcscan/internal/collector"
	"github.com/example/pqcscan/internal/controller"
	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/identitycheck"
	"github.com/example/pqcscan/internal/transporttls"
)

const maxCollectorConfigBytes int64 = 1 << 20

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, output, errorOutput io.Writer) error {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(output, app.Version)
		return nil
	}
	if len(args) > 0 && args[0] == "identity-check" {
		return identitycheck.Client(ctx, args[1:], output, errorOutput)
	}
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: pqcscan-collector run --config FILE | pqcscan-collector identity-check [OPTIONS] | pqcscan-collector version")
	}
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	configPath := flags.String("config", "", "collector configuration file")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || strings.TrimSpace(*configPath) == "" {
		return errors.New("usage: pqcscan-collector run --config FILE")
	}
	config, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	supervisor, err := buildSupervisor(ctx, config)
	if err != nil {
		return err
	}
	return runCollectorServices(ctx, supervisor, config.Health, output)
}

type fileConfig struct {
	SchemaVersion    string                `json:"schema_version"`
	ControlPlane     authenticatedEndpoint `json:"control_plane"`
	CredentialBroker authenticatedEndpoint `json:"credential_broker"`
	GitHub           githubFileConfig      `json:"github"`
	Runner           runnerFileConfig      `json:"runner"`
	Health           healthFileConfig      `json:"health,omitempty"`
}

type authenticatedEndpoint struct {
	BaseURL                string               `json:"base_url"`
	ExpectedOrganizationID string               `json:"expected_organization_id,omitempty"`
	AllowPlaintextLoopback bool                 `json:"allow_plaintext_loopback"`
	Authentication         string               `json:"authentication"`
	TokenFile              string               `json:"token_file,omitempty"`
	TLS                    *clientTLSFileConfig `json:"tls,omitempty"`
	RequestTimeoutSeconds  int                  `json:"request_timeout_seconds"`
}

type clientTLSFileConfig struct {
	CertificateFile       string `json:"certificate_file"`
	PrivateKeyFile        string `json:"private_key_file"`
	ServerCAFile          string `json:"server_ca_file"`
	ServerName            string `json:"server_name"`
	ExpectedSPIFFEID      string `json:"expected_spiffe_id"`
	ReloadIntervalSeconds int    `json:"reload_interval_seconds,omitempty"`
	RefreshBeforeSeconds  int    `json:"refresh_before_seconds,omitempty"`
	MaxStalenessSeconds   int    `json:"max_staleness_seconds,omitempty"`
}

type githubFileConfig struct {
	BaseURL                string                                `json:"base_url"`
	AllowPlaintextLoopback bool                                  `json:"allow_plaintext_loopback"`
	RequestTimeoutSeconds  int                                   `json:"request_timeout_seconds"`
	Repositories           []discovery.GitHubCollectorRepository `json:"repositories"`
}

type runnerFileConfig struct {
	PollIntervalMilliseconds        int `json:"poll_interval_milliseconds"`
	InitialErrorBackoffMilliseconds int `json:"initial_error_backoff_milliseconds"`
	MaximumErrorBackoffMilliseconds int `json:"maximum_error_backoff_milliseconds"`
	MaxConsecutiveErrors            int `json:"max_consecutive_errors"`
}

type healthFileConfig struct {
	ListenAddress    string `json:"listen_address"`
	AllowNonLoopback bool   `json:"allow_non_loopback"`
}

func loadConfig(path string) (fileConfig, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" {
		return fileConfig{}, errors.New("repository collector config: resolve path")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 ||
		info.Size() < 1 || info.Size() > maxCollectorConfigBytes {
		return fileConfig{}, errors.New("repository collector config: file must be bounded, regular, non-symlink, and not group/other writable")
	}
	file, err := os.Open(absolute)
	if err != nil {
		return fileConfig{}, errors.New("repository collector config: open file")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxCollectorConfigBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maxCollectorConfigBytes ||
		!os.SameFile(info, after) || info.Size() != after.Size() || after.Mode().Perm()&0o022 != 0 {
		return fileConfig{}, errors.New("repository collector config: file changed during validation")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var config fileConfig
	if err := decoder.Decode(&config); err != nil || decoder.Decode(&struct{}{}) != io.EOF || config.SchemaVersion != "1.0.0" {
		return fileConfig{}, errors.New("repository collector config: invalid, trailing, or unsupported configuration")
	}
	return config, nil
}

func buildSupervisor(ctx context.Context, config fileConfig) (*collectorworker.Supervisor, error) {
	controlClient, controlToken, err := endpointClient(ctx, config.ControlPlane)
	if err != nil {
		return nil, err
	}
	control, err := collectorworker.NewHTTPControlPlane(collectorworker.HTTPControlPlaneConfig{
		BaseURL: config.ControlPlane.BaseURL, ExpectedOrganizationID: config.ControlPlane.ExpectedOrganizationID,
		Client: controlClient, Authentication: config.ControlPlane.Authentication, TokenSource: controlToken,
		AllowPlaintextLoopback: config.ControlPlane.AllowPlaintextLoopback, Now: time.Now})
	if err != nil {
		return nil, err
	}
	brokerClient, brokerToken, err := endpointClient(ctx, config.CredentialBroker)
	if err != nil {
		return nil, err
	}
	if brokerToken != nil {
		return nil, errors.New("repository collector config: credential broker forbids bearer authentication")
	}
	credentials, err := discovery.NewHTTPCollectorCredentialSource(discovery.HTTPCollectorCredentialSourceConfig{
		BaseURL: config.CredentialBroker.BaseURL, Client: brokerClient,
		AllowPlaintextLoopback: config.CredentialBroker.AllowPlaintextLoopback, Now: time.Now})
	if err != nil {
		return nil, err
	}
	if config.GitHub.RequestTimeoutSeconds < 1 || config.GitHub.RequestTimeoutSeconds > 30 {
		return nil, errors.New("repository collector config: GitHub timeout is outside reviewed bounds")
	}
	github, err := discovery.NewGitHubRepositoryStateSource(discovery.GitHubRepositoryStateSourceConfig{
		BaseURL: config.GitHub.BaseURL, AllowPlaintextLoopback: config.GitHub.AllowPlaintextLoopback,
		Client:      &http.Client{Timeout: time.Duration(config.GitHub.RequestTimeoutSeconds) * time.Second},
		Credentials: credentials, Repositories: config.GitHub.Repositories, Now: time.Now})
	if err != nil {
		return nil, err
	}
	repositoryCollector, err := discovery.NewRepositoryCollector(github, control, time.Now)
	if err != nil {
		return nil, err
	}
	runner, err := collectorworker.NewRunner(control, repositoryCollector)
	if err != nil {
		return nil, err
	}
	return collectorworker.NewSupervisor(collectorworker.SupervisorConfig{Runner: runner,
		PollInterval:         time.Duration(config.Runner.PollIntervalMilliseconds) * time.Millisecond,
		InitialErrorBackoff:  time.Duration(config.Runner.InitialErrorBackoffMilliseconds) * time.Millisecond,
		MaximumErrorBackoff:  time.Duration(config.Runner.MaximumErrorBackoffMilliseconds) * time.Millisecond,
		MaxConsecutiveErrors: config.Runner.MaxConsecutiveErrors})
}

func endpointClient(ctx context.Context, config authenticatedEndpoint) (*http.Client, collectorworker.TokenSource, error) {
	if config.RequestTimeoutSeconds < 1 || config.RequestTimeoutSeconds > 120 {
		return nil, nil, errors.New("repository collector config: endpoint timeout is outside reviewed bounds")
	}
	client := &http.Client{Timeout: time.Duration(config.RequestTimeoutSeconds) * time.Second}
	switch config.Authentication {
	case "development_loopback":
		if !config.AllowPlaintextLoopback || config.TLS != nil || strings.TrimSpace(config.TokenFile) != "" {
			return nil, nil, errors.New("repository collector config: development_loopback requires explicit plaintext loopback without credentials")
		}
		return client, nil, nil
	case collectorworker.AuthenticationDevelopmentBearer:
		if config.TLS != nil || strings.TrimSpace(config.TokenFile) == "" {
			return nil, nil, errors.New("repository collector config: development_bearer requires only token_file")
		}
		token, err := controller.NewFileTokenSource(config.TokenFile)
		return client, collectorworker.TokenSource(token), err
	case collectorworker.AuthenticationMTLS:
		if config.TLS == nil || strings.TrimSpace(config.TokenFile) != "" {
			return nil, nil, errors.New("repository collector config: mtls requires TLS and forbids token_file")
		}
		lifecycle := transporttls.LifecycleConfig{ReloadInterval: durationDefault(config.TLS.ReloadIntervalSeconds, 30) * time.Second,
			RefreshBefore: durationDefault(config.TLS.RefreshBeforeSeconds, 300) * time.Second,
			MaxStaleness:  durationDefault(config.TLS.MaxStalenessSeconds, 120) * time.Second, Now: time.Now}
		manager, err := transporttls.NewClientLifecycle(ctx, transporttls.FileClientSource{CertificateFile: config.TLS.CertificateFile,
			PrivateKeyFile: config.TLS.PrivateKeyFile, ServerCAFile: config.TLS.ServerCAFile, ServerName: config.TLS.ServerName},
			config.TLS.ExpectedSPIFFEID, lifecycle)
		if err != nil {
			return nil, nil, err
		}
		transport, err := transporttls.NewLifecycleHTTPTransport(manager)
		if err != nil {
			return nil, nil, err
		}
		client.Transport = transport
		return client, nil, nil
	default:
		return nil, nil, errors.New("repository collector config: authentication must be development_bearer or mtls")
	}
}

func durationDefault(value, fallback int) time.Duration {
	if value == 0 {
		value = fallback
	}
	return time.Duration(value)
}
