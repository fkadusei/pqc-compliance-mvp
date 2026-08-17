package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/controlplane"
	"github.com/example/pqcscan/internal/credentialbroker"
	"github.com/example/pqcscan/internal/identitycheck"
	"github.com/example/pqcscan/internal/transporttls"
)

const maxConfigBytes int64 = 1 << 20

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
		return identitycheck.Broker(ctx, args[1:], output, errorOutput)
	}
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: pqcscan-collector-broker run --config FILE | pqcscan-collector-broker identity-check [OPTIONS] | pqcscan-collector-broker version")
	}
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	configPath := flags.String("config", "", "collector broker configuration file")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || strings.TrimSpace(*configPath) == "" {
		return errors.New("usage: pqcscan-collector-broker run --config FILE")
	}
	config, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	handler, serverTLS, err := buildHandler(ctx, config, &eventSink{output: output})
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", config.ListenAddress)
	if err != nil {
		return errors.New("collector credential broker: listen unavailable")
	}
	defer listener.Close()
	server := &http.Server{Handler: handler, TLSConfig: serverTLS, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.Serve(tls.NewListener(listener, serverTLS)) }()
	select {
	case err := <-serveErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("collector credential broker: server stopped unexpectedly")
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return errors.New("collector credential broker: bounded shutdown failed")
		}
		if err := <-serveErrors; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return errors.New("collector credential broker: server stopped unexpectedly")
		}
	}
	return nil
}

type fileConfig struct {
	SchemaVersion             string          `json:"schema_version"`
	ListenAddress             string          `json:"listen_address"`
	MaximumConcurrentRequests int             `json:"maximum_concurrent_requests"`
	ServerTLS                 serverTLSConfig `json:"server_tls"`
	ControlPlane              endpointConfig  `json:"control_plane"`
	Signing                   signingConfig   `json:"signing"`
	GitHub                    githubConfig    `json:"github"`
}

type lifecycleConfig struct {
	ReloadIntervalSeconds int `json:"reload_interval_seconds,omitempty"`
	RefreshBeforeSeconds  int `json:"refresh_before_seconds,omitempty"`
	MaxStalenessSeconds   int `json:"max_staleness_seconds,omitempty"`
}

type serverTLSConfig struct {
	CertificateFile      string          `json:"certificate_file"`
	PrivateKeyFile       string          `json:"private_key_file"`
	ClientCAFile         string          `json:"client_ca_file"`
	ClientCRLFile        string          `json:"client_crl_file,omitempty"`
	WorkloadIdentityFile string          `json:"workload_identity_file"`
	Lifecycle            lifecycleConfig `json:"lifecycle"`
}

type endpointConfig struct {
	BaseURL               string          `json:"base_url"`
	CertificateFile       string          `json:"certificate_file"`
	PrivateKeyFile        string          `json:"private_key_file"`
	ServerCAFile          string          `json:"server_ca_file"`
	ServerName            string          `json:"server_name"`
	ExpectedSPIFFEID      string          `json:"expected_spiffe_id"`
	RequestTimeoutSeconds int             `json:"request_timeout_seconds"`
	Lifecycle             lifecycleConfig `json:"lifecycle"`
}

type signingConfig struct {
	Adapter            string `json:"adapter"`
	DevelopmentKeyFile string `json:"development_key_file"`
}

type githubConfig struct {
	APIBaseURL             string                                   `json:"api_base_url"`
	APIVersion             string                                   `json:"api_version"`
	AllowPlaintextLoopback bool                                     `json:"allow_plaintext_loopback"`
	RequestTimeoutSeconds  int                                      `json:"request_timeout_seconds"`
	AppClientID            string                                   `json:"app_client_id"`
	Repositories           []credentialbroker.GitHubRepositoryGrant `json:"repositories"`
}

func loadConfig(path string) (fileConfig, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" {
		return fileConfig{}, errors.New("collector credential broker config: unavailable")
	}
	before, err := os.Lstat(absolute)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Mode().Perm()&0o022 != 0 ||
		before.Size() < 1 || before.Size() > maxConfigBytes {
		return fileConfig{}, errors.New("collector credential broker config: unavailable")
	}
	file, err := os.Open(absolute)
	if err != nil {
		return fileConfig{}, errors.New("collector credential broker config: unavailable")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maxConfigBytes ||
		!os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return fileConfig{}, errors.New("collector credential broker config: unavailable")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var config fileConfig
	if err := decoder.Decode(&config); err != nil || decoder.Decode(&struct{}{}) != io.EOF || config.SchemaVersion != "1.0.0" {
		return fileConfig{}, errors.New("collector credential broker config: invalid or unsupported")
	}
	return config, nil
}

func buildHandler(ctx context.Context, config fileConfig, audit *eventSink) (*credentialbroker.CollectorBrokerHandler, *tls.Config, error) {
	if audit == nil || config.MaximumConcurrentRequests < 1 || config.MaximumConcurrentRequests > 32 ||
		config.ControlPlane.RequestTimeoutSeconds < 1 || config.ControlPlane.RequestTimeoutSeconds > 60 ||
		config.GitHub.RequestTimeoutSeconds < 1 || config.GitHub.RequestTimeoutSeconds > 120 || config.Signing.Adapter != "development_rsa_file" {
		return nil, nil, errors.New("collector credential broker config: invalid bounded configuration")
	}
	if err := validateListen(config.ListenAddress); err != nil {
		return nil, nil, err
	}
	serverLifecycle, err := tlsLifecycle(config.ServerTLS.Lifecycle)
	if err != nil {
		return nil, nil, err
	}
	serverManager, err := transporttls.NewServerLifecycle(ctx, transporttls.FileServerSource{CertificateFile: config.ServerTLS.CertificateFile,
		PrivateKeyFile: config.ServerTLS.PrivateKeyFile, ClientCAFile: config.ServerTLS.ClientCAFile}, serverLifecycle)
	if err != nil {
		return nil, nil, err
	}
	var serverTLS *tls.Config
	if strings.TrimSpace(config.ServerTLS.ClientCRLFile) == "" {
		serverTLS, err = serverManager.ServerTLSConfig()
	} else {
		revocations, revocationErr := transporttls.NewRevocationLifecycle(ctx,
			transporttls.FileRevocationSource{Path: config.ServerTLS.ClientCRLFile}, transporttls.RevocationLifecycleConfig{
				ReloadInterval: serverLifecycle.ReloadInterval, MaxStaleness: serverLifecycle.MaxStaleness, Now: time.Now})
		if revocationErr != nil {
			return nil, nil, revocationErr
		}
		serverTLS, err = serverManager.ServerTLSConfigWithRevocation(revocations)
	}
	if err != nil {
		return nil, nil, err
	}
	workloads, err := controlplane.NewRefreshingMTLSWorkloadAuthenticator(ctx,
		controlplane.FileWorkloadIdentitySource{Path: config.ServerTLS.WorkloadIdentityFile},
		controlplane.WorkloadIdentityLifecycleConfig{ReloadInterval: serverLifecycle.ReloadInterval,
			MaxStaleness: serverLifecycle.MaxStaleness, Now: time.Now})
	if err != nil {
		return nil, nil, err
	}
	peer, err := credentialbroker.NewMTLSCollectorPeerAuthenticator(workloads)
	if err != nil {
		return nil, nil, err
	}
	clientLifecycle, err := tlsLifecycle(config.ControlPlane.Lifecycle)
	if err != nil {
		return nil, nil, err
	}
	clientManager, err := transporttls.NewClientLifecycle(ctx, transporttls.FileClientSource{CertificateFile: config.ControlPlane.CertificateFile,
		PrivateKeyFile: config.ControlPlane.PrivateKeyFile, ServerCAFile: config.ControlPlane.ServerCAFile,
		ServerName: config.ControlPlane.ServerName}, config.ControlPlane.ExpectedSPIFFEID, clientLifecycle)
	if err != nil {
		return nil, nil, err
	}
	clientTransport, err := transporttls.NewLifecycleHTTPTransport(clientManager)
	if err != nil {
		return nil, nil, err
	}
	authorizer, err := credentialbroker.NewHTTPCollectorAuthorizer(credentialbroker.HTTPLeaseAuthorizerConfig{
		BaseURL: config.ControlPlane.BaseURL, Client: &http.Client{Transport: clientTransport,
			Timeout: time.Duration(config.ControlPlane.RequestTimeoutSeconds) * time.Second},
		Authentication: credentialbroker.ControlPlaneAuthenticationMTLS})
	if err != nil {
		return nil, nil, err
	}
	signer, err := credentialbroker.NewDevelopmentRSAFileSigner(config.Signing.DevelopmentKeyFile)
	if err != nil {
		return nil, nil, err
	}
	jwt, err := credentialbroker.NewGitHubAppJWTSource(config.GitHub.AppClientID, signer, time.Now)
	if err != nil {
		return nil, nil, err
	}
	source, err := credentialbroker.NewGitHubInstallationTokenSource(credentialbroker.GitHubInstallationTokenSourceConfig{
		BaseURL: config.GitHub.APIBaseURL, APIVersion: config.GitHub.APIVersion,
		AllowPlaintextLoopback: config.GitHub.AllowPlaintextLoopback,
		Client:                 &http.Client{Timeout: time.Duration(config.GitHub.RequestTimeoutSeconds) * time.Second}, JWTSource: jwt,
		Repositories: config.GitHub.Repositories, Now: time.Now})
	if err != nil {
		return nil, nil, err
	}
	issuer, err := credentialbroker.NewGitHubCollectorCredentialIssuer(source)
	if err != nil {
		return nil, nil, err
	}
	handler, err := credentialbroker.NewCollectorBrokerHandler(issuer, authorizer, audit, peer, time.Now,
		config.MaximumConcurrentRequests)
	return handler, serverTLS, err
}

func tlsLifecycle(config lifecycleConfig) (transporttls.LifecycleConfig, error) {
	reload, refresh, stale := config.ReloadIntervalSeconds, config.RefreshBeforeSeconds, config.MaxStalenessSeconds
	if reload == 0 {
		reload = 30
	}
	if refresh == 0 {
		refresh = 300
	}
	if stale == 0 {
		stale = 120
	}
	if reload < 1 || reload > 3600 || refresh < 1 || refresh > 86400 || stale < 1 || stale > 86400 {
		return transporttls.LifecycleConfig{}, errors.New("collector credential broker config: TLS lifecycle bounds are invalid")
	}
	return transporttls.LifecycleConfig{ReloadInterval: time.Duration(reload) * time.Second,
		RefreshBefore: time.Duration(refresh) * time.Second, MaxStaleness: time.Duration(stale) * time.Second, Now: time.Now}, nil
}

func validateListen(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil || host == "" || net.ParseIP(host) == nil {
		return errors.New("collector credential broker config: listen_address must use an explicit IP and port")
	}
	return nil
}

type eventSink struct {
	mu     sync.Mutex
	output io.Writer
}

func (sink *eventSink) RecordCollector(_ context.Context, event credentialbroker.CollectorAuditEvent) error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return json.NewEncoder(sink.output).Encode(event)
}

var _ credentialbroker.CollectorAuditSink = (*eventSink)(nil)
