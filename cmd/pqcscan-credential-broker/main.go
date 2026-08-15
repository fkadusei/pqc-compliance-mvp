package main

import (
	"bytes"
	"context"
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
	"github.com/example/pqcscan/internal/credentialbroker"
	"github.com/example/pqcscan/internal/peeridentity"
	"github.com/example/pqcscan/internal/transporttls"
)

const maxBrokerConfigBytes int64 = 1 << 20
const maxBrokerTokenBytes int64 = 4096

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
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: pqcscan-credential-broker run --config FILE | pqcscan-credential-broker version")
	}
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	configPath := flags.String("config", "", "credential broker configuration file")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || strings.TrimSpace(*configPath) == "" {
		return errors.New("usage: pqcscan-credential-broker run --config FILE")
	}
	config, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	events := &jsonEventSink{output: output}
	handler, err := buildHandler(config, events)
	if err != nil {
		return err
	}
	listener, err := listenPrivateUnix(config.ListenSocket)
	if err != nil {
		return err
	}
	defer listener.Close()
	verifier, err := newWorkerPeerVerifier(config.WorkerPeerIdentity)
	if err != nil {
		return err
	}
	authenticatedListener, err := peeridentity.NewAuthenticatedListener(listener, verifier)
	if err != nil {
		return errors.New("credential broker: create authenticated listener")
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.Serve(authenticatedListener) }()
	events.lifecycle("credential_broker_started")
	select {
	case err := <-serveErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("credential broker: server stopped unexpectedly")
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return errors.New("credential broker: bounded shutdown failed")
		}
		if err := <-serveErrors; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return errors.New("credential broker: server stopped unexpectedly")
		}
	}
	events.lifecycle("credential_broker_stopped")
	return nil
}

type fileConfig struct {
	SchemaVersion             string             `json:"schema_version"`
	ListenSocket              string             `json:"listen_socket"`
	MaximumConcurrentRequests int                `json:"maximum_concurrent_requests"`
	WorkerPeerIdentity        peerIdentityConfig `json:"worker_peer_identity"`
	ControlPlane              controlPlaneConfig `json:"control_plane"`
	Signing                   signingConfig      `json:"signing"`
	GitHub                    githubConfig       `json:"github"`
}

type peerIdentityConfig struct {
	Adapter     string  `json:"adapter"`
	ExpectedUID *uint32 `json:"expected_uid"`
	ExpectedGID *uint32 `json:"expected_gid"`
}

type controlPlaneConfig struct {
	BaseURL                string           `json:"base_url"`
	AllowPlaintextLoopback bool             `json:"allow_plaintext_loopback"`
	Authentication         string           `json:"authentication,omitempty"`
	TokenFile              string           `json:"token_file,omitempty"`
	TLS                    *clientTLSConfig `json:"tls,omitempty"`
	RequestTimeoutSeconds  int              `json:"request_timeout_seconds"`
}

type clientTLSConfig struct {
	CertificateFile       string `json:"certificate_file"`
	PrivateKeyFile        string `json:"private_key_file"`
	ServerCAFile          string `json:"server_ca_file"`
	ServerName            string `json:"server_name"`
	ExpectedSPIFFEID      string `json:"expected_spiffe_id"`
	ReloadIntervalSeconds int    `json:"reload_interval_seconds,omitempty"`
	RefreshBeforeSeconds  int    `json:"refresh_before_seconds,omitempty"`
	MaxStalenessSeconds   int    `json:"max_staleness_seconds,omitempty"`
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
	if err != nil {
		return fileConfig{}, errors.New("credential broker config: resolve path")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 || info.Size() < 1 || info.Size() > maxBrokerConfigBytes {
		return fileConfig{}, errors.New("credential broker config: file must be bounded, regular, non-symlink, and not group/other writable")
	}
	file, err := os.Open(absolute)
	if err != nil {
		return fileConfig{}, errors.New("credential broker config: open file")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxBrokerConfigBytes+1))
	openedInfo, statErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maxBrokerConfigBytes || !os.SameFile(info, openedInfo) {
		return fileConfig{}, errors.New("credential broker config: file changed during validation")
	}
	var config fileConfig
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return fileConfig{}, errors.New("credential broker config: invalid JSON")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || config.SchemaVersion != "3.0.0" {
		return fileConfig{}, errors.New("credential broker config: unsupported or trailing configuration")
	}
	return config, nil
}

func newWorkerPeerVerifier(config peerIdentityConfig) (peeridentity.Verifier, error) {
	if config.Adapter != peeridentity.AdapterUnixPeerCredentialsV1 || config.ExpectedUID == nil || config.ExpectedGID == nil {
		return nil, errors.New("credential broker config: worker peer identity requires unix_peer_credentials_v1 plus explicit expected_uid and expected_gid")
	}
	verifier, err := peeridentity.NewUnixPeerVerifier(peeridentity.UnixPeerPolicy{
		ExpectedUID: *config.ExpectedUID,
		ExpectedGID: *config.ExpectedGID,
	})
	if err != nil {
		return nil, errors.New("credential broker config: worker peer identity is unavailable")
	}
	return verifier, nil
}

func buildHandler(config fileConfig, audit credentialbroker.AuditSink) (*credentialbroker.BrokerHandler, error) {
	if config.Signing.Adapter != "development_rsa_file" {
		return nil, errors.New("credential broker config: this evaluation build requires development_rsa_file signing")
	}
	if config.GitHub.RequestTimeoutSeconds < 1 || config.GitHub.RequestTimeoutSeconds > 120 {
		return nil, errors.New("credential broker config: GitHub timeout is outside reviewed bounds")
	}
	if config.ControlPlane.RequestTimeoutSeconds < 1 || config.ControlPlane.RequestTimeoutSeconds > 60 {
		return nil, errors.New("credential broker config: control-plane timeout is outside reviewed bounds")
	}
	authentication := config.ControlPlane.Authentication
	if authentication == "" {
		authentication = credentialbroker.ControlPlaneAuthenticationDevelopmentBearer
	}
	client := &http.Client{Timeout: time.Duration(config.ControlPlane.RequestTimeoutSeconds) * time.Second}
	var tokenSource credentialbroker.BrokerTokenSource
	var err error
	switch authentication {
	case credentialbroker.ControlPlaneAuthenticationDevelopmentBearer:
		if config.ControlPlane.TLS != nil {
			return nil, errors.New("credential broker config: development_bearer must not include mTLS settings")
		}
		tokenSource, err = newFileTokenSource(config.ControlPlane.TokenFile)
		if err != nil {
			return nil, err
		}
	case credentialbroker.ControlPlaneAuthenticationMTLS:
		if config.ControlPlane.TLS == nil || strings.TrimSpace(config.ControlPlane.TokenFile) != "" {
			return nil, errors.New("credential broker config: mtls requires TLS settings and forbids token_file")
		}
		lifecycleConfig, lifecycleErr := clientLifecycleConfig(config.ControlPlane.TLS)
		if lifecycleErr != nil {
			return nil, lifecycleErr
		}
		manager, tlsErr := transporttls.NewClientLifecycle(context.Background(), transporttls.FileClientSource{
			CertificateFile: config.ControlPlane.TLS.CertificateFile, PrivateKeyFile: config.ControlPlane.TLS.PrivateKeyFile,
			ServerCAFile: config.ControlPlane.TLS.ServerCAFile, ServerName: config.ControlPlane.TLS.ServerName},
			config.ControlPlane.TLS.ExpectedSPIFFEID, lifecycleConfig)
		if tlsErr != nil {
			return nil, tlsErr
		}
		transport, transportErr := transporttls.NewLifecycleHTTPTransport(manager)
		if transportErr != nil {
			return nil, transportErr
		}
		client.Transport = transport
	default:
		return nil, errors.New("credential broker config: control-plane authentication must be development_bearer or mtls")
	}
	authorizer, err := credentialbroker.NewHTTPLeaseAuthorizer(credentialbroker.HTTPLeaseAuthorizerConfig{
		BaseURL: config.ControlPlane.BaseURL, AllowPlaintextLoopback: config.ControlPlane.AllowPlaintextLoopback,
		Client: client, Authentication: authentication, TokenSource: tokenSource,
	})
	if err != nil {
		return nil, err
	}
	signer, err := credentialbroker.NewDevelopmentRSAFileSigner(config.Signing.DevelopmentKeyFile)
	if err != nil {
		return nil, err
	}
	jwtSource, err := credentialbroker.NewGitHubAppJWTSource(config.GitHub.AppClientID, signer, time.Now)
	if err != nil {
		return nil, err
	}
	issuer, err := credentialbroker.NewGitHubInstallationTokenSource(credentialbroker.GitHubInstallationTokenSourceConfig{
		BaseURL: config.GitHub.APIBaseURL, APIVersion: config.GitHub.APIVersion,
		AllowPlaintextLoopback: config.GitHub.AllowPlaintextLoopback,
		Client:                 &http.Client{Timeout: time.Duration(config.GitHub.RequestTimeoutSeconds) * time.Second},
		JWTSource:              jwtSource, Repositories: config.GitHub.Repositories, Now: time.Now,
	})
	if err != nil {
		return nil, err
	}
	return credentialbroker.NewBrokerHandler(issuer, authorizer, audit, time.Now, config.MaximumConcurrentRequests)
}

func clientLifecycleConfig(config *clientTLSConfig) (transporttls.LifecycleConfig, error) {
	if config == nil {
		return transporttls.LifecycleConfig{}, errors.New("credential broker config: mTLS lifecycle configuration is required")
	}
	reload := config.ReloadIntervalSeconds
	if reload == 0 {
		reload = 30
	}
	refresh := config.RefreshBeforeSeconds
	if refresh == 0 {
		refresh = 300
	}
	staleness := config.MaxStalenessSeconds
	if staleness == 0 {
		staleness = 120
	}
	if reload < 1 || reload > 3600 || refresh < 1 || refresh > 86400 || staleness < 1 || staleness > 86400 {
		return transporttls.LifecycleConfig{}, errors.New("credential broker config: mTLS lifecycle bounds are invalid")
	}
	return transporttls.LifecycleConfig{ReloadInterval: time.Duration(reload) * time.Second,
		RefreshBefore: time.Duration(refresh) * time.Second, MaxStaleness: time.Duration(staleness) * time.Second, Now: time.Now}, nil
}

func newFileTokenSource(path string) (credentialbroker.BrokerTokenSource, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" {
		return nil, errors.New("credential broker config: resolve control-plane token file")
	}
	read := func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		before, err := os.Lstat(absolute)
		if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Mode().Perm()&0o077 != 0 || before.Size() < 32 || before.Size() > maxBrokerTokenBytes {
			return "", errors.New("credential broker config: control-plane token file must be private and bounded")
		}
		file, err := os.Open(absolute)
		if err != nil {
			return "", errors.New("credential broker config: read control-plane token file")
		}
		body, readErr := io.ReadAll(io.LimitReader(file, maxBrokerTokenBytes+1))
		after, statErr := file.Stat()
		closeErr := file.Close()
		if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maxBrokerTokenBytes || !os.SameFile(before, after) {
			return "", errors.New("credential broker config: control-plane token file changed during read")
		}
		defer func() {
			for index := range body {
				body[index] = 0
			}
		}()
		token := strings.TrimSuffix(strings.TrimSuffix(string(body), "\n"), "\r")
		if len(token) < 32 || len(token) > int(maxBrokerTokenBytes) || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
			return "", errors.New("credential broker config: control-plane token is invalid")
		}
		return token, nil
	}
	if _, err := read(context.Background()); err != nil {
		return nil, err
	}
	return read, nil
}

func listenPrivateUnix(socketPath string) (*net.UnixListener, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(socketPath))
	if err != nil {
		return nil, errors.New("credential broker socket: resolve path")
	}
	parent := filepath.Dir(absolute)
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
		(info.Mode().Perm() != 0o700 && info.Mode().Perm() != 0o710) {
		return nil, errors.New("credential broker socket: parent must be a private 0700 or group-traverse-only 0710 non-symlink directory")
	}
	canonical, err := filepath.EvalSymlinks(parent)
	if err != nil || filepath.Clean(canonical) != filepath.Clean(parent) {
		return nil, errors.New("credential broker socket: parent must have a stable canonical path")
	}
	if _, err := os.Lstat(absolute); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("credential broker socket: refusing existing path")
	}
	address, err := net.ResolveUnixAddr("unix", absolute)
	if err != nil {
		return nil, errors.New("credential broker socket: invalid address")
	}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		return nil, errors.New("credential broker socket: listen failed")
	}
	listener.SetUnlinkOnClose(true)
	if err := os.Chmod(absolute, 0o660); err != nil {
		_ = listener.Close()
		return nil, errors.New("credential broker socket: apply private mode")
	}
	return listener, nil
}

type jsonEventSink struct {
	mu     sync.Mutex
	output io.Writer
}

func (sink *jsonEventSink) Record(_ context.Context, event credentialbroker.AuditEvent) error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return json.NewEncoder(sink.output).Encode(event)
}

func (sink *jsonEventSink) lifecycle(code string) {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	_ = json.NewEncoder(sink.output).Encode(struct {
		Event string `json:"event"`
	}{Event: code})
}

var _ credentialbroker.AuditSink = (*jsonEventSink)(nil)
