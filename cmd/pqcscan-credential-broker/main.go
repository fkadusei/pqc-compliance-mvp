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
	"github.com/example/pqcscan/internal/appsigning"
	"github.com/example/pqcscan/internal/controlplane"
	"github.com/example/pqcscan/internal/credentialbroker"
	"github.com/example/pqcscan/internal/peeridentity"
	"github.com/example/pqcscan/internal/transporttls"
)

const maxBrokerConfigBytes int64 = 1 << 20
const maxBrokerTokenBytes int64 = 4096

const (
	brokerConfigSchemaV4         = "4.0.0"
	brokerConfigSchemaV5         = "5.0.0"
	brokerListenerUnixPeerV1     = "unix_peer_credentials_v1"
	brokerListenerMutualTLSTCPV1 = "mtls_tcp_v1"
)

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
	settings, err := normalizeListener(config)
	if err != nil {
		return err
	}
	handler, serverTLS, err := buildHandlerRuntime(ctx, config, settings, events)
	if err != nil {
		return err
	}
	listener, err := listenBroker(settings, serverTLS)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.Serve(listener) }()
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
	ListenSocket              string             `json:"listen_socket,omitempty"`
	MaximumConcurrentRequests int                `json:"maximum_concurrent_requests"`
	WorkerPeerIdentity        peerIdentityConfig `json:"worker_peer_identity,omitempty"`
	Listener                  *listenerConfig    `json:"listener,omitempty"`
	ControlPlane              controlPlaneConfig `json:"control_plane"`
	Signing                   appsigning.Config  `json:"signing"`
	GitHub                    githubConfig       `json:"github"`
}

type peerIdentityConfig struct {
	Adapter     string  `json:"adapter"`
	ExpectedUID *uint32 `json:"expected_uid"`
	ExpectedGID *uint32 `json:"expected_gid"`
}

type listenerConfig struct {
	Adapter string              `json:"adapter"`
	Unix    *unixListenerConfig `json:"unix,omitempty"`
	MTLS    *mtlsListenerConfig `json:"mtls,omitempty"`
}

type unixListenerConfig struct {
	SocketPath   string             `json:"socket_path"`
	PeerIdentity peerIdentityConfig `json:"peer_identity"`
}

type mtlsListenerConfig struct {
	ListenAddress    string          `json:"listen_address"`
	AllowNonLoopback bool            `json:"allow_non_loopback"`
	ServerTLS        serverTLSConfig `json:"server_tls"`
}

type serverTLSConfig struct {
	CertificateFile       string `json:"certificate_file"`
	PrivateKeyFile        string `json:"private_key_file"`
	ClientCAFile          string `json:"client_ca_file"`
	ClientCRLFile         string `json:"client_crl_file,omitempty"`
	WorkloadIdentityFile  string `json:"workload_identity_file"`
	ReloadIntervalSeconds int    `json:"reload_interval_seconds,omitempty"`
	RefreshBeforeSeconds  int    `json:"refresh_before_seconds,omitempty"`
	MaxStalenessSeconds   int    `json:"max_staleness_seconds,omitempty"`
}

type normalizedListener struct {
	adapter       string
	socketPath    string
	peerIdentity  peerIdentityConfig
	listenAddress string
	serverTLS     *serverTLSConfig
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
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) ||
		(config.SchemaVersion != brokerConfigSchemaV4 && config.SchemaVersion != brokerConfigSchemaV5) {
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

func normalizeListener(config fileConfig) (normalizedListener, error) {
	if config.SchemaVersion == brokerConfigSchemaV4 {
		if config.Listener != nil {
			return normalizedListener{}, errors.New("credential broker config: schema 4 requires only the Unix listener fields")
		}
		if _, err := newWorkerPeerVerifier(config.WorkerPeerIdentity); err != nil {
			return normalizedListener{}, err
		}
		return normalizedListener{adapter: brokerListenerUnixPeerV1, socketPath: config.ListenSocket,
			peerIdentity: config.WorkerPeerIdentity}, nil
	}
	if config.SchemaVersion != brokerConfigSchemaV5 || config.Listener == nil || strings.TrimSpace(config.ListenSocket) != "" ||
		config.WorkerPeerIdentity.Adapter != "" || config.WorkerPeerIdentity.ExpectedUID != nil || config.WorkerPeerIdentity.ExpectedGID != nil {
		return normalizedListener{}, errors.New("credential broker config: schema 5 requires only one explicit listener adapter")
	}
	switch config.Listener.Adapter {
	case brokerListenerUnixPeerV1:
		if config.Listener.Unix == nil || config.Listener.MTLS != nil {
			return normalizedListener{}, errors.New("credential broker config: Unix listener requires only unix settings")
		}
		if _, err := newWorkerPeerVerifier(config.Listener.Unix.PeerIdentity); err != nil {
			return normalizedListener{}, err
		}
		return normalizedListener{adapter: brokerListenerUnixPeerV1, socketPath: config.Listener.Unix.SocketPath,
			peerIdentity: config.Listener.Unix.PeerIdentity}, nil
	case brokerListenerMutualTLSTCPV1:
		if config.Listener.MTLS == nil || config.Listener.Unix != nil {
			return normalizedListener{}, errors.New("credential broker config: mTLS listener requires only mtls settings")
		}
		if err := validateListenAddress(config.Listener.MTLS.ListenAddress, config.Listener.MTLS.AllowNonLoopback); err != nil {
			return normalizedListener{}, err
		}
		server := config.Listener.MTLS.ServerTLS
		return normalizedListener{adapter: brokerListenerMutualTLSTCPV1, listenAddress: config.Listener.MTLS.ListenAddress,
			serverTLS: &server}, nil
	default:
		return normalizedListener{}, errors.New("credential broker config: listener adapter must be unix_peer_credentials_v1 or mtls_tcp_v1")
	}
}

func buildHandler(ctx context.Context, config fileConfig, audit credentialbroker.AuditSink) (*credentialbroker.BrokerHandler, error) {
	settings, err := normalizeListener(config)
	if err != nil {
		return nil, err
	}
	handler, _, err := buildHandlerRuntime(ctx, config, settings, audit)
	return handler, err
}

func buildHandlerRuntime(ctx context.Context, config fileConfig, settings normalizedListener,
	audit credentialbroker.AuditSink) (*credentialbroker.BrokerHandler, *tls.Config, error) {
	if config.GitHub.RequestTimeoutSeconds < 1 || config.GitHub.RequestTimeoutSeconds > 120 {
		return nil, nil, errors.New("credential broker config: GitHub timeout is outside reviewed bounds")
	}
	if config.ControlPlane.RequestTimeoutSeconds < 1 || config.ControlPlane.RequestTimeoutSeconds > 60 {
		return nil, nil, errors.New("credential broker config: control-plane timeout is outside reviewed bounds")
	}
	var peer credentialbroker.WorkerPeerAuthenticator
	var serverTLS *tls.Config
	if settings.adapter == brokerListenerMutualTLSTCPV1 {
		if settings.serverTLS == nil {
			return nil, nil, errors.New("credential broker config: mTLS server configuration is required")
		}
		lifecycle, lifecycleErr := serverLifecycleConfig(settings.serverTLS)
		if lifecycleErr != nil {
			return nil, nil, lifecycleErr
		}
		manager, tlsErr := transporttls.NewServerLifecycle(ctx, transporttls.FileServerSource{
			CertificateFile: settings.serverTLS.CertificateFile, PrivateKeyFile: settings.serverTLS.PrivateKeyFile,
			ClientCAFile: settings.serverTLS.ClientCAFile,
		}, lifecycle)
		if tlsErr != nil {
			return nil, nil, tlsErr
		}
		if strings.TrimSpace(settings.serverTLS.ClientCRLFile) == "" {
			serverTLS, tlsErr = manager.ServerTLSConfig()
		} else {
			revocations, revocationErr := transporttls.NewRevocationLifecycle(ctx,
				transporttls.FileRevocationSource{Path: settings.serverTLS.ClientCRLFile},
				transporttls.RevocationLifecycleConfig{ReloadInterval: lifecycle.ReloadInterval,
					MaxStaleness: lifecycle.MaxStaleness, Now: time.Now})
			if revocationErr != nil {
				return nil, nil, revocationErr
			}
			serverTLS, tlsErr = manager.ServerTLSConfigWithRevocation(revocations)
		}
		if tlsErr != nil {
			return nil, nil, tlsErr
		}
		workloads, workloadErr := controlplane.NewRefreshingMTLSWorkloadAuthenticator(ctx,
			controlplane.FileWorkloadIdentitySource{Path: settings.serverTLS.WorkloadIdentityFile},
			controlplane.WorkloadIdentityLifecycleConfig{ReloadInterval: lifecycle.ReloadInterval,
				MaxStaleness: lifecycle.MaxStaleness, Now: time.Now})
		if workloadErr != nil {
			return nil, nil, workloadErr
		}
		peer, workloadErr = credentialbroker.NewMTLSWorkerPeerAuthenticator(workloads)
		if workloadErr != nil {
			return nil, nil, workloadErr
		}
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
			return nil, nil, errors.New("credential broker config: development_bearer must not include mTLS settings")
		}
		tokenSource, err = newFileTokenSource(config.ControlPlane.TokenFile)
		if err != nil {
			return nil, nil, err
		}
	case credentialbroker.ControlPlaneAuthenticationMTLS:
		if config.ControlPlane.TLS == nil || strings.TrimSpace(config.ControlPlane.TokenFile) != "" {
			return nil, nil, errors.New("credential broker config: mtls requires TLS settings and forbids token_file")
		}
		lifecycleConfig, lifecycleErr := clientLifecycleConfig(config.ControlPlane.TLS)
		if lifecycleErr != nil {
			return nil, nil, lifecycleErr
		}
		manager, tlsErr := transporttls.NewClientLifecycle(context.Background(), transporttls.FileClientSource{
			CertificateFile: config.ControlPlane.TLS.CertificateFile, PrivateKeyFile: config.ControlPlane.TLS.PrivateKeyFile,
			ServerCAFile: config.ControlPlane.TLS.ServerCAFile, ServerName: config.ControlPlane.TLS.ServerName},
			config.ControlPlane.TLS.ExpectedSPIFFEID, lifecycleConfig)
		if tlsErr != nil {
			return nil, nil, tlsErr
		}
		transport, transportErr := transporttls.NewLifecycleHTTPTransport(manager)
		if transportErr != nil {
			return nil, nil, transportErr
		}
		client.Transport = transport
	default:
		return nil, nil, errors.New("credential broker config: control-plane authentication must be development_bearer or mtls")
	}
	authorizer, err := credentialbroker.NewHTTPLeaseAuthorizer(credentialbroker.HTTPLeaseAuthorizerConfig{
		BaseURL: config.ControlPlane.BaseURL, AllowPlaintextLoopback: config.ControlPlane.AllowPlaintextLoopback,
		Client: client, Authentication: authentication, TokenSource: tokenSource,
	})
	if err != nil {
		return nil, nil, err
	}
	signer, err := appsigning.Build(ctx, config.Signing)
	if err != nil {
		return nil, nil, err
	}
	jwtSource, err := credentialbroker.NewGitHubAppJWTSource(config.GitHub.AppClientID, signer, time.Now)
	if err != nil {
		return nil, nil, err
	}
	issuer, err := credentialbroker.NewGitHubInstallationTokenSource(credentialbroker.GitHubInstallationTokenSourceConfig{
		BaseURL: config.GitHub.APIBaseURL, APIVersion: config.GitHub.APIVersion,
		AllowPlaintextLoopback: config.GitHub.AllowPlaintextLoopback,
		Client:                 &http.Client{Timeout: time.Duration(config.GitHub.RequestTimeoutSeconds) * time.Second},
		JWTSource:              jwtSource, Repositories: config.GitHub.Repositories, Now: time.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	if settings.adapter == brokerListenerMutualTLSTCPV1 {
		handler, handlerErr := credentialbroker.NewAuthenticatedBrokerHandler(issuer, authorizer, audit, peer, time.Now,
			config.MaximumConcurrentRequests)
		return handler, serverTLS, handlerErr
	}
	handler, handlerErr := credentialbroker.NewBrokerHandler(issuer, authorizer, audit, time.Now,
		config.MaximumConcurrentRequests)
	return handler, nil, handlerErr
}

func serverLifecycleConfig(config *serverTLSConfig) (transporttls.LifecycleConfig, error) {
	if config == nil {
		return transporttls.LifecycleConfig{}, errors.New("credential broker config: mTLS server lifecycle configuration is required")
	}
	reload, refresh, staleness := config.ReloadIntervalSeconds, config.RefreshBeforeSeconds, config.MaxStalenessSeconds
	if reload == 0 {
		reload = 30
	}
	if refresh == 0 {
		refresh = 300
	}
	if staleness == 0 {
		staleness = 120
	}
	if reload < 1 || reload > 3600 || refresh < 1 || refresh > 86400 || staleness < 1 || staleness > 86400 {
		return transporttls.LifecycleConfig{}, errors.New("credential broker config: mTLS server lifecycle bounds are invalid")
	}
	return transporttls.LifecycleConfig{ReloadInterval: time.Duration(reload) * time.Second,
		RefreshBefore: time.Duration(refresh) * time.Second, MaxStaleness: time.Duration(staleness) * time.Second,
		Now: time.Now}, nil
}

func listenBroker(settings normalizedListener, serverTLS *tls.Config) (net.Listener, error) {
	switch settings.adapter {
	case brokerListenerUnixPeerV1:
		listener, err := listenPrivateUnix(settings.socketPath)
		if err != nil {
			return nil, err
		}
		verifier, err := newWorkerPeerVerifier(settings.peerIdentity)
		if err != nil {
			_ = listener.Close()
			return nil, err
		}
		authenticated, err := peeridentity.NewAuthenticatedListener(listener, verifier)
		if err != nil {
			_ = listener.Close()
			return nil, errors.New("credential broker: create authenticated listener")
		}
		return authenticated, nil
	case brokerListenerMutualTLSTCPV1:
		if serverTLS == nil {
			return nil, errors.New("credential broker: mTLS listener configuration unavailable")
		}
		listener, err := net.Listen("tcp", settings.listenAddress)
		if err != nil {
			return nil, errors.New("credential broker: TCP listener unavailable")
		}
		return tls.NewListener(listener, serverTLS), nil
	default:
		return nil, errors.New("credential broker: listener adapter unavailable")
	}
}

func validateListenAddress(address string, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	if err != nil || host == "" || ip == nil {
		return errors.New("credential broker config: listen_address must use an explicit IP and port")
	}
	if !ip.IsLoopback() && !allowNonLoopback {
		return errors.New("credential broker config: non-loopback listen_address requires explicit approval")
	}
	return nil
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
