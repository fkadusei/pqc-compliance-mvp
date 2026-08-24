package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/appsigning"
	"github.com/example/pqcscan/internal/credentialbroker"
	"github.com/example/pqcscan/internal/peeridentity"
	"github.com/example/pqcscan/internal/providerauth"
	"github.com/example/pqcscan/internal/worker"
)

func newLocalHTTPServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener = listener
	server.Start()
	return server
}

func testControlPlaneConfig(t *testing.T) controlPlaneConfig {
	t.Helper()
	token := strings.Repeat("b", 32)
	credentialID := "credential-" + strings.Repeat("a", 96)
	server := newLocalHTTPServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+token {
			http.Error(writer, "forbidden", http.StatusForbidden)
			return
		}
		switch request.URL.Path {
		case "/v1/credential-broker/repository-authorizations":
			var scope providerauth.RepositoryCredentialRequest
			decoder := json.NewDecoder(request.Body)
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&scope); err != nil || providerauth.ValidateRequest(scope) != nil {
				http.Error(writer, "invalid", http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			writer.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(writer).Encode(providerauth.RepositoryCredentialAuthorization{
				SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: credentialID,
				AuthorizedUntil: now.Add(30 * time.Minute), QuarantineUntil: now.Add(65 * time.Minute),
			})
		case "/v1/credential-broker/repository-issuances", "/v1/credential-broker/repository-non-issuances",
			"/v1/credential-broker/repository-cleanup-authorizations", "/v1/credential-broker/repository-cleanups":
			writer.WriteHeader(http.StatusNoContent)
		default:
			http.Error(writer, "forbidden", http.StatusForbidden)
		}
	}))
	t.Cleanup(server.Close)
	tokenPath := filepath.Join(t.TempDir(), "broker-control-token")
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return controlPlaneConfig{BaseURL: server.URL, AllowPlaintextLoopback: true, TokenFile: tokenPath, RequestTimeoutSeconds: 2}
}

func testRepositoryCredentialRequest() worker.RepositoryCredentialRequest {
	return worker.RepositoryCredentialRequest{SchemaVersion: providerauth.RepositoryCredentialRequestSchemaVersion,
		Provider: worker.ProviderGitHub, IntegrationID: "github-001", RepositoryID: "acme/payments",
		Permission: worker.PermissionReadRepositoryContents,
		Authority: providerauth.RepositoryAuthority{OrganizationID: "org-001", RunnerID: "runner-001", JobID: "job-001",
			LeaseID: "lease-001", LeaseAttempt: 1, CommitSHA: "0123456789abcdef0123456789abcdef01234567",
			AcquisitionGrant: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}}
}

func TestBrokerVersionAndUsage(t *testing.T) {
	var output bytes.Buffer
	if err := run(t.Context(), []string{"version"}, &output, &output); err != nil || strings.TrimSpace(output.String()) == "" {
		t.Fatalf("version output=%q error=%v", output.String(), err)
	}
	if err := run(t.Context(), nil, &output, &output); err == nil {
		t.Fatal("missing command accepted")
	}
}

func TestCredentialBrokerExampleLoadsStrictly(t *testing.T) {
	config, err := loadConfig(filepath.Join("..", "..", "config", "credential-broker.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if config.SchemaVersion != "4.0.0" || config.WorkerPeerIdentity.Adapter != peeridentity.AdapterUnixPeerCredentialsV1 ||
		config.WorkerPeerIdentity.ExpectedUID == nil || config.WorkerPeerIdentity.ExpectedGID == nil ||
		config.ControlPlane.Authentication != credentialbroker.ControlPlaneAuthenticationDevelopmentBearer || config.ControlPlane.TokenFile == "" ||
		config.Signing.Adapter != "development_rsa_file" || len(config.GitHub.Repositories) != 1 || config.GitHub.Repositories[0].ProviderRepositoryID < 1 {
		t.Fatalf("invalid example config: %+v", config)
	}
	path := filepath.Join(t.TempDir(), "broker.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":"1.0.0","unknown":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("unknown broker configuration field accepted")
	}
}

func TestCredentialBrokerMTLSExampleLoadsStrictly(t *testing.T) {
	config, err := loadConfig(filepath.Join("..", "..", "config", "credential-broker.mtls.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if config.ControlPlane.Authentication != credentialbroker.ControlPlaneAuthenticationMTLS || config.ControlPlane.TokenFile != "" || config.ControlPlane.TLS == nil ||
		config.ControlPlane.TLS.ServerName == "" || config.ControlPlane.TLS.ExpectedSPIFFEID == "" ||
		config.ControlPlane.TLS.ReloadIntervalSeconds != 30 || config.ControlPlane.TLS.RefreshBeforeSeconds != 300 ||
		config.ControlPlane.TLS.MaxStalenessSeconds != 120 || config.Signing.Adapter != appsigning.AdapterAWSKMSImportedRSA ||
		config.Signing.AWSKMS == nil || config.Signing.DevelopmentKeyFile != "" {
		t.Fatalf("invalid mTLS broker example: %+v", config.ControlPlane)
	}
}

func TestBrokerTLSLifecycleConfigurationIsBounded(t *testing.T) {
	defaults, err := clientLifecycleConfig(&clientTLSConfig{})
	if err != nil || defaults.ReloadInterval != 30*time.Second || defaults.RefreshBefore != 5*time.Minute || defaults.MaxStaleness != 2*time.Minute {
		t.Fatalf("defaults=%+v error=%v", defaults, err)
	}
	for name, config := range map[string]*clientTLSConfig{
		"reload too short":   {ReloadIntervalSeconds: -1},
		"reload too long":    {ReloadIntervalSeconds: 3601},
		"renewal too long":   {RefreshBeforeSeconds: 86401},
		"staleness too long": {MaxStalenessSeconds: 86401},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := clientLifecycleConfig(config); err == nil {
				t.Fatal("unsafe lifecycle configuration accepted")
			}
		})
	}
}

func TestBuildHandlerRejectsUnknownSignerWithoutFallback(t *testing.T) {
	server := newLocalHTTPServer(t, http.NotFoundHandler())
	defer server.Close()
	config := fileConfig{MaximumConcurrentRequests: 2, ControlPlane: testControlPlaneConfig(t),
		Signing: appsigning.Config{Adapter: "automatic"}, GitHub: githubConfig{APIBaseURL: server.URL,
			APIVersion: "2026-03-10", AllowPlaintextLoopback: true, RequestTimeoutSeconds: 2,
			AppClientID: "Iv1.example", Repositories: []credentialbroker.GitHubRepositoryGrant{{IntegrationID: "github-001",
				RepositoryID: "acme/payments", InstallationID: 42, ProviderRepositoryID: 9001}}}}
	if _, err := buildHandler(t.Context(), config, &jsonEventSink{output: &bytes.Buffer{}}); err == nil || !strings.Contains(err.Error(), "unsupported custody adapter") {
		t.Fatalf("unsupported signer error=%v", err)
	}
}

func TestWorkerPeerIdentityConfigurationIsExplicitAndClosed(t *testing.T) {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	for name, config := range map[string]peerIdentityConfig{
		"missing adapter": {ExpectedUID: &uid, ExpectedGID: &gid},
		"missing uid":     {Adapter: peeridentity.AdapterUnixPeerCredentialsV1, ExpectedGID: &gid},
		"missing gid":     {Adapter: peeridentity.AdapterUnixPeerCredentialsV1, ExpectedUID: &uid},
		"unknown adapter": {Adapter: "trust_socket_path", ExpectedUID: &uid, ExpectedGID: &gid},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newWorkerPeerVerifier(config); err == nil {
				t.Fatal("incomplete peer identity configuration accepted")
			}
		})
	}
	if _, err := newWorkerPeerVerifier(peerIdentityConfig{Adapter: peeridentity.AdapterUnixPeerCredentialsV1, ExpectedUID: &uid, ExpectedGID: &gid}); err != nil {
		t.Fatal(err)
	}
}

func TestBuildHandlerAcceptsGovernedEvaluationConfiguration(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "github-app.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}
	server := newLocalHTTPServer(t, http.NotFoundHandler())
	defer server.Close()
	config := fileConfig{
		MaximumConcurrentRequests: 2,
		ControlPlane:              testControlPlaneConfig(t),
		Signing:                   appsigning.Config{Adapter: appsigning.AdapterDevelopmentRSAFile, DevelopmentKeyFile: keyPath},
		GitHub: githubConfig{APIBaseURL: server.URL, APIVersion: "2026-03-10", AllowPlaintextLoopback: true,
			RequestTimeoutSeconds: 2, AppClientID: "Iv1.example",
			Repositories: []credentialbroker.GitHubRepositoryGrant{{IntegrationID: "github-001", RepositoryID: "acme/payments", InstallationID: 42, ProviderRepositoryID: 9001}}},
	}
	if _, err := buildHandler(t.Context(), config, &jsonEventSink{output: &bytes.Buffer{}}); err != nil {
		t.Fatal(err)
	}
}

func TestListenPrivateUnixRejectsExistingPathAndCleansSocket(t *testing.T) {
	temporaryRoot := os.TempDir()
	if runtime.GOOS == "darwin" {
		temporaryRoot = "/private/tmp"
	}
	directory, err := os.MkdirTemp(temporaryRoot, "pqc-broker-command-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(directory, "broker.sock")
	listener, err := listenPrivateUnix(socket)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o660 {
		t.Fatalf("socket info=%v error=%v", info, err)
	}
	if _, err := listenPrivateUnix(socket); err == nil {
		t.Fatal("existing socket path replaced")
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Fatalf("socket remained after close: %v", err)
	}
	groupDirectory, err := os.MkdirTemp(temporaryRoot, "pqc-broker-group-command-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(groupDirectory) })
	if err := os.Chmod(groupDirectory, 0o710); err != nil {
		t.Fatal(err)
	}
	groupSocket := filepath.Join(groupDirectory, "broker.sock")
	groupListener, err := listenPrivateUnix(groupSocket)
	if err != nil {
		t.Fatalf("group-traverse-only production directory rejected: %v", err)
	}
	groupInfo, err := os.Lstat(groupSocket)
	if err != nil || groupInfo.Mode().Perm() != 0o660 {
		t.Fatalf("group socket info=%v error=%v", groupInfo, err)
	}
	_ = groupListener.Close()
}

func TestWorkerClientToBrokerToGitHubIssuerLifecycle(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "github-app.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}
	token := "ghs_end-to-end-installation-token"
	provider := newLocalHTTPServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodDelete && request.URL.Path == "/installation/token" {
			if request.Header.Get("Authorization") != "Bearer "+token {
				http.Error(writer, "invalid request", http.StatusBadRequest)
				return
			}
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		if request.URL.Path != "/app/installations/42/access_tokens" || !strings.HasPrefix(request.Header.Get("Authorization"), "Bearer ") {
			http.Error(writer, "invalid request", http.StatusBadRequest)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(writer).Encode(map[string]any{"token": token, "expires_at": time.Now().UTC().Add(time.Hour),
			"permissions": map[string]string{"contents": "read"}, "repositories": []map[string]any{{"id": 9001}}})
	}))
	defer provider.Close()
	var audit bytes.Buffer
	config := fileConfig{
		MaximumConcurrentRequests: 2,
		ControlPlane:              testControlPlaneConfig(t),
		Signing:                   appsigning.Config{Adapter: appsigning.AdapterDevelopmentRSAFile, DevelopmentKeyFile: keyPath},
		GitHub: githubConfig{APIBaseURL: provider.URL, APIVersion: "2026-03-10", AllowPlaintextLoopback: true,
			RequestTimeoutSeconds: 2, AppClientID: "Iv1.example",
			Repositories: []credentialbroker.GitHubRepositoryGrant{{IntegrationID: "github-001", RepositoryID: "acme/payments", InstallationID: 42, ProviderRepositoryID: 9001}}},
	}
	handler, err := buildHandler(t.Context(), config, &jsonEventSink{output: &audit})
	if err != nil {
		t.Fatal(err)
	}
	temporaryRoot := os.TempDir()
	if runtime.GOOS == "darwin" {
		temporaryRoot = "/private/tmp"
	}
	directory, err := os.MkdirTemp(temporaryRoot, "pqc-broker-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(directory, "broker.sock")
	listener, err := listenPrivateUnix(socket)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := peeridentity.NewUnixPeerVerifier(peeridentity.UnixPeerPolicy{ExpectedUID: uint32(os.Geteuid()), ExpectedGID: uint32(os.Getegid())})
	if err != nil {
		t.Fatal(err)
	}
	authenticatedListener, err := peeridentity.NewAuthenticatedListener(listener, verifier)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	go func() { _ = server.Serve(authenticatedListener) }()
	t.Cleanup(func() { _ = server.Close() })
	client, err := worker.NewUnixCredentialBroker(worker.UnixCredentialBrokerConfig{SocketPath: socket, Timeout: 2 * time.Second,
		PeerPolicy: peeridentity.UnixPeerPolicy{ExpectedUID: uint32(os.Geteuid()), ExpectedGID: uint32(os.Getegid())}})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := client.Credential(t.Context(), testRepositoryCredentialRequest())
	if err != nil || credential.AccessToken != token {
		t.Fatalf("credential=%+v error=%v", credential, err)
	}
	if err := client.ConfirmCredentialCleanup(t.Context(), credential); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(audit.String(), token) || !strings.Contains(audit.String(), "repository_credential_issued") || !strings.Contains(audit.String(), "acme/payments") {
		t.Fatalf("unsafe or incomplete audit=%q", audit.String())
	}
}
