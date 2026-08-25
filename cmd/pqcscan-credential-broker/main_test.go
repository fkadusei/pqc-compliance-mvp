package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"github.com/example/pqcscan/internal/transporttls"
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

func applyTestUnixListener(config *fileConfig) {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	config.ListenSocket = "/private/test-only.sock"
	config.WorkerPeerIdentity = peerIdentityConfig{Adapter: peeridentity.AdapterUnixPeerCredentialsV1,
		ExpectedUID: &uid, ExpectedGID: &gid}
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

func TestWorkerFacingMTLSBrokerExampleUsesExplicitNoFallbackListener(t *testing.T) {
	config, err := loadConfig(filepath.Join("..", "..", "config", "credential-broker.worker-mtls.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	settings, err := normalizeListener(config)
	if err != nil {
		t.Fatal(err)
	}
	if config.SchemaVersion != brokerConfigSchemaV5 || settings.adapter != brokerListenerMutualTLSTCPV1 ||
		settings.listenAddress != "0.0.0.0:8445" || settings.serverTLS == nil ||
		config.Listener == nil || config.Listener.MTLS == nil || !config.Listener.MTLS.AllowNonLoopback ||
		settings.serverTLS.ClientCRLFile == "" || settings.serverTLS.WorkloadIdentityFile == "" ||
		config.ListenSocket != "" || config.WorkerPeerIdentity.Adapter != "" {
		t.Fatalf("worker-facing mTLS example is ambiguous or incomplete: config=%+v settings=%+v", config, settings)
	}
}

func TestListenerSchemaRejectsMixedImplicitAndUnsafeTransport(t *testing.T) {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	for name, config := range map[string]fileConfig{
		"schema 4 with new listener": {SchemaVersion: brokerConfigSchemaV4, Listener: &listenerConfig{Adapter: brokerListenerMutualTLSTCPV1}},
		"schema 5 with legacy listener": {SchemaVersion: brokerConfigSchemaV5, ListenSocket: "/private/legacy.sock",
			Listener: &listenerConfig{Adapter: brokerListenerMutualTLSTCPV1, MTLS: &mtlsListenerConfig{ListenAddress: "127.0.0.1:8445"}}},
		"schema 5 missing listener": {SchemaVersion: brokerConfigSchemaV5},
		"mixed mTLS and Unix": {SchemaVersion: brokerConfigSchemaV5, Listener: &listenerConfig{Adapter: brokerListenerMutualTLSTCPV1,
			Unix: &unixListenerConfig{}, MTLS: &mtlsListenerConfig{ListenAddress: "127.0.0.1:8445"}}},
		"implicit adapter": {SchemaVersion: brokerConfigSchemaV5, Listener: &listenerConfig{Adapter: "auto"}},
		"hostname listener": {SchemaVersion: brokerConfigSchemaV5, Listener: &listenerConfig{Adapter: brokerListenerMutualTLSTCPV1,
			MTLS: &mtlsListenerConfig{ListenAddress: "localhost:8445"}}},
		"implicit non-loopback": {SchemaVersion: brokerConfigSchemaV5, Listener: &listenerConfig{Adapter: brokerListenerMutualTLSTCPV1,
			MTLS: &mtlsListenerConfig{ListenAddress: "0.0.0.0:8445"}}},
		"legacy peer mixed into schema 5": {SchemaVersion: brokerConfigSchemaV5,
			WorkerPeerIdentity: peerIdentityConfig{Adapter: peeridentity.AdapterUnixPeerCredentialsV1, ExpectedUID: &uid, ExpectedGID: &gid},
			Listener:           &listenerConfig{Adapter: brokerListenerMutualTLSTCPV1, MTLS: &mtlsListenerConfig{ListenAddress: "127.0.0.1:8445"}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := normalizeListener(config); err == nil {
				t.Fatal("mixed, missing, implicit, or unsafe listener accepted")
			}
		})
	}
}

func TestBrokerServerTLSLifecycleConfigurationIsBounded(t *testing.T) {
	defaults, err := serverLifecycleConfig(&serverTLSConfig{})
	if err != nil || defaults.ReloadInterval != 30*time.Second || defaults.RefreshBefore != 5*time.Minute || defaults.MaxStaleness != 2*time.Minute {
		t.Fatalf("defaults=%+v error=%v", defaults, err)
	}
	for _, config := range []*serverTLSConfig{{ReloadIntervalSeconds: -1}, {RefreshBeforeSeconds: 86401}, {MaxStalenessSeconds: 86401}} {
		if _, err := serverLifecycleConfig(config); err == nil {
			t.Fatalf("unsafe server lifecycle accepted: %+v", config)
		}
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
	config := fileConfig{SchemaVersion: brokerConfigSchemaV4, MaximumConcurrentRequests: 2, ControlPlane: testControlPlaneConfig(t),
		Signing: appsigning.Config{Adapter: "automatic"}, GitHub: githubConfig{APIBaseURL: server.URL,
			APIVersion: "2026-03-10", AllowPlaintextLoopback: true, RequestTimeoutSeconds: 2,
			AppClientID: "Iv1.example", Repositories: []credentialbroker.GitHubRepositoryGrant{{IntegrationID: "github-001",
				RepositoryID: "acme/payments", InstallationID: 42, ProviderRepositoryID: 9001}}}}
	applyTestUnixListener(&config)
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
		SchemaVersion:             brokerConfigSchemaV4,
		MaximumConcurrentRequests: 2,
		ControlPlane:              testControlPlaneConfig(t),
		Signing:                   appsigning.Config{Adapter: appsigning.AdapterDevelopmentRSAFile, DevelopmentKeyFile: keyPath},
		GitHub: githubConfig{APIBaseURL: server.URL, APIVersion: "2026-03-10", AllowPlaintextLoopback: true,
			RequestTimeoutSeconds: 2, AppClientID: "Iv1.example",
			Repositories: []credentialbroker.GitHubRepositoryGrant{{IntegrationID: "github-001", RepositoryID: "acme/payments", InstallationID: 42, ProviderRepositoryID: 9001}}},
	}
	applyTestUnixListener(&config)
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
		SchemaVersion:             brokerConfigSchemaV4,
		MaximumConcurrentRequests: 2,
		ControlPlane:              testControlPlaneConfig(t),
		Signing:                   appsigning.Config{Adapter: appsigning.AdapterDevelopmentRSAFile, DevelopmentKeyFile: keyPath},
		GitHub: githubConfig{APIBaseURL: provider.URL, APIVersion: "2026-03-10", AllowPlaintextLoopback: true,
			RequestTimeoutSeconds: 2, AppClientID: "Iv1.example",
			Repositories: []credentialbroker.GitHubRepositoryGrant{{IntegrationID: "github-001", RepositoryID: "acme/payments", InstallationID: 42, ProviderRepositoryID: 9001}}},
	}
	applyTestUnixListener(&config)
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

type commandMTLSFixture struct {
	caFile, serverCertificateFile, serverKeyFile, clientCertificateFile, clientKeyFile, identitiesFile string
	serverSPIFFEID                                                                                     string
}

func newCommandMTLSFixture(t *testing.T) commandMTLSFixture {
	t.Helper()
	now := time.Now().UTC()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(500), Subject: pkix.Name{CommonName: "PQCScan command test CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, usage x509.ExtKeyUsage, dnsName, spiffeID string) ([]byte, []byte, []byte) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		identity, err := url.Parse(spiffeID)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "PQCScan command identity"},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{usage}, URIs: []*url.URL{identity}}
		if dnsName != "" {
			template.DNSNames = []string{dnsName}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, ca, public, caPrivate)
		if err != nil {
			t.Fatal(err)
		}
		privateDER, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	}
	serverSPIFFEID := "spiffe://pqcscan.test/organizations/org-001/credential-brokers/worker-broker-001"
	_, serverCertificate, serverKey := issue(501, x509.ExtKeyUsageServerAuth, "localhost", serverSPIFFEID)
	clientSPIFFEID := "spiffe://pqcscan.test/organizations/org-001/runners/runner-001"
	clientDER, clientCertificate, clientKey := issue(502, x509.ExtKeyUsageClientAuth, "", clientSPIFFEID)
	directory := t.TempDir()
	write := func(name string, body []byte, mode os.FileMode) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, body, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	fingerprint := sha512.Sum384(clientDER)
	identities, err := json.Marshal(map[string]any{"schema_version": "1.0.0", "trust_domain": "pqcscan.test",
		"identities": []map[string]string{{"spiffe_id": clientSPIFFEID, "certificate_sha384": hex.EncodeToString(fingerprint[:])}}})
	if err != nil {
		t.Fatal(err)
	}
	return commandMTLSFixture{
		caFile:                write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644),
		serverCertificateFile: write("server.pem", serverCertificate, 0o644), serverKeyFile: write("server-key.pem", serverKey, 0o600),
		clientCertificateFile: write("client.pem", clientCertificate, 0o644), clientKeyFile: write("client-key.pem", clientKey, 0o600),
		identitiesFile: write("identities.json", identities, 0o644), serverSPIFFEID: serverSPIFFEID,
	}
}

func TestExecutableWorkerBrokerMTLSLifecycle(t *testing.T) {
	fixture := newCommandMTLSFixture(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "github-app.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}
	token := "ghs_mtls-command-lifecycle-canary"
	provider := newLocalHTTPServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodDelete && request.URL.Path == "/installation/token" {
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(writer).Encode(map[string]any{"token": token, "expires_at": time.Now().UTC().Add(time.Hour),
			"permissions": map[string]string{"contents": "read"}, "repositories": []map[string]any{{"id": 9001}}})
	}))
	defer provider.Close()
	config := fileConfig{SchemaVersion: brokerConfigSchemaV5, MaximumConcurrentRequests: 2,
		Listener: &listenerConfig{Adapter: brokerListenerMutualTLSTCPV1, MTLS: &mtlsListenerConfig{ListenAddress: "127.0.0.1:0",
			ServerTLS: serverTLSConfig{CertificateFile: fixture.serverCertificateFile, PrivateKeyFile: fixture.serverKeyFile,
				ClientCAFile: fixture.caFile, WorkloadIdentityFile: fixture.identitiesFile}}},
		ControlPlane: testControlPlaneConfig(t),
		Signing:      appsigning.Config{Adapter: appsigning.AdapterDevelopmentRSAFile, DevelopmentKeyFile: keyPath},
		GitHub: githubConfig{APIBaseURL: provider.URL, APIVersion: "2026-03-10", AllowPlaintextLoopback: true,
			RequestTimeoutSeconds: 2, AppClientID: "Iv1.example",
			Repositories: []credentialbroker.GitHubRepositoryGrant{{IntegrationID: "github-001", RepositoryID: "acme/payments", InstallationID: 42, ProviderRepositoryID: 9001}}}}
	settings, err := normalizeListener(config)
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	handler, serverTLS, err := buildHandlerRuntime(t.Context(), config, settings, &jsonEventSink{output: &audit})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := listenBroker(settings, serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	clientLifecycle, err := transporttls.NewClientLifecycle(t.Context(), transporttls.FileClientSource{
		CertificateFile: fixture.clientCertificateFile, PrivateKeyFile: fixture.clientKeyFile,
		ServerCAFile: fixture.caFile, ServerName: "localhost"},
		"spiffe://pqcscan.test/organizations/org-001/runners/runner-001",
		transporttls.LifecycleConfig{ReloadInterval: time.Second, RefreshBefore: time.Minute, MaxStaleness: time.Minute, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	transport, err := transporttls.NewSPIFFELifecycleHTTPTransport(clientLifecycle, fixture.serverSPIFFEID)
	if err != nil {
		t.Fatal(err)
	}
	client, err := worker.NewHTTPWorkerCredentialBroker(worker.HTTPWorkerCredentialBrokerConfig{
		BaseURL: "https://" + listener.Addr().String(), Client: &http.Client{Transport: transport, Timeout: 2 * time.Second}, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := client.Credential(context.Background(), testRepositoryCredentialRequest())
	if err != nil || credential.AccessToken != token {
		t.Fatalf("credential=%+v error=%v", credential, err)
	}
	if err := client.ConfirmCredentialCleanup(context.Background(), credential); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(audit.String(), token) || !strings.Contains(audit.String(), "repository_credential_issued") {
		t.Fatalf("unsafe or incomplete mTLS audit=%q", audit.String())
	}
}
