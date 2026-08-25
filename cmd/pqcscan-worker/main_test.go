package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/keyprovider/gcpkms"
	"github.com/example/pqcscan/internal/peeridentity"
	"github.com/example/pqcscan/internal/worker"
)

func TestWorkerVersionAndUsage(t *testing.T) {
	var output bytes.Buffer
	if err := run(t.Context(), []string{"version"}, &output, &output); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(output.String()) == "" {
		t.Fatal("version was empty")
	}
	if err := run(t.Context(), nil, &output, &output); err == nil {
		t.Fatal("missing command accepted")
	}
}

func TestInitDevelopmentCreatesPrivateLoadableCredentialsWithoutOverwrite(t *testing.T) {
	directory := t.TempDir()
	tokenPath := filepath.Join(directory, "token")
	signingPath := filepath.Join(directory, "signing.json")
	var output bytes.Buffer
	if err := run(t.Context(), []string{"init-development", "--token-file", tokenPath, "--signing-file", signingPath}, &output, &output); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{tokenPath, signingPath} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("credential mode path=%s info=%v error=%v", path, info, err)
		}
	}
	if _, err := worker.NewFileTokenSource(tokenPath); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.NewDevelopmentFileHybridSigner(signingPath); err != nil {
		t.Fatal(err)
	}
	tokenBody, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	var signingDocument struct {
		MLDSA65 struct {
			Seed string `json:"seed_base64"`
		} `json:"ml_dsa_65"`
		Ed25519 struct {
			Seed string `json:"seed_base64"`
		} `json:"ed25519"`
	}
	signingBody, err := os.ReadFile(signingPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(signingBody, &signingDocument); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{strings.TrimSpace(string(tokenBody)), signingDocument.MLDSA65.Seed, signingDocument.Ed25519.Seed} {
		if strings.Contains(output.String(), secret) {
			t.Fatal("development setup output exposed private credential material")
		}
	}
	if err := run(t.Context(), []string{"init-development", "--token-file", tokenPath, "--signing-file", signingPath}, &output, &output); err == nil {
		t.Fatal("existing credentials were overwritten")
	}
}

func TestInitRuntimeCreatesPrivateIdempotentDirectories(t *testing.T) {
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace")
	outbox := filepath.Join(root, "outbox")
	args := []string{"init-runtime", "--workspace-directory", workspace, "--outbox-directory", outbox}
	for attempt := 0; attempt < 2; attempt++ {
		var output bytes.Buffer
		if err := run(t.Context(), args, &output, &output); err != nil {
			t.Fatal(err)
		}
		if output.String() != "worker runtime ready\n" {
			t.Fatalf("unexpected output %q", output.String())
		}
	}
	for _, path := range []string{workspace, outbox} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("unsafe prepared path %s", path)
		}
	}
	var output bytes.Buffer
	if err := run(t.Context(), []string{"init-runtime", "--workspace-directory", workspace}, &output, &output); err == nil {
		t.Fatal("incomplete runtime preparation accepted")
	}
}

func TestLoadWorkerConfigStrictAndBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":"1.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := loadWorkerConfig(path)
	if err != nil || config.SchemaVersion != "1.0.0" {
		t.Fatalf("config=%+v error=%v", config, err)
	}
	if err := os.WriteFile(path, []byte(`{"schema_version":"1.0.0","unknown":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWorkerConfig(path); err == nil {
		t.Fatal("unknown field accepted")
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWorkerConfig(path); err == nil {
		t.Fatal("writable worker configuration accepted")
	}
}

func TestGitHubWorkerExampleUsesStrictGovernedConfiguration(t *testing.T) {
	config, err := loadWorkerConfig(filepath.Join("..", "..", "config", "worker.github.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	github := config.RepositorySource.GitHub
	if config.RepositorySource.Adapter != "github_api" || github == nil || len(github.Repositories) != 1 ||
		github.Repositories[0].IntegrationID == "" || github.Repositories[0].RepositoryID == "" ||
		github.CredentialBrokerSocket == "" || github.CredentialBrokerPeerIdentity.Adapter != peeridentity.AdapterUnixPeerCredentialsV1 ||
		github.CredentialBrokerPeerIdentity.ExpectedUID == nil || github.CredentialBrokerPeerIdentity.ExpectedGID == nil ||
		config.RepositorySource.GitBinary != "" || len(config.RepositorySource.LocalRepositories) != 0 {
		t.Fatalf("GitHub example is not a closed governed mapping: %+v", config.RepositorySource)
	}
}

func TestGitHubWorkerMTLSBrokerExampleUsesExplicitNoFallbackTransport(t *testing.T) {
	config, err := loadWorkerConfig(filepath.Join("..", "..", "config", "worker.github-broker-mtls.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	github := config.RepositorySource.GitHub
	if config.SchemaVersion != workerConfigSchemaV2 || github == nil || github.CredentialBroker == nil ||
		github.CredentialBroker.Adapter != credentialBrokerAdapterMutualTLSHTTPV1 || github.CredentialBroker.MTLS == nil ||
		github.CredentialBroker.Unix != nil || github.CredentialBroker.MTLS.TLS == nil ||
		github.CredentialBroker.MTLS.BaseURL != "https://pqcscan-worker-credential-broker.example.internal:8445" ||
		github.CredentialBroker.MTLS.ExpectedServerSPIFFEID == "" ||
		config.ControlPlane.TLS == nil || config.ControlPlane.TLS.ExpectedSPIFFEID != github.CredentialBroker.MTLS.TLS.ExpectedSPIFFEID ||
		!strings.HasSuffix(config.ControlPlane.TLS.ExpectedSPIFFEID, "/runners/"+config.Runner.ID) ||
		config.ControlPlane.TLS.ExpectedSPIFFEID == github.CredentialBroker.MTLS.ExpectedServerSPIFFEID ||
		github.CredentialBrokerSocket != "" || github.CredentialBrokerTimeoutSeconds != 0 ||
		github.CredentialBrokerPeerIdentity.Adapter != "" {
		t.Fatalf("mTLS broker example is ambiguous or incomplete: %+v", github)
	}
}

func TestWorkerCredentialBrokerSchemaRejectsMixedOrImplicitTransport(t *testing.T) {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	legacy := &githubRepositorySourceConfig{CredentialBrokerSocket: "/private/legacy.sock", CredentialBrokerTimeoutSeconds: 5,
		CredentialBrokerPeerIdentity: peerIdentityConfig{Adapter: peeridentity.AdapterUnixPeerCredentialsV1,
			ExpectedUID: &uid, ExpectedGID: &gid}}
	for name, testCase := range map[string]struct {
		schema string
		config *githubRepositorySourceConfig
	}{
		"schema 1 with new adapter": {schema: workerConfigSchemaV1, config: &githubRepositorySourceConfig{
			CredentialBrokerTimeoutSeconds: 5, CredentialBroker: &credentialBrokerConfig{Adapter: credentialBrokerAdapterMutualTLSHTTPV1}}},
		"schema 2 with legacy fields": {schema: workerConfigSchemaV2, config: legacy},
		"schema 2 missing adapter":    {schema: workerConfigSchemaV2, config: &githubRepositorySourceConfig{}},
		"mixed mTLS and Unix": {schema: workerConfigSchemaV2, config: &githubRepositorySourceConfig{CredentialBroker: &credentialBrokerConfig{
			Adapter: credentialBrokerAdapterMutualTLSHTTPV1, TimeoutSeconds: 5,
			Unix: &unixCredentialBrokerConfig{}, MTLS: &mtlsCredentialBrokerConfig{TLS: &clientTLSFileConfig{}}}}},
		"unknown adapter": {schema: workerConfigSchemaV2, config: &githubRepositorySourceConfig{CredentialBroker: &credentialBrokerConfig{
			Adapter: "auto", TimeoutSeconds: 5}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := buildWorkerCredentialBroker(t.Context(), testCase.schema, testCase.config); err == nil {
				t.Fatal("mixed, missing, or implicit credential broker transport accepted")
			}
		})
	}
}

func TestAWSKMSWorkerExampleUsesOnlyImmutableKeyHandles(t *testing.T) {
	config, err := loadWorkerConfig(filepath.Join("..", "..", "config", "worker.aws-kms.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	settings := config.Signing.AWSKMS
	if config.Signing.Adapter != "aws_kms" || config.Signing.DevelopmentKeyFile != "" || settings == nil ||
		!validAWSRegion(settings.Region) || !kmsKeyARNMatchesRegion(settings.MLDSA65.KMSKeyARN, settings.Region) ||
		!kmsKeyARNMatchesRegion(settings.Ed25519.KMSKeyARN, settings.Region) ||
		settings.MLDSA65.RegisteredKeyID == settings.Ed25519.RegisteredKeyID || settings.MLDSA65.KMSKeyARN == settings.Ed25519.KMSKeyARN {
		t.Fatalf("invalid AWS KMS worker example: %+v", config.Signing)
	}
	encoded, err := json.Marshal(config.Signing)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"access_key", "secret_key", "private_key", "seed", "credential"} {
		if strings.Contains(strings.ToLower(string(encoded)), forbidden) {
			t.Fatalf("AWS KMS example contains forbidden credential field %q", forbidden)
		}
	}
}

func TestAWSKMSRegionAndARNValidationFailsClosed(t *testing.T) {
	if validAWSRegion("us-east-1/../../") || validAWSRegion(" us-east-1") ||
		kmsKeyARNMatchesRegion("arn:aws:kms:us-west-2:111122223333:key/one", "us-east-1") ||
		kmsKeyARNMatchesRegion("arn:aws:kms:us-east-1:111122223333:alias/mutable", "us-east-1") {
		t.Fatal("unsafe AWS KMS region or ARN accepted")
	}
	if !validAWSRegion("us-east-1") || !kmsKeyARNMatchesRegion("arn:aws:kms:us-east-1:111122223333:key/one", "us-east-1") {
		t.Fatal("valid AWS KMS region and immutable key ARN rejected")
	}
}

func TestGoogleCloudKMSWorkerExampleUsesOnlyImmutableKeyVersions(t *testing.T) {
	config, err := loadWorkerConfig(filepath.Join("..", "..", "config", "worker.google-cloud-kms.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	settings := config.Signing.GoogleCloudKMS
	if config.Signing.Adapter != "google_cloud_kms" || config.Signing.DevelopmentKeyFile != "" || config.Signing.AWSKMS != nil || settings == nil ||
		!gcpkms.ValidKeyVersionName(settings.MLDSA65.KeyVersionName) || !gcpkms.ValidKeyVersionName(settings.Ed25519.KeyVersionName) ||
		!validGoogleCloudProtectionLevel(settings.MLDSA65.ProtectionLevel) || !validGoogleCloudProtectionLevel(settings.Ed25519.ProtectionLevel) ||
		settings.MLDSA65.RegisteredKeyID == settings.Ed25519.RegisteredKeyID || settings.MLDSA65.KeyVersionName == settings.Ed25519.KeyVersionName {
		t.Fatalf("invalid Google Cloud KMS worker example: %+v", config.Signing)
	}
	encoded, err := json.Marshal(config.Signing)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"private_key", "seed", "client_secret", "service_account_key", "credential_file"} {
		if strings.Contains(strings.ToLower(string(encoded)), forbidden) {
			t.Fatalf("Google Cloud KMS example contains forbidden credential field %q", forbidden)
		}
	}
}

func TestGoogleCloudKMSProtectionValidationFailsClosed(t *testing.T) {
	for _, invalid := range []string{"", "software", "EXTERNAL", "EXTERNAL_VPC", " HSM", "HSM "} {
		if validGoogleCloudProtectionLevel(invalid) {
			t.Fatalf("unsafe Google Cloud KMS protection level accepted: %q", invalid)
		}
	}
	for _, valid := range []string{"SOFTWARE", "HSM", "HSM_SINGLE_TENANT"} {
		if !validGoogleCloudProtectionLevel(valid) {
			t.Fatalf("supported protection level rejected: %q", valid)
		}
	}
}

type testCloser func() error

func (close testCloser) Close() error { return close() }

func TestRuntimeResourcesCloseProviderClientsInReverseOrder(t *testing.T) {
	var order []int
	resources := &runtimeResources{}
	resources.Add(testCloser(func() error { order = append(order, 1); return nil }))
	resources.Add(testCloser(func() error { order = append(order, 2); return errors.New("bounded close failure") }))
	resources.Close()
	resources.Close()
	if len(order) != 2 || order[0] != 2 || order[1] != 1 {
		t.Fatalf("close order=%v", order)
	}
}

func TestCredentialBrokerPeerIdentityConfigurationIsExplicitAndClosed(t *testing.T) {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	for name, config := range map[string]peerIdentityConfig{
		"missing adapter": {ExpectedUID: &uid, ExpectedGID: &gid},
		"missing uid":     {Adapter: peeridentity.AdapterUnixPeerCredentialsV1, ExpectedGID: &gid},
		"missing gid":     {Adapter: peeridentity.AdapterUnixPeerCredentialsV1, ExpectedUID: &uid},
		"unknown adapter": {Adapter: "trust_socket_path", ExpectedUID: &uid, ExpectedGID: &gid},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := credentialBrokerPeerPolicy(config); err == nil {
				t.Fatal("incomplete broker peer identity configuration accepted")
			}
		})
	}
	policy, err := credentialBrokerPeerPolicy(peerIdentityConfig{Adapter: peeridentity.AdapterUnixPeerCredentialsV1, ExpectedUID: &uid, ExpectedGID: &gid})
	if err != nil || policy.ExpectedUID != uid || policy.ExpectedGID != gid {
		t.Fatalf("policy=%+v error=%v", policy, err)
	}
}

func TestWorkerMTLSExampleLoadsStrictly(t *testing.T) {
	config, err := loadWorkerConfig(filepath.Join("..", "..", "config", "worker.mtls.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if config.ControlPlane.Authentication != worker.HTTPAuthenticationMTLS || config.ControlPlane.TokenFile != "" || config.ControlPlane.TLS == nil ||
		config.ControlPlane.TLS.ServerName == "" || config.ControlPlane.TLS.ExpectedSPIFFEID == "" ||
		config.ControlPlane.TLS.ReloadIntervalSeconds != 30 || config.ControlPlane.TLS.RefreshBeforeSeconds != 300 ||
		config.ControlPlane.TLS.MaxStalenessSeconds != 120 {
		t.Fatalf("invalid mTLS worker example: %+v", config.ControlPlane)
	}
}

func TestWorkerTLSLifecycleConfigurationIsBounded(t *testing.T) {
	defaults, err := clientLifecycleConfig(&clientTLSFileConfig{})
	if err != nil || defaults.ReloadInterval != 30*time.Second || defaults.RefreshBefore != 5*time.Minute || defaults.MaxStaleness != 2*time.Minute {
		t.Fatalf("defaults=%+v error=%v", defaults, err)
	}
	for name, config := range map[string]*clientTLSFileConfig{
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

func TestSecureJitterAndObserverExposeOnlyStructuredLifecycleData(t *testing.T) {
	for index := 0; index < 100; index++ {
		value := secureJitter(time.Second)
		if value < 750*time.Millisecond || value > 1250*time.Millisecond {
			t.Fatalf("jitter=%v", value)
		}
	}
	var output bytes.Buffer
	observer := newJSONObserver(&output)
	observer.Observe(worker.LifecycleEvent{Code: "cycle_failed", ConsecutiveErrors: 2, NextDelay: time.Second})
	line := output.String()
	if !strings.Contains(line, `"event":"cycle_failed"`) || !strings.Contains(line, `"consecutive_errors":2`) || strings.Contains(line, "token") || strings.Contains(line, "repository") {
		t.Fatalf("observer output=%s", line)
	}
}

func TestWorkerHealthAndMetricsExcludeOperationalIdentifiers(t *testing.T) {
	monitor := newWorkerMonitor()
	response := httptest.NewRecorder()
	monitor.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unstarted readiness status=%d", response.Code)
	}
	monitor.Observe(worker.LifecycleEvent{Code: "worker_started"})
	monitor.Observe(worker.LifecycleEvent{Code: "result_accepted", JobID: "customer-secret-repository"})
	response = httptest.NewRecorder()
	monitor.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "pqcscan_worker_ready 1") || !strings.Contains(body, `event="result_accepted"`) || strings.Contains(body, "customer-secret") {
		t.Fatalf("worker metrics status=%d body=%q", response.Code, body)
	}
	monitor.Observe(worker.LifecycleEvent{Code: "shutdown_started"})
	response = httptest.NewRecorder()
	monitor.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `{"status":"unavailable"}`) {
		t.Fatalf("shutdown readiness status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestWorkerHealthBindingRequiresExplicitNonLoopback(t *testing.T) {
	if err := validateHealthListenAddress("127.0.0.1:9090", false); err != nil {
		t.Fatal(err)
	}
	if err := validateHealthListenAddress("0.0.0.0:9090", false); err == nil {
		t.Fatal("non-loopback health binding accepted implicitly")
	}
	if err := validateHealthListenAddress("0.0.0.0:9090", true); err != nil {
		t.Fatal(err)
	}
}

func TestBuildSupervisorRejectsImplicitAdapters(t *testing.T) {
	config := workerFileConfig{SchemaVersion: "1.0.0", Signing: signingFileConfig{Adapter: "kms"}, RepositorySource: repositorySourceConfig{Adapter: "local_git"}, Runner: runnerFileConfig{Mode: execution.ExecutionManaged}}
	if _, err := buildSupervisor(config, newJSONObserver(&bytes.Buffer{})); err == nil || !strings.Contains(err.Error(), "development_file") {
		t.Fatalf("unsupported signer error=%v", err)
	}
	config.Signing.Adapter = "development_file"
	config.RepositorySource.Adapter = "job_url"
	if _, err := buildSupervisor(config, newJSONObserver(&bytes.Buffer{})); err == nil || !strings.Contains(err.Error(), "local_git") {
		t.Fatalf("unsupported source error=%v", err)
	}
}

func TestBuildSupervisorRejectsRuntimeConversionOverflow(t *testing.T) {
	config := workerFileConfig{
		Signing:          signingFileConfig{Adapter: "development_file"},
		RepositorySource: repositorySourceConfig{Adapter: "local_git"},
		Resources:        resourceFileConfig{MaxJobRuntimeSeconds: int(^uint(0) >> 1)},
	}
	if _, err := buildSupervisor(config, newJSONObserver(&bytes.Buffer{})); err == nil || !strings.Contains(err.Error(), "maximum job runtime") {
		t.Fatalf("unsafe runtime error=%v", err)
	}
}

func TestBuildSupervisorRejectsMixedRepositoryAdapterAuthority(t *testing.T) {
	config := workerFileConfig{
		Signing: signingFileConfig{Adapter: "development_file"},
		RepositorySource: repositorySourceConfig{
			Adapter:   "github_api",
			GitBinary: "git",
			GitHub:    &githubRepositorySourceConfig{},
		},
		Resources: resourceFileConfig{MaxJobRuntimeSeconds: 60, MaxWorkspaceFiles: 10,
			MaxWorkspaceFile: 1024, MaxWorkspaceBytes: 1024, MaxOutboxFileBytes: 1024, MaxOutboxBytes: 1024},
		Storage: storageFileConfig{OutboxMaxEntries: 1},
	}
	if _, err := buildSupervisor(config, newJSONObserver(&bytes.Buffer{})); err == nil || !strings.Contains(err.Error(), "only the GitHub") {
		t.Fatalf("mixed adapter authority error=%v", err)
	}
}

func TestBuildSupervisorPollsAuthenticatedControlPlaneAndStopsCleanly(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	directory := t.TempDir()
	tokenPath := filepath.Join(directory, "token")
	signingPath := filepath.Join(directory, "signing.json")
	if err := initDevelopment([]string{"--token-file", tokenPath, "--signing-file", signingPath}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	tokenBody, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(tokenBody))
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.Method != http.MethodPost || request.URL.Path != "/v1/runner/leases" || request.Header.Get("Authorization") != "Bearer "+token {
			http.Error(writer, "bad request", http.StatusBadRequest)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	workspace := filepath.Join(directory, "workspaces")
	if err := os.Mkdir(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	repository := filepath.Join(directory, "repository")
	if err := os.Mkdir(repository, 0o700); err != nil {
		t.Fatal(err)
	}
	config := workerFileConfig{
		SchemaVersion: "1.0.0",
		ControlPlane:  controlPlaneFileConfig{BaseURL: server.URL, AllowPlaintextLoopback: true, TokenFile: tokenPath, RequestTimeoutSeconds: 2, MaxResponseBytes: 4096},
		Runner: runnerFileConfig{ID: "runner-001", Mode: execution.ExecutionManaged, LeaseTTLSeconds: 30, PollIntervalMilliseconds: 100,
			InitialErrorBackoffMilliseconds: 100, MaximumErrorBackoffMilliseconds: 200, ShutdownGraceSeconds: 1, ShutdownAbortWaitSeconds: 1, MaxConsecutiveErrors: 2},
		Storage: storageFileConfig{WorkspaceRoot: workspace, OutboxDirectory: filepath.Join(directory, "outbox"), OutboxMaxEntries: 2},
		Resources: resourceFileConfig{MaxJobRuntimeSeconds: 60, MaxWorkspaceFiles: 1000,
			MaxWorkspaceFile: 1 << 20, MaxWorkspaceBytes: 10 << 20, MaxOutboxFileBytes: 1 << 20, MaxOutboxBytes: 2 << 20},
		Signing:          signingFileConfig{Adapter: "development_file", DevelopmentKeyFile: signingPath},
		RepositorySource: repositorySourceConfig{Adapter: "local_git", GitBinary: "git", LocalRepositories: []worker.LocalGitRepository{{IntegrationID: "local-001", RepositoryID: "example/payments", Path: repository}}},
	}
	ctx, cancel := context.WithCancel(t.Context())
	observer := worker.ObserverFunc(func(event worker.LifecycleEvent) {
		if event.Code == "queue_empty" {
			cancel()
		}
	})
	supervisor, err := buildSupervisor(config, observer)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Serve(ctx); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("lease requests=%d", requests.Load())
	}
}
