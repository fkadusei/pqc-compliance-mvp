package main

import (
	"bytes"
	"context"
	"encoding/json"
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
		Storage:          storageFileConfig{WorkspaceRoot: workspace, OutboxDirectory: filepath.Join(directory, "outbox"), OutboxMaxEntries: 2},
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
