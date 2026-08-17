package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	collectorworker "github.com/example/pqcscan/internal/collector"
)

func TestRunVersionAndUsage(t *testing.T) {
	var output bytes.Buffer
	if err := run(t.Context(), []string{"version"}, &output, &bytes.Buffer{}); err != nil || strings.TrimSpace(output.String()) == "" {
		t.Fatalf("version output=%q error=%v", output.String(), err)
	}
	if err := run(t.Context(), nil, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("missing command accepted")
	}
}

func TestCollectorHealthIsClosedAndIdentifierFree(t *testing.T) {
	monitor := newCollectorMonitor()
	request := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	response := httptest.NewRecorder()
	monitor.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Body.String() != "{\"status\":\"unavailable\"}\n" {
		t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
	}
	monitor.ready.Store(true)
	response = httptest.NewRecorder()
	monitor.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "{\"status\":\"ready\"}\n" {
		t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
	}
	monitor.Observe(collectorworker.LifecycleEvent{Code: "cycle_failed", ConsecutiveErrors: 1})
	response = httptest.NewRecorder()
	monitor.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("failure readiness status=%d", response.Code)
	}
	monitor.Observe(collectorworker.LifecycleEvent{Code: "no_run"})
	response = httptest.NewRecorder()
	monitor.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("recovery readiness status=%d", response.Code)
	}
	if err := validateCollectorHealthListenAddress("0.0.0.0:9092", false); err == nil {
		t.Fatal("non-loopback health listener accepted without explicit authority")
	}
}

func TestLoadConfigIsStrictAndPrivate(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join("..", "..", "config", "collector.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "collector.json")
	if err := os.WriteFile(path, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := loadConfig(path)
	if err != nil || config.SchemaVersion != "1.0.0" || config.ControlPlane.ExpectedOrganizationID != "example-org" {
		t.Fatalf("config=%+v error=%v", config, err)
	}
	unknown := bytes.Replace(valid, []byte(`"schema_version": "1.0.0"`),
		[]byte(`"schema_version": "1.0.0", "unknown": true`), 1)
	if err := os.WriteFile(path, unknown, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("unknown configuration accepted")
	}
	if err := os.Chmod(path, 0o622); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("group-writable configuration accepted")
	}
}

func TestCollectorMTLSExampleLoadsStrictly(t *testing.T) {
	path := filepath.Join("..", "..", "config", "collector.mtls.example.json")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(t.TempDir(), "collector-mtls.json")
	if err := os.WriteFile(private, body, 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := loadConfig(private)
	if err != nil || config.ControlPlane.Authentication != "mtls" || config.CredentialBroker.Authentication != "mtls" ||
		config.ControlPlane.TLS == nil || config.CredentialBroker.TLS == nil {
		t.Fatalf("config=%+v error=%v", config, err)
	}
}
