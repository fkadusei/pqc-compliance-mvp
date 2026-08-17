package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/controller"
)

func TestVersionAndStrictConfiguration(t *testing.T) {
	var output bytes.Buffer
	if err := run(t.Context(), []string{"version"}, &output, &bytes.Buffer{}); err != nil || strings.TrimSpace(output.String()) == "" {
		t.Fatalf("version output=%q error=%v", output.String(), err)
	}
	directory := t.TempDir()
	valid := testConfig(directory)
	path := writeConfig(t, directory, valid, 0o600)
	loaded, err := loadConfig(path)
	if err != nil || loaded.SchemaVersion != "1.0.0" {
		t.Fatalf("config=%+v error=%v", loaded, err)
	}

	body, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	unknown := strings.TrimSuffix(string(body), "}") + `,"unexpected":true}`
	unknownPath := filepath.Join(directory, "unknown.json")
	if err := os.WriteFile(unknownPath, []byte(unknown), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(unknownPath); err == nil {
		t.Fatal("unknown configuration accepted")
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("writable configuration accepted")
	}
}

func TestBuildSupervisorRequiresExplicitAuthenticationProfile(t *testing.T) {
	directory := t.TempDir()
	valid := testConfig(directory)
	if _, err := buildSupervisor(t.Context(), valid, nil); err != nil {
		t.Fatalf("valid evaluation config: %v", err)
	}
	for name, mutate := range map[string]func(*fileConfig){
		"unknown authentication": func(config *fileConfig) { config.ControlPlane.Authentication = "ambient" },
		"bearer TLS mix":         func(config *fileConfig) { config.ControlPlane.TLS = &clientTLSFileConfig{} },
		"missing token":          func(config *fileConfig) { config.ControlPlane.TokenFile = "" },
		"invalid timeout":        func(config *fileConfig) { config.ControlPlane.RequestTimeoutSeconds = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			config := valid
			mutate(&config)
			if _, err := buildSupervisor(t.Context(), config, nil); err == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}

func TestControllerMonitorUsesClosedSecretSafeMetrics(t *testing.T) {
	monitor := newControllerMonitor()
	monitor.Observe(controller.LifecycleEvent{Code: "controller_started"})
	monitor.Observe(controller.LifecycleEvent{Code: "SECRET_CANARY", State: "asset-canary", ConsecutiveErrors: 2})
	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	response := httptest.NewRecorder()
	monitor.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "SECRET_CANARY") || strings.Contains(response.Body.String(), "asset-canary") ||
		!strings.Contains(response.Body.String(), `event="other"`) {
		t.Fatalf("unsafe metrics: %s", response.Body.String())
	}
	if err := validateHealthListenAddress("0.0.0.0:9091", false); err == nil {
		t.Fatal("non-loopback probe binding accepted")
	}
	monitor.Observe(controller.LifecycleEvent{Code: "cycle_failed", ConsecutiveErrors: 1})
	response = httptest.NewRecorder()
	monitor.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("dependency failure readiness=%d", response.Code)
	}
	monitor.Observe(controller.LifecycleEvent{Code: "no_transition"})
	response = httptest.NewRecorder()
	monitor.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("dependency recovery readiness=%d", response.Code)
	}
}

func testConfig(directory string) fileConfig {
	tokenPath := filepath.Join(directory, "token")
	if err := os.WriteFile(tokenPath, []byte(strings.Repeat("t", 32)+"\n"), 0o600); err != nil {
		panic(err)
	}
	return fileConfig{SchemaVersion: "1.0.0", ControlPlane: controlPlaneFileConfig{BaseURL: "http://127.0.0.1:8080",
		ExpectedOrganizationID: "org-001", AllowPlaintextLoopback: true, Authentication: controller.HTTPAuthenticationDevelopmentBearer,
		TokenFile: tokenPath, RequestTimeoutSeconds: 10, MaxResponseBytes: 65536}, Controller: controllerFileConfig{
		PollIntervalMilliseconds: 1000, InitialErrorBackoffMilliseconds: 500, MaximumErrorBackoffMilliseconds: 30000,
		ShutdownGraceSeconds: 5, ShutdownAbortWaitSeconds: 2, MaxConsecutiveErrors: 10},
		Health: healthFileConfig{ListenAddress: "127.0.0.1:9091"}}
}

func writeConfig(t *testing.T, directory string, config fileConfig, mode os.FileMode) string {
	t.Helper()
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "controller.json")
	if err := os.WriteFile(path, body, mode); err != nil {
		t.Fatal(err)
	}
	return path
}
