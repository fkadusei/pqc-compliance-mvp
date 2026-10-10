package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/example/pqcscan/internal/discovery"
)

type probePinger struct {
	err   error
	calls *atomic.Int32
}

type discoveryStatsStub struct{ stats discovery.IngressStats }

func (stub discoveryStatsStub) Snapshot() discovery.IngressStats { return stub.stats }

func (pinger probePinger) PingContext(context.Context) error {
	if pinger.calls != nil {
		pinger.calls.Add(1)
	}
	return pinger.err
}

func TestLoadCredentialsRequiresPrivateRegularFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "credentials.json")
	body := `{"credentials":[{"token":"` + strings.Repeat("a", 32) + `","organization_id":"org-001","subject":"user-001","principal_type":"user","roles":["organization-admin"]},{"token":"` + strings.Repeat("p", 32) + `","organization_id":"","subject":"platform-web-001","principal_type":"platform-health-reader","roles":["platform-health-reader"]}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	credentials, err := loadCredentials(path)
	if err != nil || len(credentials) != 2 || credentials[0].Principal.OrganizationID != "org-001" || credentials[1].Principal.OrganizationID != "" {
		t.Fatalf("valid credentials rejected: credentials=%+v err=%v", credentials, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCredentials(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("public credentials file accepted: %v", err)
	}
}

func TestLoadCredentialsRejectsUnknownFieldsAndWeakTokens(t *testing.T) {
	for _, body := range []string{
		`{"credentials":[{"token":"short","organization_id":"org-001","subject":"user-001","principal_type":"user","roles":["organization-admin"]}]}`,
		`{"credentials":[],"unexpected":true}`,
	} {
		path := filepath.Join(t.TempDir(), "credentials.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadCredentials(path); err == nil {
			t.Fatalf("invalid credentials accepted: %s", body)
		}
	}
}

func TestLoadConfigRequiresExplicitSupportedCompatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.json")
	body := `{"credentials":[{"token":"` + strings.Repeat("a", 32) + `","organization_id":"org-001","subject":"user-001","principal_type":"user","roles":["organization-admin"]}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PQC_POSTGRES_APP_DSN", "host=127.0.0.1 port=5432 dbname=pqcscan user=pqcscan_app")
	t.Setenv("PQC_POSTGRES_JOB_ISSUER_DSN", "host=127.0.0.1 port=5432 dbname=pqcscan user=test-issuer")
	t.Setenv("PQC_POSTGRES_RESULT_RECEIVER_DSN", "host=127.0.0.1 port=5432 dbname=pqcscan user=test-receiver")
	t.Setenv("PQC_API_CREDENTIALS_FILE", path)
	t.Setenv("PQC_API_LISTEN", "127.0.0.1:8080")
	t.Setenv("PQC_API_MTLS_IDENTITIES_FILE", "")
	t.Setenv("PQC_API_TLS_CERT_FILE", "")
	t.Setenv("PQC_API_TLS_KEY_FILE", "")
	t.Setenv("PQC_API_TLS_CLIENT_CA_FILE", "")
	t.Setenv("PQC_API_GITHUB_DISCOVERY", "")
	if _, err := loadConfig(); err != nil {
		t.Fatalf("ordinary compatibility config rejected: %v", err)
	}
	for _, key := range []string{"PQC_POSTGRES_JOB_ISSUER_DSN", "PQC_POSTGRES_RESULT_RECEIVER_DSN"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "")
			if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "distinct job-issuer") {
				t.Fatal("missing creation source admitted")
			}
		})
	}
	for _, test := range []struct{ name, variable, value string }{
		{"report 1.7", "PQC_API_REPORT_SCHEMA_VERSIONS", "1.7.0"},
		{"unknown report", "PQC_API_REPORT_SCHEMA_VERSIONS", "9.0.0"},
		{"empty report", "PQC_API_REPORT_SCHEMA_VERSIONS", ""},
		{"empty CSV member", "PQC_API_REPORT_SCHEMA_VERSIONS", "1.5.0,,1.4.0"},
		{"duplicate report", "PQC_API_REPORT_SCHEMA_VERSIONS", "1.5.0,1.5.0"},
		{"unknown result", "PQC_API_RESULT_SCHEMA_VERSIONS", "9.0.0"},
		{"duplicate runner", "PQC_API_RUNNER_VERSIONS", "0.100.0,0.100.0"},
		{"wildcard runner", "PQC_API_RUNNER_VERSIONS", "*"},
		{"oversized list", "PQC_API_RUNNER_VERSIONS", strings.Repeat("0", 513)},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.variable, test.value)
			if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "compatibility") {
				t.Fatalf("unsafe compatibility was not rejected at startup: %v", err)
			}
		})
	}
	t.Setenv("PQC_API_REPORT_SCHEMA_VERSIONS", "1.5.0,1.4.0,1.6.0")
	if _, err := loadConfig(); err != nil {
		t.Fatalf("operator's existing report-1.6 opt-in was rejected: %v", err)
	}
}

func TestLoadWorkloadAuthenticatorRequiresStrictStableRegistry(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "workloads.json")
	body := `{"schema_version":"1.0.0","trust_domain":"pqcscan.test","identities":[{"spiffe_id":"spiffe://pqcscan.test/organizations/org-001/runners/runner-001","certificate_sha384":"` + strings.Repeat("0", 96) + `"}]}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWorkloadAuthenticator(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWorkloadAuthenticator(path); err == nil {
		t.Fatal("group/other-writable identity registry accepted")
	}
	link := filepath.Join(directory, "workloads-link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWorkloadAuthenticator(link); err == nil {
		t.Fatal("symlink identity registry accepted")
	}
}

func TestLoadWorkloadIdentitySnapshotAcceptsAtomicReplacementAndRevokeAll(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "workloads.json")
	initial := `{"schema_version":"1.0.0","trust_domain":"pqcscan.test","identities":[{"spiffe_id":"spiffe://pqcscan.test/organizations/org-001/runners/runner-001","certificate_sha384":"` + strings.Repeat("0", 96) + `"}]}`
	if err := os.WriteFile(path, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}
	snapshot, err := loadWorkloadIdentitySnapshot(t.Context(), path)
	if err != nil || len(snapshot.Identities) != 1 {
		t.Fatalf("snapshot=%+v error=%v", snapshot, err)
	}
	replacement := filepath.Join(directory, "workloads.next")
	if err := os.WriteFile(replacement, []byte(`{"schema_version":"1.0.0","trust_domain":"pqcscan.test","identities":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	snapshot, err = loadWorkloadIdentitySnapshot(t.Context(), path)
	if err != nil || snapshot.TrustDomain != "pqcscan.test" || len(snapshot.Identities) != 0 {
		t.Fatalf("revoke-all snapshot=%+v error=%v", snapshot, err)
	}
}

func TestLoadWorkloadIdentitySnapshotAcceptsOnlyContainedKubernetesAtomicLink(t *testing.T) {
	mount := t.TempDir()
	versionOne := filepath.Join(mount, "..2026_08_25_1")
	versionTwo := filepath.Join(mount, "..2026_08_25_2")
	if err := os.Mkdir(versionOne, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(versionTwo, 0o700); err != nil {
		t.Fatal(err)
	}
	name := "workloads.json"
	document := func(value string) string {
		return `{"schema_version":"1.0.0","trust_domain":"pqcscan.test","identities":[{"spiffe_id":"spiffe://pqcscan.test/organizations/org-001/runners/runner-001","certificate_sha384":"` + value + `"}]}`
	}
	if err := os.WriteFile(filepath.Join(versionOne, name), []byte(document(strings.Repeat("1", 96))), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(versionTwo, name), []byte(document(strings.Repeat("2", 96))), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(versionOne), filepath.Join(mount, "..data")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(mount, name)
	if err := os.Symlink(filepath.Join("..data", name), path); err != nil {
		t.Fatal(err)
	}
	snapshot, err := loadWorkloadIdentitySnapshot(t.Context(), path)
	if err != nil || snapshot.Identities[0].CertificateSHA384Hex != strings.Repeat("1", 96) {
		t.Fatalf("snapshot=%+v error=%v", snapshot, err)
	}
	newLink := filepath.Join(mount, "..data-new")
	if err := os.Symlink(filepath.Base(versionTwo), newLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newLink, filepath.Join(mount, "..data")); err != nil {
		t.Fatal(err)
	}
	snapshot, err = loadWorkloadIdentitySnapshot(t.Context(), path)
	if err != nil || snapshot.Identities[0].CertificateSHA384Hex != strings.Repeat("2", 96) {
		t.Fatalf("rotated snapshot=%+v error=%v", snapshot, err)
	}
	escaping := filepath.Join(mount, "escape.json")
	if err := os.Symlink(filepath.Join("..data", name+"-other"), escaping); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWorkloadIdentitySnapshot(t.Context(), escaping); err == nil {
		t.Fatal("non-matching Kubernetes atomic link accepted")
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, name), []byte(document(strings.Repeat("3", 96))), 0o640); err != nil {
		t.Fatal(err)
	}
	externalMount := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(externalMount, "..data")); err != nil {
		t.Fatal(err)
	}
	externalPath := filepath.Join(externalMount, name)
	if err := os.Symlink(filepath.Join("..data", name), externalPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWorkloadIdentitySnapshot(t.Context(), externalPath); err == nil {
		t.Fatal("Kubernetes-shaped link escaping its mount accepted")
	}
}

func TestTLSLifecycleEnvironmentBounds(t *testing.T) {
	for name, test := range map[string]struct {
		value       string
		minimum     int64
		maximum     int64
		wantError   bool
		wantSeconds int64
	}{
		"default":    {minimum: 1, maximum: 3600, wantSeconds: 30},
		"valid":      {value: "15", minimum: 1, maximum: 3600, wantSeconds: 15},
		"too short":  {value: "0", minimum: 1, maximum: 3600, wantError: true},
		"too long":   {value: "3601", minimum: 1, maximum: 3600, wantError: true},
		"not number": {value: "thirty", minimum: 1, maximum: 3600, wantError: true},
	} {
		t.Run(name, func(t *testing.T) {
			const variable = "PQC_TEST_TLS_LIFECYCLE_SECONDS"
			t.Setenv(variable, test.value)
			actual, err := boundedInt64Env(variable, 30, test.minimum, test.maximum)
			if (err != nil) != test.wantError || err == nil && actual != test.wantSeconds {
				t.Fatalf("seconds=%d error=%v", actual, err)
			}
		})
	}
}

func TestValidateListenAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8080", "[::1]:8080"} {
		if err := validateListenAddress(address, false, false); err != nil {
			t.Fatalf("loopback address %q rejected: %v", address, err)
		}
	}
	if err := validateListenAddress("0.0.0.0:8080", false, false); err == nil {
		t.Fatal("non-loopback plaintext binding accepted implicitly")
	}
	if err := validateListenAddress("0.0.0.0:8080", true, false); err != nil {
		t.Fatalf("explicit non-loopback binding rejected: %v", err)
	}
	if err := validateListenAddress("localhost:8080", false, false); err == nil {
		t.Fatal("hostname listener accepted without explicit trusted-boundary acknowledgement")
	}
	if err := validateListenAddress("0.0.0.0:8080", false, true); err != nil {
		t.Fatalf("non-loopback TLS binding rejected: %v", err)
	}
}

func TestServiceHealthReadinessAndMetricsAreMinimal(t *testing.T) {
	api := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusTeapot) })
	for _, test := range []struct {
		path       string
		pinger     probePinger
		wantStatus int
		wantBody   string
	}{
		{"/livez", probePinger{err: errors.New("database secret")}, http.StatusOK, `{"status":"live"}`},
		{"/readyz", probePinger{}, http.StatusOK, `{"status":"ready"}`},
		{"/readyz", probePinger{err: errors.New("password=secret")}, http.StatusServiceUnavailable, `{"status":"unavailable"}`},
		{"/metrics", probePinger{}, http.StatusOK, "pqcscan_api_ready 1"},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		response := httptest.NewRecorder()
		newServiceHandler(api, test.pinger).ServeHTTP(response, request)
		if response.Code != test.wantStatus || !strings.Contains(response.Body.String(), test.wantBody) || strings.Contains(response.Body.String(), "secret") {
			t.Fatalf("path=%s status=%d body=%q", test.path, response.Code, response.Body.String())
		}
		if response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("path=%s missing no-store", test.path)
		}
	}
	response := httptest.NewRecorder()
	newServiceHandler(api, probePinger{}).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/readyz", nil))
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsafe probe method status=%d", response.Code)
	}
	var calls atomic.Int32
	cached := newServiceHandler(api, probePinger{calls: &calls})
	for _, path := range []string{"/readyz", "/metrics", "/readyz"} {
		cached.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	if calls.Load() != 1 {
		t.Fatalf("readiness probe amplified database pings: %d", calls.Load())
	}
	metrics := httptest.NewRecorder()
	newServiceHandler(api, probePinger{}, discoveryStatsStub{stats: discovery.IngressStats{Accepted: 7,
		AuthenticationFailed: 3, RateLimited: 2}}).ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, required := range []string{"pqcscan_discovery_accepted_total 7", "pqcscan_discovery_authentication_failed_total 3", "pqcscan_discovery_rate_limited_total 2"} {
		if !strings.Contains(metrics.Body.String(), required) {
			t.Fatalf("discovery metrics missing %q: %s", required, metrics.Body.String())
		}
	}
	for _, forbidden := range []string{"organization_id", "repository", "delivery", "signature", "secret"} {
		if strings.Contains(metrics.Body.String(), forbidden) {
			t.Fatalf("discovery metrics exposed forbidden label %q", forbidden)
		}
	}
}
