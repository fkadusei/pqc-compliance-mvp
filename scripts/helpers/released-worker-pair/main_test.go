package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/providerauth"
)

func TestPrepareBrokerCreatesOnlyPrivateEvaluationMaterial(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := run([]string{"prepare-broker", "--directory", directory}, &output, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if output.String() != "broker_evaluation_material_ready\n" {
		t.Fatalf("unexpected output %q", output.String())
	}
	token, err := readPrivateToken(filepath.Join(directory, tokenFileName))
	if err != nil || len(token) < 32 {
		t.Fatal("generated token is unavailable")
	}
	keyBody, err := os.ReadFile(filepath.Join(directory, keyFileName))
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(keyBody)
	if block == nil || block.Type != "RSA PRIVATE KEY" || len(rest) != 0 {
		t.Fatal("generated key is not one RSA PEM block")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil || key.N.BitLen() != 2048 || key.Validate() != nil {
		t.Fatal("generated RSA evaluation key is invalid")
	}
	for _, name := range []string{tokenFileName, keyFileName, readyFileName} {
		info, err := os.Lstat(filepath.Join(directory, name))
		if err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
			t.Fatalf("unsafe generated file %s", name)
		}
	}
	if err := prepareBroker(directory); err == nil {
		t.Fatal("existing evaluation material was overwritten")
	}
	var _ *rsa.PrivateKey = key
}

func TestWorkerControlReturnsNoWorkOnlyForExactRequest(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	var count atomic.Int64
	handler := workerControlHandler(strings.Repeat("t", 40), &count, directory)
	body, _ := json.Marshal(map[string]any{
		"runner_version": "0.40.0", "execution_mode": "managed", "signature_profile": execution.HybridSignatureProfile,
		"signers":     []map[string]string{{"key_id": "ml-test-001", "algorithm": execution.SignatureMLDSA65}, {"key_id": "ed-test-001", "algorithm": execution.SignatureEd25519}},
		"ttl_seconds": 300,
	})
	request := httptest.NewRequest(http.MethodPost, "/v1/runner/leases", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 40))
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || count.Load() != 1 {
		t.Fatalf("status=%d count=%d", response.Code, count.Load())
	}
	request = httptest.NewRequest(http.MethodPost, "/v1/runner/leases", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer wrong")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || count.Load() != 1 {
		t.Fatal("invalid worker authority affected no-work state")
	}
}

func TestBrokerControlDeniesBeforeProviderAndCountsOnlyValidAuthority(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	var authorizations, providers atomic.Int64
	control := brokerControlHandler(strings.Repeat("b", 40), &authorizations, directory)
	provider := providerDenialHandler(&providers, directory)
	scope := providerauth.RepositoryCredentialRequest{SchemaVersion: providerauth.RepositoryCredentialRequestSchemaVersion,
		Provider: providerauth.ProviderGitHub, IntegrationID: "github-001", RepositoryID: "acme/payments",
		Permission: providerauth.PermissionReadRepositoryContents,
		Authority: providerauth.RepositoryAuthority{OrganizationID: "example-org", RunnerID: "worker-001", JobID: "job-001",
			LeaseID: "lease-001", LeaseAttempt: 1, CommitSHA: "0123456789abcdef0123456789abcdef01234567",
			AcquisitionGrant: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}}
	body, _ := json.Marshal(scope)
	request := httptest.NewRequest(http.MethodPost, "/v1/credential-broker/repository-authorizations", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+strings.Repeat("b", 40))
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	control.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || authorizations.Load() != 1 || providers.Load() != 0 {
		t.Fatal("valid request did not reach only the controlled authorization denial")
	}
	request = httptest.NewRequest(http.MethodGet, "/provider", nil)
	response = httptest.NewRecorder()
	provider.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || providers.Load() != 1 {
		t.Fatal("provider denial counter failed")
	}
}

func TestHelperErrorsNeverContainGeneratedMaterial(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o777); err != nil {
		t.Fatal(err)
	}
	var output, errorOutput bytes.Buffer
	err := run([]string{"prepare-broker", "--directory", directory}, &output, &errorOutput)
	if err == nil || output.Len() != 0 || strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(errorOutput.String(), "PRIVATE KEY") {
		t.Fatal("unsafe preparation error behavior")
	}
}

func TestSafeFailureCodesNeverEchoErrorContent(t *testing.T) {
	if got := safeFailureCode(errors.New("probe broker: request failed")); got != "probe_request_failed" {
		t.Fatalf("code=%s", got)
	}
	secret := "ghs_fixed-diagnostic-canary"
	if got := safeFailureCode(errors.New(secret)); got != "operation_failed" || strings.Contains(got, secret) {
		t.Fatal("unknown helper error content escaped the fixed diagnostic vocabulary")
	}
}
