package discovery

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

func TestHTTPCollectorCredentialSourceBindsExactAuthority(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := validCollectorAuthority(now)
	credentialID := "credential-" + strings.Repeat("a", 96)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/collector-repository-credential-cleanups" {
			var cleanup providerauth.RepositoryCredentialCleanupRequest
			if err := json.NewDecoder(request.Body).Decode(&cleanup); err != nil || cleanup.CredentialID != credentialID ||
				cleanup.AccessToken != "opaque-test-token" {
				t.Fatalf("unexpected cleanup: %+v error=%v", cleanup, err)
			}
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		var body CollectorCredentialAuthorization
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil || body.Authority != authority {
			t.Fatalf("unexpected authority: %+v error=%v", body, err)
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(providerauth.ShortLivedCredential{AccessToken: "opaque-test-token",
			ExpiresAt: now.Add(5 * time.Minute), CredentialID: credentialID})
	}))
	defer server.Close()
	source, err := NewHTTPCollectorCredentialSource(HTTPCollectorCredentialSourceConfig{BaseURL: server.URL,
		Client: &http.Client{Timeout: time.Second}, AllowPlaintextLoopback: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := source.Credential(t.Context(), authority)
	if err != nil || credential.AccessToken != "opaque-test-token" {
		t.Fatalf("credential=%+v error=%v", credential, err)
	}
	if err := source.ConfirmCredentialCleanup(t.Context(), credential); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPCollectorCredentialSourceRejectsOverlongOrSubstitutedResponse(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := validCollectorAuthority(now)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(providerauth.ShortLivedCredential{AccessToken: "opaque-test-token",
			ExpiresAt: authority.ExpiresAt.Add(time.Minute), CredentialID: "credential-" + strings.Repeat("a", 96)})
	}))
	defer server.Close()
	source, _ := NewHTTPCollectorCredentialSource(HTTPCollectorCredentialSourceConfig{BaseURL: server.URL,
		Client: &http.Client{Timeout: time.Second}, AllowPlaintextLoopback: true, Now: func() time.Time { return now }})
	if _, err := source.Credential(t.Context(), authority); err == nil {
		t.Fatal("credential broader than run authority accepted")
	}
}
