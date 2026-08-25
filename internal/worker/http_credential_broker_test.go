package worker

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

func TestHTTPWorkerCredentialBrokerBindsExactRequestsAndCleanup(t *testing.T) {
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	credentialID := "credential-" + strings.Repeat("a", 96)
	token := "ghs_http-worker-broker-canary"
	var issued, cleaned bool
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/v1/repository-credentials":
			var got RepositoryCredentialRequest
			if request.Method != http.MethodPost || request.Header.Get("Authorization") != "" ||
				json.NewDecoder(request.Body).Decode(&got) != nil || got != validRepositoryCredentialRequest() {
				t.Error("credential request was not exact or carried bearer authority")
			}
			issued = true
			_ = json.NewEncoder(writer).Encode(ShortLivedCredential{AccessToken: token,
				ExpiresAt: now.Add(5 * time.Minute), CredentialID: credentialID})
		case "/v1/repository-credential-cleanups":
			var got providerauth.RepositoryCredentialCleanupRequest
			if request.Method != http.MethodPost || request.Header.Get("Authorization") != "" ||
				json.NewDecoder(request.Body).Decode(&got) != nil || got.CredentialID != credentialID || got.AccessToken != token {
				t.Error("cleanup request was not exact or carried bearer authority")
			}
			cleaned = true
			writer.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	broker, err := NewHTTPWorkerCredentialBroker(HTTPWorkerCredentialBrokerConfig{BaseURL: server.URL,
		Client: client, AllowPlaintextLoopback: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := broker.Credential(t.Context(), validRepositoryCredentialRequest())
	if err != nil || credential.CredentialID != credentialID || credential.AccessToken != token {
		t.Fatalf("credential=%+v error=%v", credential, err)
	}
	if err := broker.ConfirmCredentialCleanup(t.Context(), credential); err != nil || !issued || !cleaned {
		t.Fatalf("issued=%t cleaned=%t error=%v", issued, cleaned, err)
	}
}

func TestHTTPWorkerCredentialBrokerRejectsUnsafeTransportAndResponse(t *testing.T) {
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	client := &http.Client{Timeout: 5 * time.Second}
	for _, raw := range []string{"http://example.com", "https://user@example.com", "https://example.com/path", "https://example.com?x=1"} {
		if _, err := NewHTTPWorkerCredentialBroker(HTTPWorkerCredentialBrokerConfig{BaseURL: raw,
			Client: client, Now: func() time.Time { return now }}); err == nil {
			t.Fatalf("unsafe base URL accepted: %s", raw)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(map[string]any{"access_token": "ghs_response-canary",
			"expires_at": now.Add(5 * time.Minute), "credential_id": "credential-invalid", "extra": true})
	}))
	defer server.Close()
	serverClient := server.Client()
	serverClient.Timeout = 5 * time.Second
	broker, err := NewHTTPWorkerCredentialBroker(HTTPWorkerCredentialBrokerConfig{BaseURL: server.URL,
		Client: serverClient, AllowPlaintextLoopback: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broker.Credential(t.Context(), validRepositoryCredentialRequest()); err == nil || strings.Contains(err.Error(), "ghs_response") {
		t.Fatalf("unsafe response error=%v", err)
	}
}
