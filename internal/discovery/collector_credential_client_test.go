package discovery

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

func TestHTTPCollectorCredentialSourceBindsExactAuthority(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := validCollectorAuthority(now)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var body CollectorCredentialAuthorization
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil || body.Authority != authority {
			t.Fatalf("unexpected authority: %+v error=%v", body, err)
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(providerauth.ShortLivedCredential{AccessToken: "opaque-test-token", ExpiresAt: now.Add(5 * time.Minute)})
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
}

func TestHTTPCollectorCredentialSourceRejectsOverlongOrSubstitutedResponse(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := validCollectorAuthority(now)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(providerauth.ShortLivedCredential{AccessToken: "opaque-test-token", ExpiresAt: authority.ExpiresAt.Add(time.Minute)})
	}))
	defer server.Close()
	source, _ := NewHTTPCollectorCredentialSource(HTTPCollectorCredentialSourceConfig{BaseURL: server.URL,
		Client: &http.Client{Timeout: time.Second}, AllowPlaintextLoopback: true, Now: func() time.Time { return now }})
	if _, err := source.Credential(t.Context(), authority); err == nil {
		t.Fatal("credential broader than run authority accepted")
	}
}
