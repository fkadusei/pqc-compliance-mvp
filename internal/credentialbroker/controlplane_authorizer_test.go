package credentialbroker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

func TestHTTPLeaseAuthorizerBindsExactRequestAndAuthentication(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	token := strings.Repeat("b", 32)
	want := governedRequest()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/v1/credential-broker/repository-authorizations" ||
			request.Header.Get("Authorization") != "Bearer "+token || request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected authorization request: %s %s headers=%v", request.Method, request.URL.Path, request.Header)
		}
		var got providerauth.RepositoryCredentialRequest
		decoder := json.NewDecoder(request.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&got); err != nil || got != want {
			t.Errorf("scope=%+v error=%v", got, err)
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(map[string]any{"authorized_until": now.Add(5 * time.Minute)})
	}))
	defer server.Close()
	authorizer, err := NewHTTPLeaseAuthorizer(HTTPLeaseAuthorizerConfig{BaseURL: server.URL, AllowPlaintextLoopback: true,
		Client: &http.Client{Timeout: 2 * time.Second}, TokenSource: func(context.Context) (string, error) { return token, nil }})
	if err != nil {
		t.Fatal(err)
	}
	until, err := authorizer.Authorize(t.Context(), want)
	if err != nil || !until.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("authorized_until=%s error=%v", until, err)
	}
}

func TestHTTPLeaseAuthorizerFailsClosedAndDoesNotExposeCapability(t *testing.T) {
	secret := governedRequest().Authority.AcquisitionGrant
	for _, test := range []struct {
		name       string
		status     int
		mediaType  string
		body       string
		wantDenied bool
	}{
		{name: "denied", status: http.StatusForbidden, mediaType: "application/json", body: `{"error":"not_authorized"}`, wantDenied: true},
		{name: "unavailable", status: http.StatusServiceUnavailable, mediaType: "application/json", body: `{}`},
		{name: "wrong media", status: http.StatusOK, mediaType: "text/plain", body: `{}`},
		{name: "unknown field", status: http.StatusOK, mediaType: "application/json", body: `{"authorized_until":"2030-01-01T00:00:00Z","secret":"no"}`},
		{name: "non UTC", status: http.StatusOK, mediaType: "application/json", body: `{"authorized_until":"2030-01-01T01:00:00+01:00"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Type", test.mediaType)
				writer.WriteHeader(test.status)
				_, _ = writer.Write([]byte(test.body))
			}))
			defer server.Close()
			authorizer, err := NewHTTPLeaseAuthorizer(HTTPLeaseAuthorizerConfig{BaseURL: server.URL, AllowPlaintextLoopback: true,
				Client: &http.Client{Timeout: 2 * time.Second}, TokenSource: func(context.Context) (string, error) { return strings.Repeat("b", 32), nil }})
			if err != nil {
				t.Fatal(err)
			}
			_, err = authorizer.Authorize(t.Context(), governedRequest())
			if err == nil || strings.Contains(err.Error(), secret) || test.wantDenied && !errors.Is(err, ErrLeaseNotAuthorized) {
				t.Fatalf("authorization error=%v", err)
			}
		})
	}
}

func TestHTTPLeaseAuthorizerMTLSModeSendsNoBearerAuthority(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "" {
			http.Error(writer, "mixed authority", http.StatusBadRequest)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(map[string]any{"authorized_until": now.Add(5 * time.Minute)})
	}))
	defer server.Close()
	httpClient := server.Client()
	httpClient.Timeout = 2 * time.Second
	authorizer, err := NewHTTPLeaseAuthorizer(HTTPLeaseAuthorizerConfig{BaseURL: server.URL, Client: httpClient,
		Authentication: ControlPlaneAuthenticationMTLS})
	if err != nil {
		t.Fatal(err)
	}
	if until, err := authorizer.Authorize(t.Context(), governedRequest()); err != nil || !until.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("until=%s error=%v", until, err)
	}
	for name, config := range map[string]HTTPLeaseAuthorizerConfig{
		"bearer with mtls": {BaseURL: server.URL, Client: httpClient, Authentication: ControlPlaneAuthenticationMTLS,
			TokenSource: func(context.Context) (string, error) { return strings.Repeat("b", 32), nil }},
		"plaintext mtls": {BaseURL: "http://127.0.0.1:8080", Client: httpClient, Authentication: ControlPlaneAuthenticationMTLS,
			AllowPlaintextLoopback: true},
		"unknown": {BaseURL: server.URL, Client: httpClient, Authentication: "ambient"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewHTTPLeaseAuthorizer(config); err == nil {
				t.Fatal("unsafe authentication configuration accepted")
			}
		})
	}
}
