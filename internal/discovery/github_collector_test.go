package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

type collectorCredentialSource struct {
	token string
	now   time.Time
	err   error
}

func (source collectorCredentialSource) Credential(context.Context, CollectorAuthority) (providerauth.ShortLivedCredential, error) {
	return providerauth.ShortLivedCredential{AccessToken: source.token, ExpiresAt: source.now.Add(30 * time.Minute)}, source.err
}

func TestGitHubRepositoryStateSourceResolvesExactRef(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	secret := "ghs_collector_token_value"
	var revocations atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodDelete && request.URL.Path == "/installation/token" {
			if request.Header.Get("Authorization") != "Bearer "+secret || request.Header.Get("X-GitHub-Api-Version") != githubCollectorAPIVersion {
				t.Error("revocation authority changed")
			}
			revocations.Add(1)
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		if request.Method != http.MethodGet || request.URL.Path != "/repos/example/payments/git/ref/heads/main" ||
			request.Header.Get("Authorization") != "Bearer "+secret || request.Header.Get("X-GitHub-Api-Version") != githubCollectorAPIVersion {
			t.Errorf("unexpected request: %s %s", request.Method, request.URL.Path)
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(map[string]any{"ref": "refs/heads/main", "node_id": "safe-ignored-metadata",
			"object": map[string]any{"type": "commit", "sha": "0123456789abcdef0123456789abcdef01234567", "url": "https://example.invalid"}})
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 2 * time.Second
	source, err := NewGitHubRepositoryStateSource(GitHubRepositoryStateSourceConfig{BaseURL: server.URL, AllowPlaintextLoopback: true,
		Client: client, Credentials: collectorCredentialSource{token: secret, now: now}, Now: func() time.Time { return now },
		Repositories: []GitHubCollectorRepository{{IntegrationID: "github-001", RepositoryID: "example/payments", Owner: "example", Name: "payments"}}})
	if err != nil {
		t.Fatal(err)
	}
	state, err := source.Resolve(t.Context(), validCollectorAuthority(now))
	if err != nil || state.RepositoryID != "example/payments" || state.Ref != "refs/heads/main" || state.CommitSHA == "" || revocations.Load() != 1 {
		t.Fatalf("state=%+v error=%v", state, err)
	}
}

func TestGitHubRepositoryStateSourceRejectsRedirectDuplicateAndSubstitution(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    error
	}{
		{name: "redirect", handler: func(writer http.ResponseWriter, request *http.Request) {
			http.Redirect(writer, request, "https://example.invalid", http.StatusFound)
		}, want: ErrCollectorUnavailable},
		{name: "duplicate key", handler: func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(`{"ref":"refs/heads/main","ref":"refs/heads/other","object":{"type":"commit","sha":"0123456789abcdef0123456789abcdef01234567"}}`))
		}, want: ErrCollectorRejected},
		{name: "ref substitution", handler: func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(`{"ref":"refs/heads/other","object":{"type":"commit","sha":"0123456789abcdef0123456789abcdef01234567"}}`))
		}, want: ErrCollectorRejected},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var revocations atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method == http.MethodDelete && request.URL.Path == "/installation/token" {
					revocations.Add(1)
					writer.WriteHeader(http.StatusNoContent)
					return
				}
				test.handler(writer, request)
			}))
			defer server.Close()
			client := server.Client()
			client.Timeout = 2 * time.Second
			source, err := NewGitHubRepositoryStateSource(GitHubRepositoryStateSourceConfig{BaseURL: server.URL, AllowPlaintextLoopback: true,
				Client: client, Credentials: collectorCredentialSource{token: strings.Repeat("t", 32), now: now}, Now: func() time.Time { return now },
				Repositories: []GitHubCollectorRepository{{IntegrationID: "github-001", RepositoryID: "example/payments", Owner: "example", Name: "payments"}}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = source.Resolve(t.Context(), validCollectorAuthority(now))
			if !errors.Is(err, test.want) || revocations.Load() != 1 {
				t.Fatalf("error=%v want=%v revocations=%d", err, test.want, revocations.Load())
			}
		})
	}
}

func TestGitHubRepositoryStateSourceRequiresClosedRevocation(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	secret := "ghs_revocation-secret-canary"
	for _, test := range []struct {
		name             string
		revocationStatus func(int) int
		invalidProvider  bool
		wantError        bool
		wantRevocations  int32
	}{
		{name: "retry then close", revocationStatus: func(attempt int) int {
			if attempt == 1 {
				return http.StatusServiceUnavailable
			}
			return http.StatusNoContent
		}, wantRevocations: 2},
		{name: "already unauthorized", revocationStatus: func(int) int { return http.StatusUnauthorized }, wantRevocations: 1},
		{name: "persistent failure dominates provider rejection", revocationStatus: func(int) int { return http.StatusServiceUnavailable },
			invalidProvider: true, wantError: true, wantRevocations: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			var revocations atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method == http.MethodDelete && request.URL.Path == "/installation/token" {
					attempt := int(revocations.Add(1))
					writer.WriteHeader(test.revocationStatus(attempt))
					_, _ = writer.Write([]byte(secret))
					return
				}
				writer.Header().Set("Content-Type", "application/json")
				providerRef := "refs/heads/main"
				if test.invalidProvider {
					providerRef = "refs/heads/substituted"
				}
				_ = json.NewEncoder(writer).Encode(map[string]any{"ref": providerRef,
					"object": map[string]any{"type": "commit", "sha": "0123456789abcdef0123456789abcdef01234567"}})
			}))
			defer server.Close()
			client := server.Client()
			client.Timeout = 2 * time.Second
			source, err := NewGitHubRepositoryStateSource(GitHubRepositoryStateSourceConfig{BaseURL: server.URL, AllowPlaintextLoopback: true,
				Client: client, Credentials: collectorCredentialSource{token: secret, now: now}, Now: func() time.Time { return now },
				Repositories: []GitHubCollectorRepository{{IntegrationID: "github-001", RepositoryID: "example/payments", Owner: "example", Name: "payments"}}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = source.Resolve(t.Context(), validCollectorAuthority(now))
			wrongError := test.wantError && !errors.Is(err, ErrCollectorUnavailable) || !test.wantError && err != nil
			if wrongError || revocations.Load() != test.wantRevocations || err != nil && strings.Contains(err.Error(), secret) {
				t.Fatalf("error=%v revocations=%d", err, revocations.Load())
			}
		})
	}
}

func TestGitHubRepositoryStateSourceRevokesAfterCancellation(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(t.Context())
	var revocations atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodDelete && request.URL.Path == "/installation/token" {
			revocations.Add(1)
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		cancel()
		<-request.Context().Done()
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 2 * time.Second
	source, err := NewGitHubRepositoryStateSource(GitHubRepositoryStateSourceConfig{BaseURL: server.URL, AllowPlaintextLoopback: true,
		Client: client, Credentials: collectorCredentialSource{token: strings.Repeat("t", 32), now: now}, Now: func() time.Time { return now },
		Repositories: []GitHubCollectorRepository{{IntegrationID: "github-001", RepositoryID: "example/payments", Owner: "example", Name: "payments"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Resolve(ctx, validCollectorAuthority(now)); !errors.Is(err, ErrCollectorUnavailable) || revocations.Load() != 1 {
		t.Fatalf("error=%v revocations=%d", err, revocations.Load())
	}
}
