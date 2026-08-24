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
	token    string
	now      time.Time
	err      error
	cleanup  func(int) error
	cleanups atomic.Int32
}

func (source *collectorCredentialSource) Credential(context.Context, CollectorAuthority) (providerauth.ShortLivedCredential, error) {
	return providerauth.ShortLivedCredential{AccessToken: source.token, ExpiresAt: source.now.Add(30 * time.Minute),
		CredentialID: "credential-" + strings.Repeat("a", 96)}, source.err
}

func (source *collectorCredentialSource) ConfirmCredentialCleanup(context.Context, providerauth.ShortLivedCredential) error {
	attempt := int(source.cleanups.Add(1))
	if source.cleanup != nil {
		return source.cleanup(attempt)
	}
	return nil
}

func TestGitHubRepositoryStateSourceResolvesExactRef(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	secret := "ghs_collector_token_value"
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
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
	credentials := &collectorCredentialSource{token: secret, now: now}
	source, err := NewGitHubRepositoryStateSource(GitHubRepositoryStateSourceConfig{BaseURL: server.URL, AllowPlaintextLoopback: true,
		Client: client, Credentials: credentials, Now: func() time.Time { return now },
		Repositories: []GitHubCollectorRepository{{IntegrationID: "github-001", RepositoryID: "example/payments", Owner: "example", Name: "payments"}}})
	if err != nil {
		t.Fatal(err)
	}
	state, err := source.Resolve(t.Context(), validCollectorAuthority(now))
	if err != nil || state.RepositoryID != "example/payments" || state.Ref != "refs/heads/main" || state.CommitSHA == "" || credentials.cleanups.Load() != 1 {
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
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				test.handler(writer, request)
			}))
			defer server.Close()
			client := server.Client()
			client.Timeout = 2 * time.Second
			credentials := &collectorCredentialSource{token: strings.Repeat("t", 32), now: now}
			source, err := NewGitHubRepositoryStateSource(GitHubRepositoryStateSourceConfig{BaseURL: server.URL, AllowPlaintextLoopback: true,
				Client: client, Credentials: credentials, Now: func() time.Time { return now },
				Repositories: []GitHubCollectorRepository{{IntegrationID: "github-001", RepositoryID: "example/payments", Owner: "example", Name: "payments"}}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = source.Resolve(t.Context(), validCollectorAuthority(now))
			if !errors.Is(err, test.want) || credentials.cleanups.Load() != 1 {
				t.Fatalf("error=%v want=%v revocations=%d", err, test.want, credentials.cleanups.Load())
			}
		})
	}
}

func TestGitHubRepositoryStateSourceRequiresClosedRevocation(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	secret := "ghs_revocation-secret-canary"
	for _, test := range []struct {
		name            string
		cleanup         func(int) error
		invalidProvider bool
		wantError       bool
		wantRevocations int32
	}{
		{name: "retry then close", cleanup: func(attempt int) error {
			if attempt == 1 {
				return errors.New("transient cleanup failure")
			}
			return nil
		}, wantRevocations: 2},
		{name: "already unauthorized", cleanup: func(int) error { return nil }, wantRevocations: 1},
		{name: "persistent failure dominates provider rejection", cleanup: func(int) error { return errors.New("cleanup unavailable") },
			invalidProvider: true, wantError: true, wantRevocations: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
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
			credentials := &collectorCredentialSource{token: secret, now: now, cleanup: test.cleanup}
			source, err := NewGitHubRepositoryStateSource(GitHubRepositoryStateSourceConfig{BaseURL: server.URL, AllowPlaintextLoopback: true,
				Client: client, Credentials: credentials, Now: func() time.Time { return now },
				Repositories: []GitHubCollectorRepository{{IntegrationID: "github-001", RepositoryID: "example/payments", Owner: "example", Name: "payments"}}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = source.Resolve(t.Context(), validCollectorAuthority(now))
			wrongError := test.wantError && !errors.Is(err, ErrCollectorUnavailable) || !test.wantError && err != nil
			if wrongError || credentials.cleanups.Load() != test.wantRevocations || err != nil && strings.Contains(err.Error(), secret) {
				t.Fatalf("error=%v revocations=%d", err, credentials.cleanups.Load())
			}
		})
	}
}

func TestGitHubRepositoryStateSourceRevokesAfterCancellation(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(t.Context())
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		cancel()
		<-request.Context().Done()
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 2 * time.Second
	credentials := &collectorCredentialSource{token: strings.Repeat("t", 32), now: now}
	source, err := NewGitHubRepositoryStateSource(GitHubRepositoryStateSourceConfig{BaseURL: server.URL, AllowPlaintextLoopback: true,
		Client: client, Credentials: credentials, Now: func() time.Time { return now },
		Repositories: []GitHubCollectorRepository{{IntegrationID: "github-001", RepositoryID: "example/payments", Owner: "example", Name: "payments"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Resolve(ctx, validCollectorAuthority(now)); !errors.Is(err, ErrCollectorUnavailable) || credentials.cleanups.Load() != 1 {
		t.Fatalf("error=%v revocations=%d", err, credentials.cleanups.Load())
	}
}
