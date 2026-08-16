package discovery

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
	source, err := NewGitHubRepositoryStateSource(GitHubRepositoryStateSourceConfig{BaseURL: server.URL, AllowPlaintextLoopback: true,
		Client: client, Credentials: collectorCredentialSource{token: secret, now: now}, Now: func() time.Time { return now },
		Repositories: []GitHubCollectorRepository{{IntegrationID: "github-001", RepositoryID: "example/payments", Owner: "example", Name: "payments"}}})
	if err != nil {
		t.Fatal(err)
	}
	state, err := source.Resolve(t.Context(), validCollectorAuthority(now))
	if err != nil || state.RepositoryID != "example/payments" || state.Ref != "refs/heads/main" || state.CommitSHA == "" {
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
			server := httptest.NewServer(test.handler)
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
			if !errors.Is(err, test.want) {
				t.Fatalf("error=%v want=%v", err, test.want)
			}
		})
	}
}
