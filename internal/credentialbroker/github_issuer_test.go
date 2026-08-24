package credentialbroker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/providerauth"
)

type staticJWTSource struct {
	token string
	err   error
}

func (source staticJWTSource) JWT(context.Context) (string, error) { return source.token, source.err }

func governedRequest() providerauth.RepositoryCredentialRequest {
	return providerauth.RepositoryCredentialRequest{SchemaVersion: providerauth.RepositoryCredentialRequestSchemaVersion,
		Provider: providerauth.ProviderGitHub, IntegrationID: "github-001", RepositoryID: "acme/payments",
		Permission: providerauth.PermissionReadRepositoryContents,
		Authority: providerauth.RepositoryAuthority{OrganizationID: "org-001", RunnerID: "runner-001", JobID: "job-001",
			LeaseID: "lease-001", LeaseAttempt: 1, CommitSHA: "0123456789abcdef0123456789abcdef01234567",
			AcquisitionGrant: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}}
}

func installationTokenSourceForTest(t *testing.T, server *httptest.Server, jwt AppJWTSource, now func() time.Time) *GitHubInstallationTokenSource {
	t.Helper()
	source, err := NewGitHubInstallationTokenSource(GitHubInstallationTokenSourceConfig{
		BaseURL: server.URL, APIVersion: "2026-03-10", AllowPlaintextLoopback: true,
		Client: &http.Client{Timeout: 2 * time.Second}, JWTSource: jwt,
		Repositories: []GitHubRepositoryGrant{{IntegrationID: "github-001", RepositoryID: "acme/payments", InstallationID: 42, ProviderRepositoryID: 9001}},
		Now:          now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func TestGitHubInstallationTokenSourceRequestsExactReadAuthorityAndCaches(t *testing.T) {
	now := time.Date(2026, time.August, 14, 12, 0, 0, 0, time.UTC)
	appJWT := strings.Repeat("a", 24) + "." + strings.Repeat("b", 24) + "." + strings.Repeat("c", 32)
	installationToken := "ghs_42_variable-format-installation-token"
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.Method != http.MethodPost || request.URL.Path != "/app/installations/42/access_tokens" ||
			request.Header.Get("Authorization") != "Bearer "+appJWT || request.Header.Get("X-GitHub-Api-Version") != "2026-03-10" {
			t.Errorf("unexpected installation token request: %s %s", request.Method, request.URL.Path)
		}
		var body struct {
			RepositoryIDs []int64           `json:"repository_ids"`
			Permissions   map[string]string `json:"permissions"`
		}
		decoder := json.NewDecoder(request.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil || len(body.RepositoryIDs) != 1 || body.RepositoryIDs[0] != 9001 ||
			len(body.Permissions) != 1 || body.Permissions["contents"] != "read" {
			t.Errorf("broader or invalid request: %+v error=%v", body, err)
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"token": installationToken, "expires_at": now.Add(time.Hour),
			"permissions":  map[string]string{"contents": "read", "metadata": "read"},
			"repositories": []map[string]any{{"id": 9001, "name": "payments"}},
		})
	}))
	defer server.Close()
	source := installationTokenSourceForTest(t, server, staticJWTSource{token: appJWT}, func() time.Time { return now })
	for index := 0; index < 2; index++ {
		credential, err := source.Credential(t.Context(), governedRequest())
		if err != nil || credential.AccessToken != installationToken || !credential.ExpiresAt.Equal(now.Add(time.Hour)) {
			t.Fatalf("credential=%+v error=%v", credential, err)
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("installation token requests=%d", requests.Load())
	}
	otherLease := governedRequest()
	otherLease.Authority.LeaseID = "lease-002"
	if _, err := source.Credential(t.Context(), otherLease); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 {
		t.Fatalf("credential cache crossed lease authority: requests=%d", requests.Load())
	}
}

func TestGitHubInstallationTokenSourceRevokesWithBoundedRetryAndClearsCache(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	appJWT := strings.Repeat("a", 24) + "." + strings.Repeat("b", 24) + "." + strings.Repeat("c", 32)
	token := "ghs_revocation-provider-canary"
	var issues, revocations atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodPost && request.URL.Path == "/app/installations/42/access_tokens":
			issues.Add(1)
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(writer).Encode(map[string]any{"token": token, "expires_at": now.Add(time.Hour),
				"permissions": map[string]string{"contents": "read"}, "repositories": []map[string]any{{"id": 9001}}})
		case request.Method == http.MethodDelete && request.URL.Path == "/installation/token":
			if request.Header.Get("Authorization") != "Bearer "+token {
				t.Error("provider revocation did not carry the exact opaque credential")
			}
			if revocations.Add(1) == 1 {
				writer.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			writer.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	source := installationTokenSourceForTest(t, server, staticJWTSource{token: appJWT}, func() time.Time { return now })
	credential, err := source.Credential(t.Context(), governedRequest())
	if err != nil {
		t.Fatal(err)
	}
	if err := source.RevokeCredential(t.Context(), credential.AccessToken); err != nil || revocations.Load() != 2 {
		t.Fatalf("provider cleanup error=%v revocations=%d", err, revocations.Load())
	}
	if _, err := source.Credential(t.Context(), governedRequest()); err != nil || issues.Load() != 2 {
		t.Fatalf("revoked credential remained cached issues=%d error=%v", issues.Load(), err)
	}
}

func TestGitHubCollectorCredentialIssuerPreservesCollectorAuthority(t *testing.T) {
	now := time.Date(2026, time.August, 16, 12, 0, 0, 0, time.UTC)
	appJWT := strings.Repeat("a", 24) + "." + strings.Repeat("b", 24) + "." + strings.Repeat("c", 32)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.URL.Path != "/app/installations/42/access_tokens" {
			t.Errorf("unexpected provider path %q", request.URL.Path)
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(writer).Encode(map[string]any{"token": "ghs_collector-installation-token", "expires_at": now.Add(time.Hour),
			"permissions": map[string]string{"contents": "read"}, "repositories": []map[string]any{{"id": 9001}}})
	}))
	defer server.Close()
	source := installationTokenSourceForTest(t, server, staticJWTSource{token: appJWT}, func() time.Time { return now })
	issuer, err := NewGitHubCollectorCredentialIssuer(source)
	if err != nil {
		t.Fatal(err)
	}
	authority := discovery.CollectorAuthority{SchemaVersion: discovery.CollectorAuthoritySchemaVersion,
		OrganizationID: "org-001", CollectorID: "collector-001", IntegrationID: "github-001", ScopeID: "payments-main",
		RunID: "run-0123456789abcdef0123456789abcdef", AssetID: "payments", RepositoryID: "acme/payments",
		Ref: "refs/heads/main", AuthorizedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	for range 2 {
		credential, err := issuer.Credential(t.Context(), authority)
		if err != nil || credential.AccessToken != "ghs_collector-installation-token" {
			t.Fatalf("collector credential=%+v error=%v", credential, err)
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("exact collector authority did not cache: requests=%d", requests.Load())
	}
	substituted := authority
	substituted.RunID = "run-abcdef0123456789abcdef0123456789"
	if _, err := issuer.Credential(t.Context(), substituted); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 {
		t.Fatalf("collector cache crossed run authority: requests=%d", requests.Load())
	}
}

func TestGitHubInstallationTokenSourceRejectsBroaderOrSubstitutedAuthority(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	appJWT := strings.Repeat("a", 24) + "." + strings.Repeat("b", 24) + "." + strings.Repeat("c", 32)
	tests := []struct {
		name         string
		permissions  map[string]string
		repositoryID int64
	}{
		{name: "write permission", permissions: map[string]string{"contents": "write"}, repositoryID: 9001},
		{name: "extra permission", permissions: map[string]string{"contents": "read", "issues": "read"}, repositoryID: 9001},
		{name: "repository substitution", permissions: map[string]string{"contents": "read"}, repositoryID: 9002},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			secret := "ghs_secret-that-must-not-escape"
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Type", "application/json")
				writer.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(writer).Encode(map[string]any{"token": secret, "expires_at": now.Add(time.Hour),
					"permissions": test.permissions, "repositories": []map[string]any{{"id": test.repositoryID}}})
			}))
			defer server.Close()
			source := installationTokenSourceForTest(t, server, staticJWTSource{token: appJWT}, func() time.Time { return now })
			credential, err := source.Credential(t.Context(), governedRequest())
			if err == nil || strings.Contains(err.Error(), secret) || credential.AccessToken != secret {
				t.Fatalf("invalid provider authority retained_for_cleanup=%t error=%v", credential.AccessToken == secret, err)
			}
		})
	}
}

func TestGitHubInstallationTokenSourceRejectsMalformedProviderResponses(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	appJWT := strings.Repeat("a", 24) + "." + strings.Repeat("b", 24) + "." + strings.Repeat("c", 32)
	valid := func() map[string]any {
		return map[string]any{"token": "ghs_valid-installation-token", "expires_at": now.Add(time.Hour),
			"permissions": map[string]string{"contents": "read"}, "repositories": []map[string]any{{"id": 9001}}}
	}
	tests := []struct {
		name        string
		status      int
		contentType string
		body        func(http.ResponseWriter)
	}{
		{name: "wrong status", status: http.StatusOK, contentType: "application/json", body: func(writer http.ResponseWriter) { _ = json.NewEncoder(writer).Encode(valid()) }},
		{name: "wrong media", status: http.StatusCreated, contentType: "text/plain", body: func(writer http.ResponseWriter) { _ = json.NewEncoder(writer).Encode(valid()) }},
		{name: "invalid JSON", status: http.StatusCreated, contentType: "application/json", body: func(writer http.ResponseWriter) { _, _ = writer.Write([]byte(`{"token":`)) }},
		{name: "trailing JSON", status: http.StatusCreated, contentType: "application/json", body: func(writer http.ResponseWriter) {
			_ = json.NewEncoder(writer).Encode(valid())
			_, _ = writer.Write([]byte(`{}`))
		}},
		{name: "oversize", status: http.StatusCreated, contentType: "application/json", body: func(writer http.ResponseWriter) {
			_, _ = writer.Write([]byte(strings.Repeat("x", int(maxGitHubTokenResponseBytes)+1)))
		}},
		{name: "invalid lifetime", status: http.StatusCreated, contentType: "application/json", body: func(writer http.ResponseWriter) {
			document := valid()
			document["expires_at"] = now.Add(2 * time.Hour)
			_ = json.NewEncoder(writer).Encode(document)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Type", test.contentType)
				writer.WriteHeader(test.status)
				test.body(writer)
			}))
			defer server.Close()
			source := installationTokenSourceForTest(t, server, staticJWTSource{token: appJWT}, func() time.Time { return now })
			if _, err := source.Credential(t.Context(), governedRequest()); err == nil {
				t.Fatal("malformed provider response accepted")
			}
		})
	}
}

func TestGitHubInstallationTokenSourceRejectsUnknownMappingBeforeJWT(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	secret := "APP-JWT-CANARY"
	source := installationTokenSourceForTest(t, server, staticJWTSource{err: errors.New(secret)}, time.Now)
	request := governedRequest()
	request.RepositoryID = "acme/unknown"
	_, err := source.Credential(t.Context(), request)
	if !errors.Is(err, ErrRepositoryNotGoverned) || strings.Contains(err.Error(), secret) {
		t.Fatalf("unknown mapping error=%v", err)
	}
}

func TestGitHubInstallationTokenSourceCoalescesConcurrentRequests(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	appJWT := strings.Repeat("a", 24) + "." + strings.Repeat("b", 24) + "." + strings.Repeat("c", 32)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		time.Sleep(20 * time.Millisecond)
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(writer).Encode(map[string]any{"token": "ghs_concurrent-installation-token", "expires_at": now.Add(time.Hour),
			"permissions": map[string]string{"contents": "read"}, "repositories": []map[string]any{{"id": 9001}}})
	}))
	defer server.Close()
	source := installationTokenSourceForTest(t, server, staticJWTSource{token: appJWT}, func() time.Time { return now })
	var group sync.WaitGroup
	errorsFound := make(chan error, 8)
	for index := 0; index < 8; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := source.Credential(t.Context(), governedRequest())
			errorsFound <- err
		}()
	}
	group.Wait()
	close(errorsFound)
	for err := range errorsFound {
		if err != nil {
			t.Fatal(err)
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("concurrent installation token requests=%d", requests.Load())
	}
}

func TestGitHubInstallationTokenSourceDoesNotFollowRedirects(t *testing.T) {
	now := time.Now().UTC()
	appJWT := strings.Repeat("a", 24) + "." + strings.Repeat("b", 24) + "." + strings.Repeat("c", 32)
	var redirected atomic.Int32
	attacker := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		redirected.Add(1)
		if request.Header.Get("Authorization") != "" {
			t.Error("GitHub App JWT forwarded across redirect")
		}
	}))
	defer attacker.Close()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Location", attacker.URL)
		writer.WriteHeader(http.StatusFound)
	}))
	defer server.Close()
	source := installationTokenSourceForTest(t, server, staticJWTSource{token: appJWT}, func() time.Time { return now })
	_, err := source.Credential(t.Context(), governedRequest())
	if err == nil || redirected.Load() != 0 || strings.Contains(err.Error(), appJWT) {
		t.Fatalf("redirect error=%v requests=%d", err, redirected.Load())
	}
}
