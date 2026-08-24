package worker

import (
	"context"
	"crypto/sha1" // Git object identity used by the fixture.
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/execution"
)

type recordingCredentialSource struct {
	credential ShortLivedCredential
	err        error
	requests   []RepositoryCredentialRequest
}

func (source *recordingCredentialSource) Credential(_ context.Context, request RepositoryCredentialRequest) (ShortLivedCredential, error) {
	source.requests = append(source.requests, request)
	return source.credential, source.err
}

func gitSHA1(content []byte) string {
	digest := sha1.New() // #nosec G401 -- fixture models Git SHA-1 object identity.
	_, _ = fmt.Fprintf(digest, "blob %d\x00", len(content))
	_, _ = digest.Write(content)
	return hex.EncodeToString(digest.Sum(nil))
}

func privateDestination(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	return directory
}

func githubSourceForTest(t *testing.T, server *httptest.Server, credentials RepositoryCredentialSource, resources ResourcePolicy, now func() time.Time) *GitHubAPISource {
	t.Helper()
	client := server.Client()
	client.Timeout = 2 * time.Second
	return githubSourceForTestWithClient(t, server.URL, credentials, resources, now, &workerRevocationTransport{base: client.Transport})
}

func githubSourceForTestWithClient(t *testing.T, baseURL string, credentials RepositoryCredentialSource, resources ResourcePolicy,
	now func() time.Time, transport http.RoundTripper) *GitHubAPISource {
	t.Helper()
	source, err := NewGitHubAPISource(GitHubAPISourceConfig{
		BaseURL:                baseURL,
		AllowPlaintextLoopback: true,
		Client:                 &http.Client{Timeout: 2 * time.Second, Transport: transport},
		Credentials:            credentials,
		Repositories: []GitHubRepository{{
			IntegrationID: "github-001",
			RepositoryID:  "acme/payments",
			Owner:         "acme",
			Name:          "payments",
		}},
		Resources: resources,
		Now:       now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return source
}

type workerRevocationTransport struct {
	base        http.RoundTripper
	status      func(int) int
	body        string
	revocations atomic.Int32
}

func (transport *workerRevocationTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method == http.MethodDelete && request.URL.Path == "/installation/token" {
		attempt := int(transport.revocations.Add(1))
		status := http.StatusNoContent
		if transport.status != nil {
			status = transport.status(attempt)
		}
		return &http.Response{StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)),
			Header: make(http.Header), Body: io.NopCloser(strings.NewReader(transport.body)), ContentLength: int64(len(transport.body)), Request: request}, nil
	}
	return transport.base.RoundTrip(request)
}

func TestGitHubAPISourceMaterializesExactCommit(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	commitSHA := strings.Repeat("a", 40)
	rootTreeSHA := strings.Repeat("b", 40)
	nestedTreeSHA := strings.Repeat("c", 40)
	readme := []byte("PQC inventory fixture\n")
	config := []byte("algorithm = \"ML-KEM-768\"\n")
	readmeSHA, configSHA := gitSHA1(readme), gitSHA1(config)
	token := "ghs_variable-format_test-token"
	credentials := &recordingCredentialSource{credential: ShortLivedCredential{AccessToken: token, ExpiresAt: now.Add(time.Hour)}}

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+token || request.Header.Get("X-GitHub-Api-Version") != githubDefaultAPIVersion || request.Header.Get("User-Agent") != "pqcscan-worker" {
			t.Errorf("provider request lacked governed headers")
		}
		if strings.Contains(request.URL.RawQuery, "recursive") {
			t.Errorf("recursive tree endpoint bypasses bounded traversal")
		}
		switch request.URL.Path {
		case "/repos/acme/payments/git/commits/" + commitSHA:
			writer.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(writer).Encode(map[string]any{"sha": commitSHA, "tree": map[string]string{"sha": rootTreeSHA}})
		case "/repos/acme/payments/git/trees/" + rootTreeSHA:
			writer.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(writer).Encode(map[string]any{"sha": rootTreeSHA, "truncated": false, "tree": []map[string]any{
				{"path": "README.md", "mode": "100644", "type": "blob", "sha": readmeSHA, "size": len(readme)},
				{"path": "config", "mode": "040000", "type": "tree", "sha": nestedTreeSHA},
			}})
		case "/repos/acme/payments/git/trees/" + nestedTreeSHA:
			writer.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(writer).Encode(map[string]any{"sha": nestedTreeSHA, "truncated": false, "tree": []map[string]any{
				{"path": "crypto.toml", "mode": "100644", "type": "blob", "sha": configSHA, "size": len(config)},
			}})
		case "/repos/acme/payments/git/blobs/" + readmeSHA:
			writer.Header().Set("Content-Type", "application/octet-stream")
			_, _ = writer.Write(readme)
		case "/repos/acme/payments/git/blobs/" + configSHA:
			writer.Header().Set("Content-Type", "application/octet-stream")
			_, _ = writer.Write(config)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	source := githubSourceForTest(t, server, credentials, DefaultResourcePolicy(), func() time.Time { return now })
	destination := privateDestination(t)
	repositoryID, resolvedCommit, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{
		IntegrationID: "github-001", RepositoryID: "acme/payments", CommitSHA: commitSHA,
	}), destination)
	if err != nil {
		t.Fatal(err)
	}
	if repositoryID != "acme/payments" || resolvedCommit != commitSHA {
		t.Fatalf("resolved identity=%s@%s", repositoryID, resolvedCommit)
	}
	for name, want := range map[string][]byte{"README.md": readme, "config/crypto.toml": config} {
		got, err := os.ReadFile(filepath.Join(destination, filepath.FromSlash(name)))
		if err != nil || string(got) != string(want) {
			t.Fatalf("materialized %s=%q error=%v", name, got, err)
		}
		info, err := os.Stat(filepath.Join(destination, filepath.FromSlash(name)))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("materialized %s mode=%v error=%v", name, info.Mode().Perm(), err)
		}
	}
	if len(credentials.requests) != 1 || credentials.requests[0].Permission != PermissionReadRepositoryContents {
		t.Fatalf("credential requests=%+v", credentials.requests)
	}
}

func TestGitHubAPIBaseURLValidation(t *testing.T) {
	for _, valid := range []struct {
		url      string
		loopback bool
		wantPath string
	}{
		{url: "https://api.github.com", wantPath: ""},
		{url: "https://github.enterprise.example/api/v3/", wantPath: "/api/v3"},
		{url: "http://127.0.0.1:8080", loopback: true, wantPath: ""},
	} {
		parsed, err := validateGitHubAPIBaseURL(valid.url, valid.loopback)
		if err != nil {
			t.Fatalf("valid URL %q error=%v", valid.url, err)
		}
		if parsed.Path != valid.wantPath {
			t.Fatalf("valid URL %q path=%q", valid.url, parsed.Path)
		}
	}
	for _, invalid := range []struct {
		url      string
		loopback bool
	}{
		{url: "http://github.example/api/v3", loopback: true},
		{url: "http://127.0.0.1:8080"},
		{url: "https://token@api.github.com"},
		{url: "https://api.github.com/api/%2e%2e/private"},
		{url: "https://api.github.com?token=secret"},
		{url: "https://api.github.com/#fragment"},
	} {
		if _, err := validateGitHubAPIBaseURL(invalid.url, invalid.loopback); err == nil {
			t.Fatalf("unsafe provider URL accepted: %q", invalid.url)
		}
	}
}

func TestGitHubAPISourceAcceptsOnlyReviewedAPIVersions(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	now := time.Now().UTC()
	for _, version := range []string{"", githubDefaultAPIVersion, githubEnterpriseAPIVersion} {
		_, err := NewGitHubAPISource(GitHubAPISourceConfig{
			BaseURL: server.URL, APIVersion: version, AllowPlaintextLoopback: true,
			Client: &http.Client{Timeout: time.Second}, Credentials: &recordingCredentialSource{},
			Repositories: []GitHubRepository{{IntegrationID: "github-001", RepositoryID: "acme/payments", Owner: "acme", Name: "payments"}},
			Resources:    DefaultResourcePolicy(), Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("reviewed API version %q rejected: %v", version, err)
		}
	}
	_, err := NewGitHubAPISource(GitHubAPISourceConfig{
		BaseURL: server.URL, APIVersion: "2099-01-01", AllowPlaintextLoopback: true,
		Client: &http.Client{Timeout: time.Second}, Credentials: &recordingCredentialSource{},
		Repositories: []GitHubRepository{{IntegrationID: "github-001", RepositoryID: "acme/payments", Owner: "acme", Name: "payments"}},
		Resources:    DefaultResourcePolicy(), Now: func() time.Time { return now },
	})
	if err == nil {
		t.Fatal("unreviewed GitHub API version accepted")
	}
}

func TestGitHubAPISourceRejectsUnsafeOrSubstitutedProviderData(t *testing.T) {
	now := time.Now().UTC()
	commitSHA := strings.Repeat("a", 40)
	treeSHA := strings.Repeat("b", 40)
	content := []byte("safe")
	blobSHA := gitSHA1(content)
	tests := []struct {
		name        string
		commitSHA   string
		truncated   bool
		entry       map[string]any
		blobContent []byte
	}{
		{name: "commit substitution", commitSHA: strings.Repeat("d", 40)},
		{name: "truncated tree", commitSHA: commitSHA, truncated: true},
		{name: "symlink", commitSHA: commitSHA, entry: map[string]any{"path": "link", "mode": "120000", "type": "blob", "sha": blobSHA, "size": len(content)}},
		{name: "traversal", commitSHA: commitSHA, entry: map[string]any{"path": "../escape", "mode": "100644", "type": "blob", "sha": blobSHA, "size": len(content)}},
		{name: "blob substitution", commitSHA: commitSHA, entry: map[string]any{"path": "safe.txt", "mode": "100644", "type": "blob", "sha": blobSHA, "size": len(content)}, blobContent: []byte("evil")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			credentials := &recordingCredentialSource{credential: ShortLivedCredential{AccessToken: "ghs_governed-test-token", ExpiresAt: now.Add(time.Hour)}}
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.Header().Set("Content-Type", "application/json")
				switch {
				case strings.Contains(request.URL.Path, "/git/commits/"):
					_ = json.NewEncoder(writer).Encode(map[string]any{"sha": test.commitSHA, "tree": map[string]string{"sha": treeSHA}})
				case strings.Contains(request.URL.Path, "/git/trees/"):
					entries := []map[string]any{}
					if test.entry != nil {
						entries = append(entries, test.entry)
					}
					_ = json.NewEncoder(writer).Encode(map[string]any{"sha": treeSHA, "truncated": test.truncated, "tree": entries})
				case strings.Contains(request.URL.Path, "/git/blobs/"):
					writer.Header().Set("Content-Type", "application/octet-stream")
					_, _ = writer.Write(test.blobContent)
				}
			}))
			defer server.Close()
			source := githubSourceForTest(t, server, credentials, DefaultResourcePolicy(), func() time.Time { return now })
			_, _, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{IntegrationID: "github-001", RepositoryID: "acme/payments", CommitSHA: commitSHA}), privateDestination(t))
			if err == nil {
				t.Fatal("unsafe or substituted provider data accepted")
			}
		})
	}
}

func TestGitHubAPISourceRejectsUnknownMappingBeforeCredentialAccess(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	now := time.Now().UTC()
	credentials := &recordingCredentialSource{credential: ShortLivedCredential{AccessToken: "ghs_governed-test-token", ExpiresAt: now.Add(time.Hour)}}
	source := githubSourceForTest(t, server, credentials, DefaultResourcePolicy(), func() time.Time { return now })
	_, _, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{IntegrationID: "github-001", RepositoryID: "other/repo", CommitSHA: strings.Repeat("a", 40)}), privateDestination(t))
	if err == nil || len(credentials.requests) != 0 {
		t.Fatalf("unknown mapping error=%v credential requests=%d", err, len(credentials.requests))
	}
}

func TestGitHubAPISourceEnforcesQuotaBeforeBlobDownload(t *testing.T) {
	now := time.Now().UTC()
	commitSHA, treeSHA := strings.Repeat("a", 40), strings.Repeat("b", 40)
	content := []byte("four")
	var blobRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(request.URL.Path, "/git/commits/"):
			_ = json.NewEncoder(writer).Encode(map[string]any{"sha": commitSHA, "tree": map[string]string{"sha": treeSHA}})
		case strings.Contains(request.URL.Path, "/git/trees/"):
			_ = json.NewEncoder(writer).Encode(map[string]any{"sha": treeSHA, "truncated": false, "tree": []map[string]any{
				{"path": "large.txt", "mode": "100644", "type": "blob", "sha": gitSHA1(content), "size": len(content)},
			}})
		case strings.Contains(request.URL.Path, "/git/blobs/"):
			blobRequests.Add(1)
			_, _ = writer.Write(content)
		}
	}))
	defer server.Close()
	resources := DefaultResourcePolicy()
	resources.MaxWorkspaceFile = 3
	resources.MaxWorkspaceBytes = 3
	credentials := &recordingCredentialSource{credential: ShortLivedCredential{AccessToken: "ghs_governed-test-token", ExpiresAt: now.Add(time.Hour)}}
	source := githubSourceForTest(t, server, credentials, resources, func() time.Time { return now })
	_, _, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{IntegrationID: "github-001", RepositoryID: "acme/payments", CommitSHA: commitSHA}), privateDestination(t))
	if !errors.Is(err, ErrWorkspaceLimit) || blobRequests.Load() != 0 {
		t.Fatalf("quota error=%v blob requests=%d", err, blobRequests.Load())
	}
}

func TestGitHubAPISourceDoesNotFollowProviderRedirects(t *testing.T) {
	now := time.Now().UTC()
	commitSHA := strings.Repeat("a", 40)
	secret := "ghs_redirect-protected-token"
	var redirected atomic.Int32
	attacker := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		redirected.Add(1)
		if request.Header.Get("Authorization") != "" {
			t.Error("provider credential forwarded across redirect")
		}
	}))
	defer attacker.Close()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Location", attacker.URL)
		writer.WriteHeader(http.StatusFound)
	}))
	defer server.Close()
	credentials := &recordingCredentialSource{credential: ShortLivedCredential{AccessToken: secret, ExpiresAt: now.Add(time.Hour)}}
	source := githubSourceForTest(t, server, credentials, DefaultResourcePolicy(), func() time.Time { return now })
	_, _, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{IntegrationID: "github-001", RepositoryID: "acme/payments", CommitSHA: commitSHA}), privateDestination(t))
	if err == nil || redirected.Load() != 0 || strings.Contains(err.Error(), secret) {
		t.Fatalf("redirect error=%v redirected=%d", err, redirected.Load())
	}
}

func TestGitHubAPISourceDoesNotExposeCredentialSourceErrors(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	now := time.Now().UTC()
	secret := "ghs_should-never-escape"
	credentials := &recordingCredentialSource{err: errors.New("broker failure containing " + secret)}
	source := githubSourceForTest(t, server, credentials, DefaultResourcePolicy(), func() time.Time { return now })
	_, _, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{IntegrationID: "github-001", RepositoryID: "acme/payments", CommitSHA: strings.Repeat("a", 40)}), privateDestination(t))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("credential source error leaked: %v", err)
	}
}

func TestGitHubCredentialSessionRefreshesNearExpiry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	credentials := &recordingCredentialSource{credential: ShortLivedCredential{AccessToken: "ghs_first-governed-token", ExpiresAt: now.Add(3 * time.Minute)}}
	session := &githubCredentialSession{
		source: credentials,
		scope: func() RepositoryCredentialRequest {
			value := validRepositoryCredentialRequest()
			value.RepositoryID = "acme/payments"
			return value
		}(),
		now: func() time.Time { return now },
	}
	first, err := session.token(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	credentials.credential = ShortLivedCredential{AccessToken: "ghs_second-governed-token", ExpiresAt: now.Add(time.Hour)}
	second, err := session.token(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if first == second || len(credentials.requests) != 2 {
		t.Fatalf("credential rotation first=%q second=%q requests=%d", first, second, len(credentials.requests))
	}
	if len(session.issued) != 2 || session.issued[0] != first || session.issued[1] != second {
		t.Fatal("credential session did not retain every issued token for bounded cleanup")
	}
	session.clear()
	if len(session.issued) != 0 || session.credential.AccessToken != "" {
		t.Fatal("credential session did not clear token references")
	}
}

func TestGitHubAPISourceRequiresClosedCredentialRevocation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	commitSHA, treeSHA := strings.Repeat("a", 40), strings.Repeat("b", 40)
	secret := "ghs_worker-revocation-canary"
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(request.URL.Path, "/git/commits/"):
			_ = json.NewEncoder(writer).Encode(map[string]any{"sha": commitSHA, "tree": map[string]string{"sha": treeSHA}})
		case strings.Contains(request.URL.Path, "/git/trees/"):
			_ = json.NewEncoder(writer).Encode(map[string]any{"sha": treeSHA, "truncated": false, "tree": []map[string]any{}})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	for _, test := range []struct {
		name            string
		status          func(int) int
		wantError       bool
		wantRevocations int32
	}{
		{name: "retry then close", status: func(attempt int) int {
			if attempt == 1 {
				return http.StatusServiceUnavailable
			}
			return http.StatusNoContent
		}, wantRevocations: 2},
		{name: "already forbidden", status: func(int) int { return http.StatusForbidden }, wantRevocations: 1},
		{name: "persistent failure", status: func(int) int { return http.StatusServiceUnavailable }, wantError: true, wantRevocations: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			credentials := &recordingCredentialSource{credential: ShortLivedCredential{AccessToken: secret, ExpiresAt: now.Add(time.Hour)}}
			base := server.Client().Transport
			revocations := &workerRevocationTransport{base: base, status: test.status, body: secret}
			source := githubSourceForTestWithClient(t, server.URL, credentials, DefaultResourcePolicy(), func() time.Time { return now }, revocations)
			_, _, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{
				IntegrationID: "github-001", RepositoryID: "acme/payments", CommitSHA: commitSHA,
			}), privateDestination(t))
			wrongError := test.wantError && err == nil || !test.wantError && err != nil
			if wrongError || revocations.revocations.Load() != test.wantRevocations || err != nil && strings.Contains(err.Error(), secret) {
				t.Fatalf("error=%v revocations=%d", err, revocations.revocations.Load())
			}
		})
	}
}

func TestGitHubAPISourceRevokesAllIssuedCredentialsAndBoundsRefresh(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	credentials := &recordingCredentialSource{}
	session := &githubCredentialSession{source: credentials, scope: validRepositoryCredentialRequest(), now: func() time.Time { return now }}
	for index := 0; index < maxGitHubCredentialsPerRun; index++ {
		credentials.credential = ShortLivedCredential{AccessToken: fmt.Sprintf("ghs_worker-token-%d", index), ExpiresAt: now.Add(3 * time.Minute)}
		if _, err := session.token(t.Context()); err != nil {
			t.Fatal(err)
		}
		now = now.Add(2 * time.Minute)
	}
	if _, err := session.token(t.Context()); err == nil || len(credentials.requests) != maxGitHubCredentialsPerRun {
		t.Fatalf("refresh limit error=%v requests=%d", err, len(credentials.requests))
	}
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	base := server.Client().Transport
	revocations := &workerRevocationTransport{base: base}
	source := githubSourceForTestWithClient(t, server.URL, credentials, DefaultResourcePolicy(), func() time.Time { return now }, revocations)
	if err := source.revokeCredentials(t.Context(), session.issued); err != nil ||
		revocations.revocations.Load() != maxGitHubCredentialsPerRun {
		t.Fatalf("revoke all error=%v revocations=%d", err, revocations.revocations.Load())
	}
}

func TestGitHubAPISourceRevokesAfterCancellation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(t.Context())
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		cancel()
		<-request.Context().Done()
	}))
	defer server.Close()
	credentials := &recordingCredentialSource{credential: ShortLivedCredential{AccessToken: "ghs_worker-cancel-token", ExpiresAt: now.Add(time.Hour)}}
	revocations := &workerRevocationTransport{base: server.Client().Transport}
	source := githubSourceForTestWithClient(t, server.URL, credentials, DefaultResourcePolicy(), func() time.Time { return now }, revocations)
	_, _, err := source.Materialize(ctx, acquisitionRequest(execution.RepositoryTarget{
		IntegrationID: "github-001", RepositoryID: "acme/payments", CommitSHA: strings.Repeat("a", 40),
	}), privateDestination(t))
	if err == nil || revocations.revocations.Load() != 1 {
		t.Fatalf("error=%v revocations=%d", err, revocations.revocations.Load())
	}
}

func TestGitHubAPISourceRevokesCredentialWithInvalidMetadata(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	credentials := &recordingCredentialSource{credential: ShortLivedCredential{
		AccessToken: "ghs_worker-invalid-metadata-token", ExpiresAt: now.Add(20 * time.Second),
	}}
	revocations := &workerRevocationTransport{base: server.Client().Transport}
	source := githubSourceForTestWithClient(t, server.URL, credentials, DefaultResourcePolicy(), func() time.Time { return now }, revocations)
	_, _, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{
		IntegrationID: "github-001", RepositoryID: "acme/payments", CommitSHA: strings.Repeat("a", 40),
	}), privateDestination(t))
	if err == nil || err.Error() != "worker GitHub source: credential broker returned unusable authority" ||
		revocations.revocations.Load() != 1 {
		t.Fatalf("error=%v revocations=%d", err, revocations.revocations.Load())
	}
}

func TestGitHubAPISourceRevocationFailureDominatesProviderSubstitution(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	commitSHA, treeSHA := strings.Repeat("a", 40), strings.Repeat("b", 40)
	secret := "ghs_worker-priority-canary"
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(map[string]any{"sha": strings.Repeat("c", 40), "tree": map[string]string{"sha": treeSHA}})
	}))
	defer server.Close()
	credentials := &recordingCredentialSource{credential: ShortLivedCredential{AccessToken: secret, ExpiresAt: now.Add(time.Hour)}}
	revocations := &workerRevocationTransport{base: server.Client().Transport,
		status: func(int) int { return http.StatusServiceUnavailable }, body: secret}
	source := githubSourceForTestWithClient(t, server.URL, credentials, DefaultResourcePolicy(), func() time.Time { return now }, revocations)
	_, _, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{
		IntegrationID: "github-001", RepositoryID: "acme/payments", CommitSHA: commitSHA,
	}), privateDestination(t))
	if err == nil || err.Error() != "worker GitHub source: provider credential cleanup failed" ||
		strings.Contains(err.Error(), secret) || revocations.revocations.Load() != 2 {
		t.Fatalf("error=%v revocations=%d", err, revocations.revocations.Load())
	}
}
