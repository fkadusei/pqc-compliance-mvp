//go:build github_app_integration

package credentialbroker_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/appsigning"
	"github.com/example/pqcscan/internal/credentialbroker"
	"github.com/example/pqcscan/internal/providerauth"
)

const (
	liveGitHubRegionEnvironment             = "PQC_AWS_REGION"
	liveGitHubKeyEnvironment                = "PQC_AWS_KMS_GITHUB_APP_KEY_ARN"
	liveGitHubFingerprintEnvironment        = "PQC_GITHUB_APP_PUBLIC_KEY_SHA256"
	liveGitHubClientIDEnvironment           = "PQC_GITHUB_APP_CLIENT_ID"
	liveGitHubInstallationEnvironment       = "PQC_GITHUB_INSTALLATION_ID"
	liveGitHubRepositoryIDEnvironment       = "PQC_GITHUB_REPOSITORY_ID"
	liveGitHubRepositoryEnvironment         = "PQC_GITHUB_REPOSITORY_FULL_NAME"
	liveGitHubAPIVersion                    = "2026-03-10"
	liveGitHubAPIBaseURL                    = "https://api.github.com"
	maxLiveGitHubResponseBytes        int64 = 512 << 10
)

// TestLiveGitHubAppInstallationToken qualifies only KMS-backed App JWT
// acceptance, exact installation-token scope, one bounded repository-list
// read, immediate token revocation, and post-revocation denial. It never logs
// or persists the JWT, signature, installation token, or provider body.
func TestLiveGitHubAppInstallationToken(t *testing.T) {
	region := requiredGitHubLiveEnvironment(t, liveGitHubRegionEnvironment)
	keyARN := requiredGitHubLiveEnvironment(t, liveGitHubKeyEnvironment)
	fingerprint := requiredGitHubLiveEnvironment(t, liveGitHubFingerprintEnvironment)
	clientID := requiredGitHubLiveEnvironment(t, liveGitHubClientIDEnvironment)
	installationID := requiredGitHubLiveInt64(t, liveGitHubInstallationEnvironment)
	providerRepositoryID := requiredGitHubLiveInt64(t, liveGitHubRepositoryIDEnvironment)
	repositoryFullName := requiredGitHubLiveEnvironment(t, liveGitHubRepositoryEnvironment)
	if len(repositoryFullName) > 200 || strings.Count(repositoryFullName, "/") != 1 {
		t.Fatal("PQC_GITHUB_REPOSITORY_FULL_NAME is outside reviewed bounds")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	signer, err := appsigning.Build(ctx, appsigning.Config{Adapter: appsigning.AdapterAWSKMSImportedRSA,
		AWSKMS: &appsigning.AWSKMSConfig{Region: region, KeyARN: keyARN, PublicKeySHA256: fingerprint, OperationTimeoutSeconds: 15}})
	if err != nil {
		t.Fatal("build live GitHub App KMS signer")
	}
	jwtSource, err := credentialbroker.NewGitHubAppJWTSource(clientID, signer, time.Now)
	if err != nil {
		t.Fatal("build live GitHub App JWT source")
	}
	trace := &liveGitHubTraceTransport{base: http.DefaultTransport}
	client := &http.Client{Timeout: 15 * time.Second, Transport: trace, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	tokenSource, err := credentialbroker.NewGitHubInstallationTokenSource(credentialbroker.GitHubInstallationTokenSourceConfig{
		BaseURL: liveGitHubAPIBaseURL, APIVersion: liveGitHubAPIVersion, Client: client, JWTSource: jwtSource,
		Repositories: []credentialbroker.GitHubRepositoryGrant{{IntegrationID: "github-live-qualification",
			RepositoryID: "qualification/repository", InstallationID: installationID, ProviderRepositoryID: providerRepositoryID}},
		Now: time.Now,
	})
	if err != nil {
		t.Fatal("build live GitHub installation-token source")
	}
	request := providerauth.RepositoryCredentialRequest{SchemaVersion: providerauth.RepositoryCredentialRequestSchemaVersion,
		Provider: providerauth.ProviderGitHub, IntegrationID: "github-live-qualification", RepositoryID: "qualification/repository",
		Permission: providerauth.PermissionReadRepositoryContents,
		Authority: providerauth.RepositoryAuthority{OrganizationID: "org-live-qualification", RunnerID: "broker-live-qualification",
			JobID: "job-live-qualification", LeaseID: "lease-live-qualification", LeaseAttempt: 1,
			CommitSHA: "0123456789abcdef0123456789abcdef01234567", AcquisitionGrant: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}}
	credential, err := tokenSource.Credential(ctx, request)
	if err != nil {
		t.Fatal("issue exact live GitHub installation token")
	}
	revoked := false
	defer func() {
		if revoked || credential.AccessToken == "" {
			return
		}
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanupCancel()
		_ = revokeLiveGitHubToken(cleanupContext, client, credential.AccessToken)
	}()

	status, repositories, err := liveGitHubInstallationRepositories(ctx, client, credential.AccessToken)
	if err != nil || status != http.StatusOK || repositories.TotalCount != 1 || len(repositories.Repositories) != 1 ||
		repositories.Repositories[0].ID != providerRepositoryID || repositories.Repositories[0].FullName != repositoryFullName ||
		!repositories.Repositories[0].Private {
		t.Fatal("live GitHub installation token did not expose exactly the approved private repository")
	}
	if err := revokeLiveGitHubToken(ctx, client, credential.AccessToken); err != nil {
		t.Fatal("revoke live GitHub installation token")
	}
	revoked = true
	err = waitForLiveGitHubTokenDenial(ctx, client, credential.AccessToken, 15*time.Second)
	credential.AccessToken = ""
	if err != nil {
		t.Fatal("revoked live GitHub installation token remained usable beyond the bounded propagation window")
	}
	events := trace.snapshot()
	if err := validateLiveGitHubTrace(events); err != nil {
		t.Fatal("live GitHub request trace did not preserve the expected closed lifecycle")
	}
	for _, event := range events {
		t.Logf("GitHub operation=%s status=%d request_id=%s", event.operation, event.status, event.requestID)
	}
}

type liveGitHubTraceEvent struct {
	operation string
	requestID string
	status    int
}

type liveGitHubTraceTransport struct {
	base   http.RoundTripper
	mu     sync.Mutex
	events []liveGitHubTraceEvent
}

func (transport *liveGitHubTraceTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := transport.base.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	event := liveGitHubTraceEvent{operation: classifyLiveGitHubOperation(request),
		requestID: strings.TrimSpace(response.Header.Get("X-GitHub-Request-Id")), status: response.StatusCode}
	transport.mu.Lock()
	transport.events = append(transport.events, event)
	transport.mu.Unlock()
	return response, nil
}

func (transport *liveGitHubTraceTransport) snapshot() []liveGitHubTraceEvent {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	return append([]liveGitHubTraceEvent(nil), transport.events...)
}

func classifyLiveGitHubOperation(request *http.Request) string {
	switch {
	case request.Method == http.MethodPost && strings.HasPrefix(request.URL.Path, "/app/installations/") &&
		strings.HasSuffix(request.URL.Path, "/access_tokens"):
		return "installation_token_issue"
	case request.Method == http.MethodGet && request.URL.Path == "/installation/repositories":
		return "installation_repository_list"
	case request.Method == http.MethodDelete && request.URL.Path == "/installation/token":
		return "installation_token_revoke"
	default:
		return "unexpected"
	}
}

func validateLiveGitHubTrace(events []liveGitHubTraceEvent) error {
	if len(events) < 4 || len(events) > 20 || events[0].operation != "installation_token_issue" ||
		events[0].status != http.StatusCreated || events[1].operation != "installation_repository_list" ||
		events[1].status != http.StatusOK || events[2].operation != "installation_token_revoke" ||
		events[2].status != http.StatusNoContent {
		return errors.New("live GitHub trace has an invalid prefix")
	}
	for index, event := range events {
		if !validLiveGitHubRequestID(event.requestID) || event.operation == "unexpected" {
			return errors.New("live GitHub trace contains an invalid event")
		}
		if index < 3 {
			continue
		}
		if event.operation != "installation_repository_list" {
			return errors.New("live GitHub revocation trace contains an unexpected operation")
		}
		last := index == len(events)-1
		if !last && event.status != http.StatusOK ||
			last && event.status != http.StatusUnauthorized && event.status != http.StatusForbidden {
			return errors.New("live GitHub revocation trace contains an unexpected status")
		}
	}
	return nil
}

func validLiveGitHubRequestID(value string) bool {
	return len(value) >= 1 && len(value) <= 128 && strings.IndexFunc(value, func(character rune) bool {
		return character < 0x21 || character > 0x7e
	}) == -1
}

type liveGitHubRepositoryList struct {
	TotalCount   int `json:"total_count"`
	Repositories []struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
		Private  bool   `json:"private"`
	} `json:"repositories"`
}

func liveGitHubInstallationRepositories(ctx context.Context, client *http.Client, token string) (int, liveGitHubRepositoryList, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, liveGitHubAPIBaseURL+"/installation/repositories?per_page=100", nil)
	if err != nil {
		return 0, liveGitHubRepositoryList{}, errors.New("create live GitHub repository-list request")
	}
	setLiveGitHubHeaders(request, token)
	response, err := client.Do(request)
	if err != nil {
		return 0, liveGitHubRepositoryList{}, errors.New("send live GitHub repository-list request")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxLiveGitHubResponseBytes+1))
		return response.StatusCode, liveGitHubRepositoryList{}, nil
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return response.StatusCode, liveGitHubRepositoryList{}, errors.New("live GitHub repository list has invalid media type")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxLiveGitHubResponseBytes+1))
	if err != nil || int64(len(body)) > maxLiveGitHubResponseBytes {
		return response.StatusCode, liveGitHubRepositoryList{}, errors.New("live GitHub repository list exceeds limit")
	}
	var document liveGitHubRepositoryList
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&document); err != nil {
		return response.StatusCode, liveGitHubRepositoryList{}, errors.New("decode live GitHub repository list")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return response.StatusCode, liveGitHubRepositoryList{}, errors.New("live GitHub repository list contains trailing data")
	}
	return response.StatusCode, document, nil
}

func revokeLiveGitHubToken(ctx context.Context, client *http.Client, token string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, liveGitHubAPIBaseURL+"/installation/token", nil)
	if err != nil {
		return errors.New("create live GitHub token-revocation request")
	}
	setLiveGitHubHeaders(request, token)
	response, err := client.Do(request)
	if err != nil {
		return errors.New("send live GitHub token-revocation request")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	if response.StatusCode != http.StatusNoContent {
		return errors.New("live GitHub token revocation was not accepted")
	}
	return nil
}

func waitForLiveGitHubTokenDenial(ctx context.Context, client *http.Client, token string, maximumWait time.Duration) error {
	deadline := time.Now().Add(maximumWait)
	for {
		status, _, err := liveGitHubInstallationRepositories(ctx, client, token)
		if err != nil {
			return errors.New("check live GitHub token revocation")
		}
		switch status {
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil
		case http.StatusOK:
		default:
			return errors.New("live GitHub token revocation returned an unexpected status")
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return errors.New("live GitHub token revocation exceeded its propagation window")
		}
		pause := time.Second
		if remaining < pause {
			pause = remaining
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func setLiveGitHubHeaders(request *http.Request, token string) {
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("X-GitHub-Api-Version", liveGitHubAPIVersion)
	request.Header.Set("User-Agent", "pqcscan-live-qualification")
}

func requiredGitHubLiveEnvironment(t *testing.T, name string) string {
	t.Helper()
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" || value != os.Getenv(name) {
		t.Fatalf("%s is required for the explicit GitHub App integration test", name)
	}
	return value
}

func requiredGitHubLiveInt64(t *testing.T, name string) int64 {
	t.Helper()
	value := requiredGitHubLiveEnvironment(t, name)
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < 1 {
		t.Fatalf("%s must be a positive integer", name)
	}
	return parsed
}
