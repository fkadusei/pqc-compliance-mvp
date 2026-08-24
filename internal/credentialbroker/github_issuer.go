package credentialbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

const maxGitHubTokenResponseBytes int64 = 64 << 10

var ErrRepositoryNotGoverned = errors.New("credential broker: repository is not governed")

type AppJWTSource interface {
	JWT(context.Context) (string, error)
}

type GitHubRepositoryGrant struct {
	IntegrationID        string `json:"integration_id"`
	RepositoryID         string `json:"repository_id"`
	InstallationID       int64  `json:"installation_id"`
	ProviderRepositoryID int64  `json:"provider_repository_id"`
}

type GitHubInstallationTokenSourceConfig struct {
	BaseURL                string
	APIVersion             string
	AllowPlaintextLoopback bool
	Client                 *http.Client
	JWTSource              AppJWTSource
	Repositories           []GitHubRepositoryGrant
	Now                    func() time.Time
}

type governedGitHubGrant struct {
	installationID       int64
	providerRepositoryID int64
}

type cachedCredential struct {
	authorityKey string
	credential   providerauth.ShortLivedCredential
}

type governedGitHubGrantState struct {
	grant governedGitHubGrant
	mu    sync.Mutex
	cache cachedCredential
}

type GitHubInstallationTokenSource struct {
	baseURL      *url.URL
	apiVersion   string
	client       *http.Client
	jwtSource    AppJWTSource
	repositories map[string]*governedGitHubGrantState
	now          func() time.Time
}

func NewGitHubInstallationTokenSource(config GitHubInstallationTokenSourceConfig) (*GitHubInstallationTokenSource, error) {
	baseURL, err := validateGitHubBaseURL(config.BaseURL, config.AllowPlaintextLoopback)
	if err != nil {
		return nil, err
	}
	apiVersion := strings.TrimSpace(config.APIVersion)
	if apiVersion != "2026-03-10" && apiVersion != "2022-11-28" {
		return nil, errors.New("credential broker GitHub: API version is not in the reviewed compatibility set")
	}
	if config.Client == nil || config.Client.Timeout < time.Second || config.Client.Timeout > 2*time.Minute || config.JWTSource == nil || config.Now == nil {
		return nil, errors.New("credential broker GitHub: bounded client, JWT source, and clock are required")
	}
	if len(config.Repositories) == 0 || len(config.Repositories) > 1000 {
		return nil, errors.New("credential broker GitHub: configure between 1 and 1000 repository grants")
	}
	repositories := make(map[string]*governedGitHubGrantState, len(config.Repositories))
	for _, repository := range config.Repositories {
		if providerauth.ValidateScope(providerauth.ProviderGitHub, repository.IntegrationID, repository.RepositoryID,
			providerauth.PermissionReadRepositoryContents) != nil || repository.InstallationID < 1 || repository.ProviderRepositoryID < 1 {
			return nil, errors.New("credential broker GitHub: invalid governed repository grant")
		}
		key := grantKey(repository.IntegrationID, repository.RepositoryID)
		if _, duplicate := repositories[key]; duplicate {
			return nil, errors.New("credential broker GitHub: duplicate governed repository grant")
		}
		repositories[key] = &governedGitHubGrantState{grant: governedGitHubGrant{installationID: repository.InstallationID, providerRepositoryID: repository.ProviderRepositoryID}}
	}
	clientCopy := *config.Client
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return &GitHubInstallationTokenSource{baseURL: baseURL, apiVersion: apiVersion, client: &clientCopy, jwtSource: config.JWTSource,
		repositories: repositories, now: config.Now}, nil
}

func (source *GitHubInstallationTokenSource) Credential(ctx context.Context, request providerauth.RepositoryCredentialRequest) (providerauth.ShortLivedCredential, error) {
	if err := ctx.Err(); err != nil {
		return providerauth.ShortLivedCredential{}, err
	}
	if err := providerauth.ValidateRequest(request); err != nil {
		return providerauth.ShortLivedCredential{}, err
	}
	key := grantKey(request.IntegrationID, request.RepositoryID)
	state, ok := source.repositories[key]
	if !ok {
		return providerauth.ShortLivedCredential{}, ErrRepositoryNotGoverned
	}

	state.mu.Lock()
	defer state.mu.Unlock()
	now := source.now().UTC()
	authorityKey := credentialAuthorityKey(request.Authority)
	if state.cache.authorityKey == authorityKey && state.cache.credential.AccessToken != "" && state.cache.credential.ExpiresAt.After(now.Add(5*time.Minute)) {
		return state.cache.credential, nil
	}
	credential, err := source.issue(ctx, state.grant, now)
	if err != nil {
		return credential, err
	}
	state.cache = cachedCredential{authorityKey: authorityKey, credential: credential}
	return credential, nil
}

func (source *GitHubInstallationTokenSource) RevokeCredential(ctx context.Context, token string) error {
	if _, err := providerauth.CredentialFingerprint(token); err != nil {
		return errors.New("credential broker GitHub: provider credential cleanup failed")
	}
	for attempt := 0; attempt < 2; attempt++ {
		endpoint := *source.baseURL
		endpoint.Path = path.Join(source.baseURL.Path, "installation", "token")
		request, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint.String(), nil)
		if err != nil {
			return errors.New("credential broker GitHub: provider credential cleanup failed")
		}
		request.Header.Set("Accept", "application/vnd.github+json")
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("X-GitHub-Api-Version", source.apiVersion)
		request.Header.Set("User-Agent", "pqcscan-credential-broker")
		response, err := source.client.Do(request)
		if err != nil {
			if ctx.Err() != nil {
				return errors.New("credential broker GitHub: provider credential cleanup failed")
			}
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
		closeErr := response.Body.Close()
		if closeErr == nil && (response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusUnauthorized ||
			response.StatusCode == http.StatusForbidden) {
			source.clearCachedCredential(token)
			return nil
		}
	}
	return errors.New("credential broker GitHub: provider credential cleanup failed")
}

func (source *GitHubInstallationTokenSource) clearCachedCredential(token string) {
	for _, state := range source.repositories {
		state.mu.Lock()
		if state.cache.credential.AccessToken == token {
			state.cache = cachedCredential{}
		}
		state.mu.Unlock()
	}
}

func credentialAuthorityKey(authority providerauth.RepositoryAuthority) string {
	return strings.Join([]string{authority.OrganizationID, authority.RunnerID, authority.JobID, authority.LeaseID,
		fmt.Sprintf("%d", authority.LeaseAttempt), strings.ToLower(authority.CommitSHA)}, "\x00")
}

func (source *GitHubInstallationTokenSource) issue(ctx context.Context, grant governedGitHubGrant, now time.Time) (providerauth.ShortLivedCredential, error) {
	appJWT, err := source.jwtSource.JWT(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return providerauth.ShortLivedCredential{}, ctx.Err()
		}
		return providerauth.ShortLivedCredential{}, errors.New("credential broker GitHub: create app authentication")
	}
	if len(appJWT) < 64 || len(appJWT) > 8192 || strings.Count(appJWT, ".") != 2 || strings.TrimSpace(appJWT) != appJWT || strings.ContainsAny(appJWT, " \t\r\n") {
		return providerauth.ShortLivedCredential{}, errors.New("credential broker GitHub: invalid app authentication")
	}
	body, err := json.Marshal(struct {
		RepositoryIDs []int64           `json:"repository_ids"`
		Permissions   map[string]string `json:"permissions"`
	}{RepositoryIDs: []int64{grant.providerRepositoryID}, Permissions: map[string]string{"contents": "read"}})
	if err != nil {
		return providerauth.ShortLivedCredential{}, errors.New("credential broker GitHub: encode installation-token request")
	}
	endpoint := *source.baseURL
	endpoint.Path = path.Join(source.baseURL.Path, "app", "installations", fmt.Sprintf("%d", grant.installationID), "access_tokens")
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return providerauth.ShortLivedCredential{}, errors.New("credential broker GitHub: create installation-token request")
	}
	httpRequest.Header.Set("Accept", "application/vnd.github+json")
	httpRequest.Header.Set("Authorization", "Bearer "+appJWT)
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("X-GitHub-Api-Version", source.apiVersion)
	httpRequest.Header.Set("User-Agent", "pqcscan-credential-broker")
	response, err := source.client.Do(httpRequest)
	if err != nil {
		if ctx.Err() != nil {
			return providerauth.ShortLivedCredential{}, ctx.Err()
		}
		return providerauth.ShortLivedCredential{}, errors.New("credential broker GitHub: provider request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		return providerauth.ShortLivedCredential{}, fmt.Errorf("credential broker GitHub: provider returned HTTP %d", response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return providerauth.ShortLivedCredential{}, errors.New("credential broker GitHub: provider response must be application/json")
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxGitHubTokenResponseBytes+1))
	if err != nil || int64(len(encoded)) > maxGitHubTokenResponseBytes {
		return providerauth.ShortLivedCredential{}, errors.New("credential broker GitHub: provider response exceeds limit")
	}
	var document struct {
		Token        string            `json:"token"`
		ExpiresAt    time.Time         `json:"expires_at"`
		Permissions  map[string]string `json:"permissions"`
		Repositories []struct {
			ID int64 `json:"id"`
		} `json:"repositories"`
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	if err := decoder.Decode(&document); err != nil {
		return providerauth.ShortLivedCredential{}, errors.New("credential broker GitHub: invalid provider response")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return providerauth.ShortLivedCredential{}, errors.New("credential broker GitHub: provider response must contain one JSON value")
	}
	credential := providerauth.ShortLivedCredential{AccessToken: document.Token, ExpiresAt: document.ExpiresAt}
	if err := providerauth.ValidateCredential(credential, now); err != nil || !exactReadPermissions(document.Permissions) ||
		len(document.Repositories) != 1 || document.Repositories[0].ID != grant.providerRepositoryID {
		return credential, errors.New("credential broker GitHub: provider returned broader or invalid authority")
	}
	return credential, nil
}

func exactReadPermissions(permissions map[string]string) bool {
	if permissions["contents"] != "read" || len(permissions) < 1 || len(permissions) > 2 {
		return false
	}
	for name, access := range permissions {
		if name == "contents" && access == "read" {
			continue
		}
		if name == "metadata" && access == "read" {
			continue
		}
		return false
	}
	return true
}

func validateGitHubBaseURL(raw string, allowPlaintextLoopback bool) (*url.URL, error) {
	baseURL, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" || baseURL.User != nil || baseURL.RawQuery != "" || baseURL.Fragment != "" || baseURL.RawPath != "" {
		return nil, errors.New("credential broker GitHub: API base URL must not contain credentials, query, fragment, or encoded path")
	}
	if baseURL.Scheme != "https" {
		host := baseURL.Hostname()
		ip := net.ParseIP(host)
		loopback := strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
		if baseURL.Scheme != "http" || !allowPlaintextLoopback || !loopback {
			return nil, errors.New("credential broker GitHub: HTTPS is required except for explicitly allowed loopback development")
		}
	}
	prefix := strings.TrimSuffix(baseURL.Path, "/")
	if prefix == "/" {
		prefix = ""
	}
	if prefix != "" && (path.Clean(prefix) != prefix || !strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "//")) {
		return nil, errors.New("credential broker GitHub: API base path must be canonical")
	}
	baseURL.Path = prefix
	return baseURL, nil
}

func grantKey(integrationID, repositoryID string) string {
	return integrationID + "\x00" + repositoryID
}

var _ providerauth.RepositoryCredentialSource = (*GitHubInstallationTokenSource)(nil)
var _ RepositoryCredentialRevoker = (*GitHubInstallationTokenSource)(nil)
