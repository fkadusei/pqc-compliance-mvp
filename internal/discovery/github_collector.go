package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

const (
	githubCollectorAPIVersion      = "2026-03-10"
	maxGitHubCollectorResponseSize = int64(64 << 10)
)

var (
	githubCollectorOwnerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	githubCollectorRepoPattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
)

type CollectorCredentialSource interface {
	Credential(context.Context, CollectorAuthority) (providerauth.ShortLivedCredential, error)
}

type CollectorCredentialCleanupSource interface {
	ConfirmCredentialCleanup(context.Context, providerauth.ShortLivedCredential) error
}

type GitHubCollectorRepository struct {
	IntegrationID string `json:"integration_id"`
	RepositoryID  string `json:"repository_id"`
	Owner         string `json:"owner"`
	Name          string `json:"name"`
}

type GitHubRepositoryStateSourceConfig struct {
	BaseURL                string
	AllowPlaintextLoopback bool
	Client                 *http.Client
	Credentials            CollectorCredentialSource
	Repositories           []GitHubCollectorRepository
	Now                    func() time.Time
}

type githubCollectorRepository struct{ owner, name string }

type GitHubRepositoryStateSource struct {
	baseURL      *url.URL
	client       *http.Client
	credentials  CollectorCredentialSource
	cleanup      CollectorCredentialCleanupSource
	repositories map[string]githubCollectorRepository
	now          func() time.Time
}

func NewGitHubRepositoryStateSource(config GitHubRepositoryStateSourceConfig) (*GitHubRepositoryStateSource, error) {
	base, err := validateCollectorBaseURL(config.BaseURL, config.AllowPlaintextLoopback)
	cleanup, supportsCleanup := config.Credentials.(CollectorCredentialCleanupSource)
	if err != nil || config.Client == nil || config.Client.Timeout < time.Second || config.Client.Timeout > 30*time.Second ||
		config.Credentials == nil || !supportsCleanup || cleanup == nil || config.Now == nil || len(config.Repositories) < 1 || len(config.Repositories) > 1000 {
		return nil, errors.New("GitHub collector: invalid bounded configuration")
	}
	repositories := make(map[string]githubCollectorRepository, len(config.Repositories))
	for _, repository := range config.Repositories {
		if !identityPattern.MatchString(repository.IntegrationID) || !validRepositoryID(repository.RepositoryID) ||
			!githubCollectorOwnerPattern.MatchString(repository.Owner) || !githubCollectorRepoPattern.MatchString(repository.Name) ||
			repository.Name == "." || repository.Name == ".." {
			return nil, errors.New("GitHub collector: invalid governed repository mapping")
		}
		key := repository.IntegrationID + "\x00" + repository.RepositoryID
		if _, exists := repositories[key]; exists {
			return nil, errors.New("GitHub collector: duplicate governed repository mapping")
		}
		repositories[key] = githubCollectorRepository{owner: repository.Owner, name: repository.Name}
	}
	client := *config.Client
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return &GitHubRepositoryStateSource{baseURL: base, client: &client, credentials: config.Credentials, cleanup: cleanup,
		repositories: repositories, now: config.Now}, nil
}

func (source *GitHubRepositoryStateSource) Resolve(ctx context.Context, authority CollectorAuthority) (RepositoryState, error) {
	if err := ValidateCollectorAuthority(authority, source.now().UTC()); err != nil {
		return RepositoryState{}, ErrCollectorAuthority
	}
	repository, found := source.repositories[authority.IntegrationID+"\x00"+authority.RepositoryID]
	if !found {
		return RepositoryState{}, ErrCollectorAuthority
	}
	credential, err := source.credentials.Credential(ctx, authority)
	if err != nil || providerauth.ValidateCredential(credential, source.now().UTC()) != nil ||
		providerauth.ValidateCleanupRequest(providerauth.RepositoryCredentialCleanupRequest{
			SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
			CredentialID:  credential.CredentialID, AccessToken: credential.AccessToken,
		}) != nil {
		return RepositoryState{}, ErrCollectorUnavailable
	}
	state, resolveErr := source.resolveWithCredential(ctx, authority, repository, credential.AccessToken)
	revocationContext, cancelRevocation := context.WithTimeout(context.WithoutCancel(ctx), source.client.Timeout)
	revokeErr := source.confirmCredentialCleanup(revocationContext, credential)
	cancelRevocation()
	credential.AccessToken = ""
	if revokeErr != nil {
		return RepositoryState{}, ErrCollectorUnavailable
	}
	if resolveErr != nil {
		return RepositoryState{}, resolveErr
	}
	return state, nil
}

func (source *GitHubRepositoryStateSource) confirmCredentialCleanup(ctx context.Context,
	credential providerauth.ShortLivedCredential) error {
	for attempt := 0; attempt < 2; attempt++ {
		if err := source.cleanup.ConfirmCredentialCleanup(ctx, credential); err != nil {
			if ctx.Err() != nil {
				return ErrCollectorUnavailable
			}
			continue
		}
		return nil
	}
	return ErrCollectorUnavailable
}

func (source *GitHubRepositoryStateSource) resolveWithCredential(ctx context.Context, authority CollectorAuthority,
	repository githubCollectorRepository, token string) (RepositoryState, error) {
	refPath := strings.TrimPrefix(authority.Ref, "refs/")
	segments := strings.Split(refPath, "/")
	for index := range segments {
		segments[index] = url.PathEscape(segments[index])
	}
	requestURL := *source.baseURL
	requestURL.Path = strings.TrimSuffix(source.baseURL.Path, "/") + "/repos/" + url.PathEscape(repository.owner) + "/" +
		url.PathEscape(repository.name) + "/git/ref/" + strings.Join(segments, "/")
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return RepositoryState{}, ErrCollectorUnavailable
	}
	setGitHubCollectorHeaders(request, token)
	response, err := source.client.Do(request)
	if err != nil {
		return RepositoryState{}, ErrCollectorUnavailable
	}
	defer response.Body.Close()
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || mediaErr != nil || mediaType != "application/json" || response.ContentLength > maxGitHubCollectorResponseSize {
		return RepositoryState{}, ErrCollectorUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxGitHubCollectorResponseSize+1))
	if err != nil || int64(len(body)) > maxGitHubCollectorResponseSize || validateUniqueJSON(body) != nil {
		return RepositoryState{}, ErrCollectorRejected
	}
	defer zeroBytes(body)
	var payload struct {
		Ref    string `json:"ref"`
		Object struct {
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"object"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&payload); err != nil || payload.Ref != authority.Ref || payload.Object.Type != "commit" ||
		!commitPattern.MatchString(payload.Object.SHA) {
		return RepositoryState{}, ErrCollectorRejected
	}
	return RepositoryState{RepositoryID: authority.RepositoryID, Ref: authority.Ref, CommitSHA: payload.Object.SHA}, nil
}

func setGitHubCollectorHeaders(request *http.Request, token string) {
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", githubCollectorAPIVersion)
	request.Header.Set("Authorization", "Bearer "+token)
}

func validateCollectorBaseURL(raw string, allowPlaintextLoopback bool) (*url.URL, error) {
	base, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || base.Scheme == "" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || base.RawPath != "" {
		return nil, errors.New("GitHub collector: invalid API base URL")
	}
	if base.Scheme != "https" {
		host := base.Hostname()
		ip := net.ParseIP(host)
		if base.Scheme != "http" || !allowPlaintextLoopback || !(strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()) {
			return nil, errors.New("GitHub collector: HTTPS required except explicit loopback development")
		}
	}
	prefix := strings.TrimSuffix(base.Path, "/")
	if prefix == "/" {
		prefix = ""
	}
	if prefix != "" && (path.Clean(prefix) != prefix || !strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "//")) {
		return nil, errors.New("GitHub collector: non-canonical API base path")
	}
	base.Path = prefix
	return base, nil
}
