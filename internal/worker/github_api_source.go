package worker

import (
	"bytes"
	"context"
	"crypto/sha1" // Git SHA-1 object identity; not used for security policy decisions.
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/providerauth"
)

const (
	githubDefaultAPIVersion      = "2026-03-10"
	githubEnterpriseAPIVersion   = "2022-11-28"
	maxGitHubCommitResponseBytes = int64(4 << 20)
	maxGitHubTreeResponseBytes   = int64(16 << 20)
	maxGitHubCredentialsPerRun   = 4
)

var (
	githubOwnerPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	githubRepositoryPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
)

type GitHubRepository struct {
	IntegrationID string `json:"integration_id"`
	RepositoryID  string `json:"repository_id"`
	Owner         string `json:"owner"`
	Name          string `json:"name"`
}

type GitHubAPISourceConfig struct {
	BaseURL                string
	APIVersion             string
	AllowPlaintextLoopback bool
	Client                 *http.Client
	Credentials            RepositoryCredentialSource
	Repositories           []GitHubRepository
	Resources              ResourcePolicy
	Now                    func() time.Time
}

type governedGitHubRepository struct {
	owner string
	name  string
}

// GitHubAPISource reads immutable Git objects through a governed repository
// mapping. It never accepts a provider URL, account name, or credential from a
// scan job and never invokes repository code.
type GitHubAPISource struct {
	baseURL      *url.URL
	apiVersion   string
	client       *http.Client
	credentials  RepositoryCredentialSource
	cleanup      providerauth.RepositoryCredentialCleanupSource
	repositories map[string]governedGitHubRepository
	resources    ResourcePolicy
	now          func() time.Time
}

type githubCredentialSession struct {
	source     RepositoryCredentialSource
	scope      RepositoryCredentialRequest
	now        func() time.Time
	credential ShortLivedCredential
	issued     []ShortLivedCredential
}

func (session *githubCredentialSession) token(ctx context.Context) (string, error) {
	now := session.now().UTC()
	if session.credential.AccessToken != "" && session.credential.ExpiresAt.After(now.Add(2*time.Minute)) {
		return session.credential.AccessToken, nil
	}
	if len(session.issued) >= maxGitHubCredentialsPerRun {
		return "", errors.New("worker GitHub source: credential refresh limit exceeded")
	}
	credential, err := session.source.Credential(ctx, session.scope)
	session.remember(credential)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", errors.New("worker GitHub source: obtain short-lived repository credential")
	}
	if err := validateShortLivedCredential(credential, now); err != nil {
		return "", errors.New("worker GitHub source: credential broker returned unusable authority")
	}
	if providerauth.ValidateCleanupRequest(providerauth.RepositoryCredentialCleanupRequest{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID:  credential.CredentialID, AccessToken: credential.AccessToken,
	}) != nil {
		return "", errors.New("worker GitHub source: credential broker returned unusable authority")
	}
	session.credential = credential
	return credential.AccessToken, nil
}

func (session *githubCredentialSession) remember(credential ShortLivedCredential) {
	if credential.AccessToken == "" {
		return
	}
	for _, issuedCredential := range session.issued {
		if credential.CredentialID != "" && issuedCredential.CredentialID == credential.CredentialID ||
			credential.CredentialID == "" && issuedCredential.AccessToken == credential.AccessToken {
			return
		}
	}
	session.issued = append(session.issued, credential)
}

func (session *githubCredentialSession) clear() {
	session.credential.AccessToken = ""
	for index := range session.issued {
		session.issued[index].AccessToken = ""
		session.issued[index].CredentialID = ""
	}
	session.issued = nil
}

func NewGitHubAPISource(config GitHubAPISourceConfig) (*GitHubAPISource, error) {
	baseURL, err := validateGitHubAPIBaseURL(config.BaseURL, config.AllowPlaintextLoopback)
	if err != nil {
		return nil, err
	}
	if config.Client == nil || config.Client.Timeout < time.Second || config.Client.Timeout > 2*time.Minute {
		return nil, errors.New("worker GitHub source: client timeout must be between 1 second and 2 minutes")
	}
	apiVersion := strings.TrimSpace(config.APIVersion)
	if apiVersion == "" {
		apiVersion = githubDefaultAPIVersion
	}
	if apiVersion != githubDefaultAPIVersion && apiVersion != githubEnterpriseAPIVersion {
		return nil, errors.New("worker GitHub source: API version is not in the reviewed compatibility set")
	}
	cleanup, supportsCleanup := config.Credentials.(providerauth.RepositoryCredentialCleanupSource)
	if config.Credentials == nil || !supportsCleanup || cleanup == nil {
		return nil, errors.New("worker GitHub source: short-lived credential source is required")
	}
	if err := config.Resources.validate(); err != nil {
		return nil, err
	}
	if config.Now == nil {
		return nil, errors.New("worker GitHub source: clock is required")
	}
	if len(config.Repositories) == 0 || len(config.Repositories) > 1000 {
		return nil, errors.New("worker GitHub source: configure between 1 and 1000 repositories")
	}
	repositories := make(map[string]governedGitHubRepository, len(config.Repositories))
	for _, repository := range config.Repositories {
		if !integrationIDPattern.MatchString(repository.IntegrationID) || !repositoryIDPattern.MatchString(repository.RepositoryID) ||
			!githubOwnerPattern.MatchString(repository.Owner) || !githubRepositoryPattern.MatchString(repository.Name) || repository.Name == "." || repository.Name == ".." {
			return nil, errors.New("worker GitHub source: invalid governed repository mapping")
		}
		key := localGitKey(repository.IntegrationID, repository.RepositoryID)
		if _, duplicate := repositories[key]; duplicate {
			return nil, errors.New("worker GitHub source: duplicate integration/repository mapping")
		}
		repositories[key] = governedGitHubRepository{owner: repository.Owner, name: repository.Name}
	}
	clientCopy := *config.Client
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return &GitHubAPISource{baseURL: baseURL, apiVersion: apiVersion, client: &clientCopy, credentials: config.Credentials, cleanup: cleanup,
		repositories: repositories, resources: config.Resources, now: config.Now}, nil
}

func validateGitHubAPIBaseURL(raw string, allowPlaintextLoopback bool) (*url.URL, error) {
	baseURL, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" || baseURL.User != nil || baseURL.RawQuery != "" || baseURL.Fragment != "" || baseURL.RawPath != "" {
		return nil, errors.New("worker GitHub source: API base URL must not contain credentials, query, fragment, or encoded path")
	}
	if baseURL.Scheme != "https" {
		host := baseURL.Hostname()
		ip := net.ParseIP(host)
		loopback := strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
		if baseURL.Scheme != "http" || !allowPlaintextLoopback || !loopback {
			return nil, errors.New("worker GitHub source: HTTPS is required except for explicitly allowed loopback development")
		}
	}
	prefix := strings.TrimSuffix(baseURL.Path, "/")
	if prefix == "/" {
		prefix = ""
	}
	if prefix != "" && (path.Clean(prefix) != prefix || !strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "//")) {
		return nil, errors.New("worker GitHub source: API base path must be canonical")
	}
	baseURL.Path = prefix
	return baseURL, nil
}

func (source *GitHubAPISource) Materialize(ctx context.Context, request RepositoryAcquisitionRequest, destination string) (string, string, error) {
	target := request.Target
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	repository, ok := source.repositories[localGitKey(target.IntegrationID, target.RepositoryID)]
	if !ok {
		return "", "", errors.New("worker GitHub source: target is not in the governed repository mapping")
	}
	if !isHexCommit(target.CommitSHA) {
		return "", "", errors.New("worker GitHub source: target commit must be a 40- or 64-character hexadecimal object ID")
	}
	if err := requireEmptyPrivateDirectory(destination); err != nil {
		return "", "", err
	}
	scope := RepositoryCredentialRequest{SchemaVersion: providerauth.RepositoryCredentialRequestSchemaVersion,
		Provider: ProviderGitHub, IntegrationID: target.IntegrationID, RepositoryID: target.RepositoryID,
		Permission: PermissionReadRepositoryContents, Authority: request.Authority}
	session := &githubCredentialSession{source: source.credentials, scope: scope, now: source.now}
	repositoryID, commitSHA, materializeErr := source.materializeWithSession(ctx, target, repository, destination, session)
	revokeErr := source.revokeCredentials(context.WithoutCancel(ctx), session.issued)
	session.clear()
	if revokeErr != nil {
		return "", "", errors.New("worker GitHub source: provider credential cleanup failed")
	}
	if materializeErr != nil {
		return "", "", materializeErr
	}
	return repositoryID, commitSHA, nil
}

func (source *GitHubAPISource) materializeWithSession(ctx context.Context, target execution.RepositoryTarget,
	repository governedGitHubRepository, destination string, session *githubCredentialSession) (string, string, error) {
	treeSHA, err := source.resolveCommit(ctx, repository, target.CommitSHA, session)
	if err != nil {
		return "", "", err
	}
	blobs, err := source.collectTree(ctx, repository, treeSHA, session)
	if err != nil {
		return "", "", err
	}
	if err := source.materializeBlobs(ctx, repository, blobs, destination, session); err != nil {
		return "", "", err
	}
	return target.RepositoryID, target.CommitSHA, nil
}

func (source *GitHubAPISource) revokeCredentials(parent context.Context, credentials []ShortLivedCredential) error {
	failed := false
	for _, credential := range credentials {
		ctx, cancel := context.WithTimeout(parent, source.client.Timeout)
		err := source.revokeCredential(ctx, credential)
		cancel()
		if err != nil {
			failed = true
		}
	}
	if failed {
		return errors.New("worker GitHub source: provider credential cleanup failed")
	}
	return nil
}

func (source *GitHubAPISource) revokeCredential(ctx context.Context, credential ShortLivedCredential) error {
	cleanupRequest := providerauth.RepositoryCredentialCleanupRequest{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: credential.CredentialID, AccessToken: credential.AccessToken}
	if providerauth.ValidateCleanupRequest(cleanupRequest) != nil {
		return errors.New("worker GitHub source: provider credential cleanup failed")
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := source.cleanup.ConfirmCredentialCleanup(ctx, credential); err != nil {
			if ctx.Err() != nil {
				return errors.New("worker GitHub source: provider credential cleanup failed")
			}
			continue
		}
		return nil
	}
	return errors.New("worker GitHub source: provider credential cleanup failed")
}

type githubCommitResponse struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
}

func (source *GitHubAPISource) resolveCommit(ctx context.Context, repository governedGitHubRepository, commit string, session *githubCredentialSession) (string, error) {
	var response githubCommitResponse
	_, err := source.getJSON(ctx, repository, "/git/commits/"+commit, session, maxGitHubCommitResponseBytes, &response)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(response.SHA, commit) || !isHexCommit(response.Tree.SHA) {
		return "", errors.New("worker GitHub source: provider returned a different commit identity")
	}
	return response.Tree.SHA, nil
}

type githubTreeResponse struct {
	SHA       string `json:"sha"`
	Truncated bool   `json:"truncated"`
	Tree      []struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
		Type string `json:"type"`
		SHA  string `json:"sha"`
		Size *int64 `json:"size"`
	} `json:"tree"`
}

type githubTreeWork struct {
	sha    string
	prefix string
}

type githubBlob struct {
	sha  string
	path string
	size int64
}

func (source *GitHubAPISource) collectTree(ctx context.Context, repository governedGitHubRepository, rootSHA string, session *githubCredentialSession) ([]githubBlob, error) {
	queue := []githubTreeWork{{sha: rootSHA}}
	blobs := make([]githubBlob, 0, 1024)
	seen := make(map[string]struct{})
	files, directories := 0, 0
	totalBytes, metadataBytes := int64(0), int64(0)
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		work := queue[0]
		queue = queue[1:]
		var response githubTreeResponse
		responseBytes, err := source.getJSON(ctx, repository, "/git/trees/"+work.sha, session, maxGitHubTreeResponseBytes, &response)
		if err != nil {
			return nil, err
		}
		if metadataBytes > hardMaxGitTreeMetadataBytes-responseBytes {
			return nil, errors.New("worker GitHub source: repository tree exceeds metadata limit")
		}
		metadataBytes += responseBytes
		if !strings.EqualFold(response.SHA, work.sha) || response.Truncated {
			return nil, errors.New("worker GitHub source: provider returned an incomplete or different tree")
		}
		sort.Slice(response.Tree, func(i, j int) bool { return response.Tree[i].Path < response.Tree[j].Path })
		for _, entry := range response.Tree {
			name, err := safeGitHubTreeComponent(entry.Path)
			if err != nil || !isHexCommit(entry.SHA) {
				return nil, errors.New("worker GitHub source: provider returned an unsafe tree entry")
			}
			fullPath := name
			if work.prefix != "" {
				fullPath = work.prefix + "/" + name
			}
			if len(fullPath) > 4096 {
				return nil, errors.New("worker GitHub source: provider returned an oversized tree path")
			}
			if _, duplicate := seen[fullPath]; duplicate {
				return nil, errors.New("worker GitHub source: provider returned a duplicate tree path")
			}
			seen[fullPath] = struct{}{}
			switch {
			case entry.Type == "tree" && entry.Mode == "040000" && entry.Size == nil:
				directories++
				if directories > source.resources.MaxWorkspaceFiles {
					return nil, ErrWorkspaceLimit
				}
				queue = append(queue, githubTreeWork{sha: entry.SHA, prefix: fullPath})
			case entry.Type == "blob" && (entry.Mode == "100644" || entry.Mode == "100755") && entry.Size != nil && *entry.Size >= 0:
				files++
				if files > source.resources.MaxWorkspaceFiles || *entry.Size > source.resources.MaxWorkspaceFile || totalBytes > source.resources.MaxWorkspaceBytes-*entry.Size {
					return nil, ErrWorkspaceLimit
				}
				totalBytes += *entry.Size
				blobs = append(blobs, githubBlob{sha: entry.SHA, path: fullPath, size: *entry.Size})
			default:
				return nil, errors.New("worker GitHub source: links, submodules, and special tree entries are prohibited")
			}
		}
	}
	sort.Slice(blobs, func(i, j int) bool { return blobs[i].path < blobs[j].path })
	return blobs, nil
}

func safeGitHubTreeComponent(name string) (string, error) {
	if name == "" || name == "." || name == ".." || len(name) > 255 || !utf8.ValidString(name) || strings.ContainsAny(name, `/\`) {
		return "", errors.New("unsafe GitHub tree component")
	}
	for _, character := range name {
		if character < 0x20 || character == 0x7f {
			return "", errors.New("unsafe GitHub tree component")
		}
	}
	return name, nil
}

func (source *GitHubAPISource) materializeBlobs(ctx context.Context, repository governedGitHubRepository, blobs []githubBlob, destination string, session *githubCredentialSession) error {
	for _, blob := range blobs {
		if err := ctx.Err(); err != nil {
			return err
		}
		targetPath := filepath.Join(destination, filepath.FromSlash(blob.path))
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
			return errors.New("worker GitHub source: create tree parent")
		}
		file, err := os.OpenFile(targetPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return errors.New("worker GitHub source: create tree file")
		}
		response, err := source.get(ctx, repository, "/git/blobs/"+blob.sha, session, "application/vnd.github.raw+json")
		if err != nil {
			_ = file.Close()
			return err
		}
		if response.ContentLength >= 0 && response.ContentLength != blob.size {
			_ = response.Body.Close()
			_ = file.Close()
			return errors.New("worker GitHub source: blob length differs from authorized tree")
		}
		digest, err := gitBlobHasher(blob.sha, blob.size)
		if err != nil {
			_ = response.Body.Close()
			_ = file.Close()
			return err
		}
		written, copyErr := io.CopyN(io.MultiWriter(file, digest), response.Body, blob.size)
		var extra [1]byte
		extraCount, extraErr := response.Body.Read(extra[:])
		closeResponseErr := response.Body.Close()
		closeFileErr := file.Close()
		if copyErr != nil || written != blob.size || extraCount != 0 || !errors.Is(extraErr, io.EOF) || closeResponseErr != nil || closeFileErr != nil {
			return errors.New("worker GitHub source: blob content differs from authorized tree size")
		}
		if !strings.EqualFold(fmt.Sprintf("%x", digest.Sum(nil)), blob.sha) {
			return errors.New("worker GitHub source: blob content differs from authorized object identity")
		}
	}
	return nil
}

func gitBlobHasher(objectID string, size int64) (hash.Hash, error) {
	var digest hash.Hash
	switch len(objectID) {
	case 40:
		digest = sha1.New() // #nosec G401 -- required to verify Git SHA-1 object identity.
	case 64:
		digest = sha256.New()
	default:
		return nil, errors.New("worker GitHub source: unsupported blob object identity")
	}
	_, _ = fmt.Fprintf(digest, "blob %d\x00", size)
	return digest, nil
}

func (source *GitHubAPISource) getJSON(ctx context.Context, repository governedGitHubRepository, suffix string, session *githubCredentialSession, limit int64, target any) (int64, error) {
	response, err := source.get(ctx, repository, suffix, session, "application/vnd.github+json")
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return 0, errors.New("worker GitHub source: provider response must be application/json")
	}
	limited := io.LimitReader(response.Body, limit+1)
	body, err := io.ReadAll(limited)
	if err != nil || int64(len(body)) > limit {
		return 0, errors.New("worker GitHub source: provider response exceeds limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(target); err != nil {
		return 0, errors.New("worker GitHub source: invalid provider response")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return 0, errors.New("worker GitHub source: provider response must contain one JSON value")
	}
	return int64(len(body)), nil
}

func (source *GitHubAPISource) get(ctx context.Context, repository governedGitHubRepository, suffix string, session *githubCredentialSession, accept string) (*http.Response, error) {
	token, err := session.token(ctx)
	if err != nil {
		return nil, err
	}
	endpoint := *source.baseURL
	endpoint.Path = path.Join(source.baseURL.Path, "repos", repository.owner, repository.name) + suffix
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, errors.New("worker GitHub source: create provider request")
	}
	setWorkerGitHubHeaders(request, token, source.apiVersion, accept)
	response, err := source.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("worker GitHub source: provider request failed")
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return nil, fmt.Errorf("worker GitHub source: provider returned HTTP %d", response.StatusCode)
	}
	return response, nil
}

func setWorkerGitHubHeaders(request *http.Request, token, apiVersion, accept string) {
	request.Header.Set("Accept", accept)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("X-GitHub-Api-Version", apiVersion)
	request.Header.Set("User-Agent", "pqcscan-worker")
}

var _ RepositorySource = (*GitHubAPISource)(nil)
