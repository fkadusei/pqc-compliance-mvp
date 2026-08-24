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
	"strings"
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

const maxCollectorCredentialResponseBytes = int64(16 << 10)

type HTTPCollectorCredentialSourceConfig struct {
	BaseURL                string
	Client                 *http.Client
	AllowPlaintextLoopback bool
	Now                    func() time.Time
}

// HTTPCollectorCredentialSource talks only to the isolated credential broker.
// The injected client owns transport identity (normally mTLS). No provider
// credential is accepted from collector configuration or the control plane.
type HTTPCollectorCredentialSource struct {
	baseURL *url.URL
	client  *http.Client
	now     func() time.Time
}

func NewHTTPCollectorCredentialSource(config HTTPCollectorCredentialSourceConfig) (*HTTPCollectorCredentialSource, error) {
	base, err := url.Parse(strings.TrimSpace(config.BaseURL))
	if err != nil || base.Scheme == "" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		(base.Path != "" && base.Path != "/") || config.Client == nil || config.Client.Timeout < time.Second ||
		config.Client.Timeout > time.Minute || config.Now == nil {
		return nil, errors.New("collector credential client: invalid bounded configuration")
	}
	if base.Scheme != "https" {
		host := base.Hostname()
		ip := net.ParseIP(host)
		if base.Scheme != "http" || !config.AllowPlaintextLoopback ||
			!(strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()) {
			return nil, errors.New("collector credential client: HTTPS required except explicit loopback development")
		}
	}
	client := *config.Client
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	base.Path = ""
	return &HTTPCollectorCredentialSource{baseURL: base, client: &client, now: config.Now}, nil
}

func (source *HTTPCollectorCredentialSource) Credential(ctx context.Context, authority CollectorAuthority) (providerauth.ShortLivedCredential, error) {
	if ValidateCollectorAuthority(authority, source.now().UTC()) != nil {
		return providerauth.ShortLivedCredential{}, ErrCollectorAuthority
	}
	body, err := json.Marshal(CollectorCredentialAuthorization{SchemaVersion: CollectorAuthoritySchemaVersion, Authority: authority})
	if err != nil {
		return providerauth.ShortLivedCredential{}, ErrCollectorUnavailable
	}
	endpoint := *source.baseURL
	endpoint.Path = "/v1/collector-repository-credentials"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return providerauth.ShortLivedCredential{}, ErrCollectorUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := source.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return providerauth.ShortLivedCredential{}, ctx.Err()
		}
		return providerauth.ShortLivedCredential{}, ErrCollectorUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return providerauth.ShortLivedCredential{}, ErrCollectorUnavailable
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.ContentLength > maxCollectorCredentialResponseBytes {
		return providerauth.ShortLivedCredential{}, ErrCollectorUnavailable
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxCollectorCredentialResponseBytes+1))
	if err != nil || int64(len(encoded)) > maxCollectorCredentialResponseBytes || validateUniqueJSON(encoded) != nil {
		return providerauth.ShortLivedCredential{}, ErrCollectorUnavailable
	}
	defer zeroBytes(encoded)
	var credential providerauth.ShortLivedCredential
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credential); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		providerauth.ValidateCredential(credential, source.now().UTC()) != nil || credential.ExpiresAt.After(authority.ExpiresAt) ||
		providerauth.ValidateCleanupRequest(providerauth.RepositoryCredentialCleanupRequest{
			SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
			CredentialID:  credential.CredentialID, AccessToken: credential.AccessToken,
		}) != nil {
		return providerauth.ShortLivedCredential{}, ErrCollectorUnavailable
	}
	return credential, nil
}

func (source *HTTPCollectorCredentialSource) ConfirmCredentialCleanup(ctx context.Context,
	credential providerauth.ShortLivedCredential) error {
	value := providerauth.RepositoryCredentialCleanupRequest{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: credential.CredentialID, AccessToken: credential.AccessToken}
	if providerauth.ValidateCleanupRequest(value) != nil {
		return ErrCollectorUnavailable
	}
	body, err := json.Marshal(value)
	if err != nil {
		return ErrCollectorUnavailable
	}
	endpoint := *source.baseURL
	endpoint.Path = "/v1/collector-repository-credential-cleanups"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return ErrCollectorUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := source.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrCollectorUnavailable
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	if response.StatusCode != http.StatusNoContent {
		return ErrCollectorUnavailable
	}
	return nil
}

var _ CollectorCredentialSource = (*HTTPCollectorCredentialSource)(nil)
var _ CollectorCredentialCleanupSource = (*HTTPCollectorCredentialSource)(nil)
