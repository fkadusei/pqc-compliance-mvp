package worker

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

type HTTPWorkerCredentialBrokerConfig struct {
	BaseURL                string
	Client                 *http.Client
	AllowPlaintextLoopback bool
	Now                    func() time.Time
}

// HTTPWorkerCredentialBroker uses a separately authenticated TLS transport to
// reach a remote credential-broker workload. The injected client owns mTLS;
// bearer authentication and transport fallback are not part of this adapter.
type HTTPWorkerCredentialBroker struct {
	baseURL *url.URL
	client  *http.Client
	now     func() time.Time
}

func NewHTTPWorkerCredentialBroker(config HTTPWorkerCredentialBrokerConfig) (*HTTPWorkerCredentialBroker, error) {
	base, err := url.Parse(strings.TrimSpace(config.BaseURL))
	if err != nil || base.Scheme == "" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		(base.Path != "" && base.Path != "/") || config.Client == nil || config.Client.Timeout < time.Second ||
		config.Client.Timeout > time.Minute || config.Now == nil {
		return nil, errors.New("worker credential broker: invalid bounded HTTP configuration")
	}
	if base.Scheme != "https" {
		host := base.Hostname()
		ip := net.ParseIP(host)
		if base.Scheme != "http" || !config.AllowPlaintextLoopback ||
			!(strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()) {
			return nil, errors.New("worker credential broker: HTTPS required except explicit loopback development")
		}
	}
	client := *config.Client
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	base.Path = ""
	return &HTTPWorkerCredentialBroker{baseURL: base, client: &client, now: config.Now}, nil
}

func (broker *HTTPWorkerCredentialBroker) Credential(ctx context.Context,
	scope RepositoryCredentialRequest) (ShortLivedCredential, error) {
	if err := validateCredentialRequest(scope); err != nil {
		return ShortLivedCredential{}, err
	}
	body, err := json.Marshal(scope)
	if err != nil {
		return ShortLivedCredential{}, errors.New("worker credential broker: encode scope")
	}
	response, err := broker.post(ctx, "/v1/repository-credentials", body)
	if err != nil {
		return ShortLivedCredential{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ShortLivedCredential{}, errors.New("worker credential broker: credential request denied")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.ContentLength > maxCredentialBrokerResponseBytes {
		return ShortLivedCredential{}, errors.New("worker credential broker: invalid credential response")
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxCredentialBrokerResponseBytes+1))
	if err != nil || int64(len(encoded)) > maxCredentialBrokerResponseBytes {
		return ShortLivedCredential{}, errors.New("worker credential broker: invalid credential response")
	}
	var credential ShortLivedCredential
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credential); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		providerauth.ValidateCredential(credential, broker.now().UTC()) != nil ||
		providerauth.ValidateCleanupRequest(providerauth.RepositoryCredentialCleanupRequest{
			SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
			CredentialID:  credential.CredentialID, AccessToken: credential.AccessToken,
		}) != nil {
		return ShortLivedCredential{}, errors.New("worker credential broker: invalid credential response")
	}
	return credential, nil
}

func (broker *HTTPWorkerCredentialBroker) ConfirmCredentialCleanup(ctx context.Context,
	credential ShortLivedCredential) error {
	value := providerauth.RepositoryCredentialCleanupRequest{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: credential.CredentialID, AccessToken: credential.AccessToken}
	if providerauth.ValidateCleanupRequest(value) != nil {
		return errors.New("worker credential broker: invalid cleanup request")
	}
	body, err := json.Marshal(value)
	if err != nil {
		return errors.New("worker credential broker: encode cleanup")
	}
	response, err := broker.post(ctx, "/v1/repository-credential-cleanups", body)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	if response.StatusCode != http.StatusNoContent {
		return errors.New("worker credential broker: cleanup denied")
	}
	return nil
}

func (broker *HTTPWorkerCredentialBroker) post(ctx context.Context, requestPath string, body []byte) (*http.Response, error) {
	endpoint := *broker.baseURL
	endpoint.Path = requestPath
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("worker credential broker: create request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := broker.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("worker credential broker: request failed")
	}
	return response, nil
}

var _ RepositoryCredentialSource = (*HTTPWorkerCredentialBroker)(nil)
var _ providerauth.RepositoryCredentialCleanupSource = (*HTTPWorkerCredentialBroker)(nil)
