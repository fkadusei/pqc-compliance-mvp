package credentialbroker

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

const maxAuthorizationResponseBytes int64 = 16 << 10

const (
	ControlPlaneAuthenticationDevelopmentBearer = "development_bearer"
	ControlPlaneAuthenticationMTLS              = "mtls"
)

type BrokerTokenSource func(context.Context) (string, error)

type HTTPLeaseAuthorizerConfig struct {
	BaseURL                string
	Client                 *http.Client
	Authentication         string
	TokenSource            BrokerTokenSource
	AllowPlaintextLoopback bool
	Clock                  func() time.Time
}

// HTTPLeaseAuthorizer asks the control plane to redeem the opaque acquisition
// capability against current PostgreSQL job/lease state. The capability is
// transmitted only over the configured authenticated channel and is never
// included in errors or retained by this client.
type HTTPLeaseAuthorizer struct {
	baseURL        *url.URL
	client         *http.Client
	authentication string
	tokenSource    BrokerTokenSource
	now            func() time.Time
}

func NewHTTPLeaseAuthorizer(config HTTPLeaseAuthorizerConfig) (*HTTPLeaseAuthorizer, error) {
	baseURL, err := url.Parse(strings.TrimSpace(config.BaseURL))
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" || baseURL.User != nil || baseURL.RawQuery != "" || baseURL.Fragment != "" || (baseURL.Path != "" && baseURL.Path != "/") {
		return nil, errors.New("credential broker authorizer: base URL must be an origin without credentials, query, fragment, or path")
	}
	if baseURL.Scheme != "https" {
		host := baseURL.Hostname()
		ip := net.ParseIP(host)
		loopback := strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
		if baseURL.Scheme != "http" || !config.AllowPlaintextLoopback || !loopback {
			return nil, errors.New("credential broker authorizer: HTTPS is required except for explicit loopback development")
		}
	}
	if config.Client == nil || config.Client.Timeout < time.Second || config.Client.Timeout > time.Minute {
		return nil, errors.New("credential broker authorizer: bounded client is required")
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	authentication := config.Authentication
	if authentication == "" {
		authentication = ControlPlaneAuthenticationDevelopmentBearer
	}
	if authentication == ControlPlaneAuthenticationDevelopmentBearer && config.TokenSource == nil {
		return nil, errors.New("credential broker authorizer: development bearer authentication requires a token source")
	}
	if authentication == ControlPlaneAuthenticationMTLS && (config.TokenSource != nil || baseURL.Scheme != "https" || config.AllowPlaintextLoopback) {
		return nil, errors.New("credential broker authorizer: mTLS requires HTTPS and must not configure bearer or plaintext authority")
	}
	if authentication != ControlPlaneAuthenticationDevelopmentBearer && authentication != ControlPlaneAuthenticationMTLS {
		return nil, errors.New("credential broker authorizer: authentication must be development_bearer or mtls")
	}
	clientCopy := *config.Client
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	baseURL.Path = ""
	return &HTTPLeaseAuthorizer{baseURL: baseURL, client: &clientCopy, authentication: authentication, tokenSource: config.TokenSource,
		now: config.Clock}, nil
}

func (authorizer *HTTPLeaseAuthorizer) Authorize(ctx context.Context, scope providerauth.RepositoryCredentialRequest) (providerauth.RepositoryCredentialAuthorization, error) {
	if providerauth.ValidateRequest(scope) != nil {
		return providerauth.RepositoryCredentialAuthorization{}, ErrLeaseNotAuthorized
	}
	body, err := json.Marshal(scope)
	if err != nil {
		return providerauth.RepositoryCredentialAuthorization{}, errors.New("credential broker authorizer: encode request")
	}
	endpoint := *authorizer.baseURL
	endpoint.Path = "/v1/credential-broker/repository-authorizations"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return providerauth.RepositoryCredentialAuthorization{}, errors.New("credential broker authorizer: create request")
	}
	if authorizer.authentication == ControlPlaneAuthenticationDevelopmentBearer {
		token, err := authorizer.tokenSource(ctx)
		if err != nil || len(token) < 32 || len(token) > 4096 || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
			return providerauth.RepositoryCredentialAuthorization{}, errors.New("credential broker authorizer: authentication unavailable")
		}
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := authorizer.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return providerauth.RepositoryCredentialAuthorization{}, ctx.Err()
		}
		return providerauth.RepositoryCredentialAuthorization{}, errors.New("credential broker authorizer: request failed")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusNotFound {
		return providerauth.RepositoryCredentialAuthorization{}, ErrLeaseNotAuthorized
	}
	if response.StatusCode != http.StatusOK {
		return providerauth.RepositoryCredentialAuthorization{}, errors.New("credential broker authorizer: control plane unavailable")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return providerauth.RepositoryCredentialAuthorization{}, errors.New("credential broker authorizer: invalid response")
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxAuthorizationResponseBytes+1))
	if err != nil || int64(len(encoded)) > maxAuthorizationResponseBytes {
		return providerauth.RepositoryCredentialAuthorization{}, errors.New("credential broker authorizer: invalid response")
	}
	var payload providerauth.RepositoryCredentialAuthorization
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return providerauth.RepositoryCredentialAuthorization{}, errors.New("credential broker authorizer: invalid response")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return providerauth.RepositoryCredentialAuthorization{}, errors.New("credential broker authorizer: invalid response")
	}
	if providerauth.ValidateAuthorization(payload, authorizer.now().UTC().Add(-time.Second)) != nil {
		return providerauth.RepositoryCredentialAuthorization{}, errors.New("credential broker authorizer: invalid response")
	}
	return payload, nil
}

func (authorizer *HTTPLeaseAuthorizer) RecordIssued(ctx context.Context, value providerauth.RepositoryCredentialIssuance) error {
	if providerauth.ValidateIssuance(value, authorizer.now().UTC().Add(-time.Second)) != nil {
		return errors.New("credential broker authorizer: invalid issuance")
	}
	return authorizer.postLifecycle(ctx, "/v1/credential-broker/repository-issuances", value)
}

func (authorizer *HTTPLeaseAuthorizer) RecordNotIssued(ctx context.Context, value providerauth.RepositoryCredentialNonIssuance) error {
	if providerauth.ValidateNonIssuance(value) != nil {
		return errors.New("credential broker authorizer: invalid non-issuance")
	}
	return authorizer.postLifecycle(ctx, "/v1/credential-broker/repository-non-issuances", value)
}

func (authorizer *HTTPLeaseAuthorizer) ConfirmCleanup(ctx context.Context, value providerauth.RepositoryCredentialCleanup) error {
	if providerauth.ValidateCleanup(value) != nil {
		return errors.New("credential broker authorizer: invalid cleanup")
	}
	return authorizer.postLifecycle(ctx, "/v1/credential-broker/repository-cleanups", value)
}

func (authorizer *HTTPLeaseAuthorizer) AuthorizeCleanup(ctx context.Context, value providerauth.RepositoryCredentialCleanup) error {
	if providerauth.ValidateCleanup(value) != nil {
		return errors.New("credential broker authorizer: invalid cleanup")
	}
	return authorizer.postLifecycle(ctx, "/v1/credential-broker/repository-cleanup-authorizations", value)
}

func (authorizer *HTTPLeaseAuthorizer) postLifecycle(ctx context.Context, route string, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return errors.New("credential broker authorizer: encode lifecycle request")
	}
	endpoint := *authorizer.baseURL
	endpoint.Path = route
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("credential broker authorizer: create lifecycle request")
	}
	if authorizer.authentication == ControlPlaneAuthenticationDevelopmentBearer {
		token, err := authorizer.tokenSource(ctx)
		if err != nil || len(token) < 32 || len(token) > 4096 || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
			return errors.New("credential broker authorizer: authentication unavailable")
		}
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := authorizer.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("credential broker authorizer: lifecycle request failed")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusConflict {
		return ErrLeaseNotAuthorized
	}
	if response.StatusCode != http.StatusNoContent {
		return errors.New("credential broker authorizer: control plane unavailable")
	}
	return nil
}

var _ LeaseAuthorizer = (*HTTPLeaseAuthorizer)(nil)
