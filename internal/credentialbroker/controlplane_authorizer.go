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
	return &HTTPLeaseAuthorizer{baseURL: baseURL, client: &clientCopy, authentication: authentication, tokenSource: config.TokenSource}, nil
}

func (authorizer *HTTPLeaseAuthorizer) Authorize(ctx context.Context, scope providerauth.RepositoryCredentialRequest) (time.Time, error) {
	if providerauth.ValidateRequest(scope) != nil {
		return time.Time{}, ErrLeaseNotAuthorized
	}
	body, err := json.Marshal(scope)
	if err != nil {
		return time.Time{}, errors.New("credential broker authorizer: encode request")
	}
	endpoint := *authorizer.baseURL
	endpoint.Path = "/v1/credential-broker/repository-authorizations"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return time.Time{}, errors.New("credential broker authorizer: create request")
	}
	if authorizer.authentication == ControlPlaneAuthenticationDevelopmentBearer {
		token, err := authorizer.tokenSource(ctx)
		if err != nil || len(token) < 32 || len(token) > 4096 || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
			return time.Time{}, errors.New("credential broker authorizer: authentication unavailable")
		}
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := authorizer.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		return time.Time{}, errors.New("credential broker authorizer: request failed")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusNotFound {
		return time.Time{}, ErrLeaseNotAuthorized
	}
	if response.StatusCode != http.StatusOK {
		return time.Time{}, errors.New("credential broker authorizer: control plane unavailable")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return time.Time{}, errors.New("credential broker authorizer: invalid response")
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxAuthorizationResponseBytes+1))
	if err != nil || int64(len(encoded)) > maxAuthorizationResponseBytes {
		return time.Time{}, errors.New("credential broker authorizer: invalid response")
	}
	var payload struct {
		AuthorizedUntil time.Time `json:"authorized_until"`
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return time.Time{}, errors.New("credential broker authorizer: invalid response")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return time.Time{}, errors.New("credential broker authorizer: invalid response")
	}
	_, offset := payload.AuthorizedUntil.Zone()
	if payload.AuthorizedUntil.IsZero() || offset != 0 {
		return time.Time{}, errors.New("credential broker authorizer: invalid response")
	}
	return payload.AuthorizedUntil.UTC(), nil
}

var _ LeaseAuthorizer = (*HTTPLeaseAuthorizer)(nil)
