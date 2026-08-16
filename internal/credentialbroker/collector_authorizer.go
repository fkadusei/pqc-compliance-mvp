package credentialbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

type HTTPCollectorAuthorizer struct{ lease *HTTPLeaseAuthorizer }

func NewHTTPCollectorAuthorizer(config HTTPLeaseAuthorizerConfig) (*HTTPCollectorAuthorizer, error) {
	lease, err := NewHTTPLeaseAuthorizer(config)
	if err != nil {
		return nil, err
	}
	return &HTTPCollectorAuthorizer{lease: lease}, nil
}

func (authorizer *HTTPCollectorAuthorizer) AuthorizeCollector(ctx context.Context,
	authorization discovery.CollectorCredentialAuthorization) (time.Time, error) {
	if authorization.SchemaVersion != discovery.CollectorAuthoritySchemaVersion ||
		discovery.ValidateCollectorAuthority(authorization.Authority, authorization.Authority.AuthorizedAt) != nil {
		return time.Time{}, ErrLeaseNotAuthorized
	}
	body, err := json.Marshal(authorization)
	if err != nil {
		return time.Time{}, ErrLeaseNotAuthorized
	}
	endpoint := *authorizer.lease.baseURL
	endpoint.Path = "/v1/credential-broker/collector-authorizations"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return time.Time{}, errors.New("collector credential authorizer: create request")
	}
	if authorizer.lease.authentication == ControlPlaneAuthenticationDevelopmentBearer {
		token, err := authorizer.lease.tokenSource(ctx)
		if err != nil || len(token) < 32 || len(token) > 4096 || strings.TrimSpace(token) != token ||
			strings.ContainsAny(token, " \t\r\n") {
			return time.Time{}, errors.New("collector credential authorizer: authentication unavailable")
		}
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := authorizer.lease.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		return time.Time{}, errors.New("collector credential authorizer: request failed")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusNotFound {
		return time.Time{}, ErrLeaseNotAuthorized
	}
	if response.StatusCode != http.StatusOK {
		return time.Time{}, errors.New("collector credential authorizer: control plane unavailable")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return time.Time{}, errors.New("collector credential authorizer: invalid response")
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxAuthorizationResponseBytes+1))
	if err != nil || int64(len(encoded)) > maxAuthorizationResponseBytes {
		return time.Time{}, errors.New("collector credential authorizer: invalid response")
	}
	var payload struct {
		AuthorizedUntil time.Time `json:"authorized_until"`
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		payload.AuthorizedUntil.IsZero() {
		return time.Time{}, errors.New("collector credential authorizer: invalid response")
	}
	return payload.AuthorizedUntil.UTC(), nil
}

var _ CollectorAuthorizer = (*HTTPCollectorAuthorizer)(nil)
