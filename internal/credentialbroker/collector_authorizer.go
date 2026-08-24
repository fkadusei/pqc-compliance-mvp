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
	"github.com/example/pqcscan/internal/providerauth"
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
	authorization discovery.CollectorCredentialAuthorization) (discovery.CollectorCredentialAuthorizationGrant, error) {
	if authorization.SchemaVersion != discovery.CollectorAuthoritySchemaVersion ||
		discovery.ValidateCollectorAuthority(authorization.Authority, authorization.Authority.AuthorizedAt) != nil {
		return discovery.CollectorCredentialAuthorizationGrant{}, ErrLeaseNotAuthorized
	}
	body, err := json.Marshal(authorization)
	if err != nil {
		return discovery.CollectorCredentialAuthorizationGrant{}, ErrLeaseNotAuthorized
	}
	endpoint := *authorizer.lease.baseURL
	endpoint.Path = "/v1/credential-broker/collector-authorizations"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return discovery.CollectorCredentialAuthorizationGrant{}, errors.New("collector credential authorizer: create request")
	}
	if authorizer.lease.authentication == ControlPlaneAuthenticationDevelopmentBearer {
		token, err := authorizer.lease.tokenSource(ctx)
		if err != nil || len(token) < 32 || len(token) > 4096 || strings.TrimSpace(token) != token ||
			strings.ContainsAny(token, " \t\r\n") {
			return discovery.CollectorCredentialAuthorizationGrant{}, errors.New("collector credential authorizer: authentication unavailable")
		}
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := authorizer.lease.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return discovery.CollectorCredentialAuthorizationGrant{}, ctx.Err()
		}
		return discovery.CollectorCredentialAuthorizationGrant{}, errors.New("collector credential authorizer: request failed")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusNotFound {
		return discovery.CollectorCredentialAuthorizationGrant{}, ErrLeaseNotAuthorized
	}
	if response.StatusCode != http.StatusOK {
		return discovery.CollectorCredentialAuthorizationGrant{}, errors.New("collector credential authorizer: control plane unavailable")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return discovery.CollectorCredentialAuthorizationGrant{}, errors.New("collector credential authorizer: invalid response")
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxAuthorizationResponseBytes+1))
	if err != nil || int64(len(encoded)) > maxAuthorizationResponseBytes {
		return discovery.CollectorCredentialAuthorizationGrant{}, errors.New("collector credential authorizer: invalid response")
	}
	var payload discovery.CollectorCredentialAuthorizationGrant
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		providerauth.ValidateAuthorization(payload, authorizer.lease.now().UTC().Add(-time.Second)) != nil {
		return discovery.CollectorCredentialAuthorizationGrant{}, errors.New("collector credential authorizer: invalid response")
	}
	return payload, nil
}

func (authorizer *HTTPCollectorAuthorizer) RecordCollectorIssued(ctx context.Context, value discovery.CollectorCredentialIssuance) error {
	if discovery.ValidateCollectorCredentialIssuance(value, authorizer.lease.now().UTC().Add(-time.Second)) != nil {
		return errors.New("collector credential authorizer: invalid issuance")
	}
	return authorizer.lease.postLifecycle(ctx, "/v1/credential-broker/collector-issuances", value)
}

func (authorizer *HTTPCollectorAuthorizer) RecordCollectorNotIssued(ctx context.Context, value discovery.CollectorCredentialNonIssuance) error {
	if discovery.ValidateCollectorCredentialNonIssuance(value) != nil {
		return errors.New("collector credential authorizer: invalid non-issuance")
	}
	return authorizer.lease.postLifecycle(ctx, "/v1/credential-broker/collector-non-issuances", value)
}

func (authorizer *HTTPCollectorAuthorizer) AuthorizeCollectorCleanup(ctx context.Context, value discovery.CollectorCredentialCleanup) error {
	if discovery.ValidateCollectorCredentialCleanup(value) != nil {
		return errors.New("collector credential authorizer: invalid cleanup")
	}
	return authorizer.lease.postLifecycle(ctx, "/v1/credential-broker/collector-cleanup-authorizations", value)
}

func (authorizer *HTTPCollectorAuthorizer) ConfirmCollectorCleanup(ctx context.Context, value discovery.CollectorCredentialCleanup) error {
	if discovery.ValidateCollectorCredentialCleanup(value) != nil {
		return errors.New("collector credential authorizer: invalid cleanup")
	}
	return authorizer.lease.postLifecycle(ctx, "/v1/credential-broker/collector-cleanups", value)
}

var _ CollectorAuthorizer = (*HTTPCollectorAuthorizer)(nil)
