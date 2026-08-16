package credentialbroker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/providerauth"
)

type CollectorAuthorizer interface {
	AuthorizeCollector(context.Context, discovery.CollectorCredentialAuthorization) (time.Time, error)
}

type CollectorCredentialIssuer interface {
	Credential(context.Context, discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error)
}

type CollectorAuditEvent struct {
	Code           string    `json:"event"`
	OrganizationID string    `json:"organization_id"`
	CollectorID    string    `json:"collector_id"`
	RunID          string    `json:"run_id"`
	IntegrationID  string    `json:"integration_id"`
	RepositoryID   string    `json:"repository_id"`
	Ref            string    `json:"ref"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type CollectorAuditSink interface {
	RecordCollector(context.Context, CollectorAuditEvent) error
}

// CollectorPeerAuthenticator derives one organization and collector identity
// from the verified transport. Request content is never identity authority.
type CollectorPeerAuthenticator interface {
	AuthenticateCollector(context.Context, *tls.ConnectionState) (organizationID, collectorID string, err error)
}

type CollectorBrokerHandler struct {
	issuer     CollectorCredentialIssuer
	authorizer CollectorAuthorizer
	audit      CollectorAuditSink
	peer       CollectorPeerAuthenticator
	now        func() time.Time
	slots      chan struct{}
}

func NewCollectorBrokerHandler(issuer CollectorCredentialIssuer, authorizer CollectorAuthorizer,
	audit CollectorAuditSink, peer CollectorPeerAuthenticator, now func() time.Time, maximumConcurrent int) (*CollectorBrokerHandler, error) {
	if issuer == nil || authorizer == nil || audit == nil || peer == nil || now == nil || maximumConcurrent < 1 || maximumConcurrent > 32 {
		return nil, errors.New("collector credential broker: issuer, authorizer, audit, peer identity, clock, and bounded concurrency are required")
	}
	return &CollectorBrokerHandler{issuer: issuer, authorizer: authorizer, audit: audit, peer: peer, now: now,
		slots: make(chan struct{}, maximumConcurrent)}, nil
}

func (handler *CollectorBrokerHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	if request.Method != http.MethodPost || request.URL.Path != "/v1/collector-repository-credentials" || request.URL.RawQuery != "" {
		writeBrokerError(writer, http.StatusNotFound, "not_found")
		return
	}
	organizationID, collectorID, err := handler.peer.AuthenticateCollector(request.Context(), request.TLS)
	if err != nil || organizationID == "" || collectorID == "" {
		writeBrokerError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		writeBrokerError(writer, http.StatusServiceUnavailable, "busy")
		return
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeBrokerError(writer, http.StatusUnsupportedMediaType, "invalid_request")
		return
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, maxBrokerRequestBytes+1))
	if err != nil || int64(len(body)) > maxBrokerRequestBytes {
		writeBrokerError(writer, http.StatusRequestEntityTooLarge, "invalid_request")
		return
	}
	var authorization discovery.CollectorCredentialAuthorization
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&authorization); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		authorization.SchemaVersion != discovery.CollectorAuthoritySchemaVersion {
		writeBrokerError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	now := handler.now().UTC()
	if discovery.ValidateCollectorAuthority(authorization.Authority, now) != nil {
		writeBrokerError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	if authorization.Authority.OrganizationID != organizationID || authorization.Authority.CollectorID != collectorID {
		writeBrokerError(writer, http.StatusForbidden, "not_authorized")
		return
	}
	authorizedUntil, err := handler.authorizer.AuthorizeCollector(request.Context(), authorization)
	if err != nil || authorizedUntil.IsZero() || !authorizedUntil.After(now) || authorizedUntil.After(authorization.Authority.ExpiresAt) {
		writeBrokerError(writer, http.StatusForbidden, "not_authorized")
		return
	}
	credential, err := handler.issuer.Credential(request.Context(), authorization.Authority)
	if err != nil {
		writeBrokerError(writer, http.StatusBadGateway, "issuer_unavailable")
		return
	}
	if credential.ExpiresAt.After(authorizedUntil) {
		credential.ExpiresAt = authorizedUntil
	}
	if providerauth.ValidateCredential(credential, now) != nil {
		writeBrokerError(writer, http.StatusBadGateway, "issuer_unavailable")
		return
	}
	authority := authorization.Authority
	if err := handler.audit.RecordCollector(request.Context(), CollectorAuditEvent{Code: "collector_repository_credential_issued",
		OrganizationID: authority.OrganizationID, CollectorID: authority.CollectorID, RunID: authority.RunID,
		IntegrationID: authority.IntegrationID, RepositoryID: authority.RepositoryID, Ref: authority.Ref,
		IssuedAt: now, ExpiresAt: credential.ExpiresAt}); err != nil {
		writeBrokerError(writer, http.StatusServiceUnavailable, "audit_unavailable")
		return
	}
	writer.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(writer).Encode(credential)
}

var _ http.Handler = (*CollectorBrokerHandler)(nil)
