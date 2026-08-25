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

	"github.com/example/pqcscan/internal/providerauth"
)

const maxBrokerRequestBytes int64 = 16 << 10

type AuditEvent struct {
	Code           string    `json:"event"`
	Provider       string    `json:"provider"`
	IntegrationID  string    `json:"integration_id"`
	RepositoryID   string    `json:"repository_id"`
	OrganizationID string    `json:"organization_id"`
	RunnerID       string    `json:"runner_id"`
	JobID          string    `json:"job_id"`
	LeaseID        string    `json:"lease_id"`
	LeaseAttempt   uint64    `json:"lease_attempt"`
	CommitSHA      string    `json:"commit_sha"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type AuditSink interface {
	Record(context.Context, AuditEvent) error
}

var ErrLeaseNotAuthorized = errors.New("credential broker: lease authority is not active")

type LeaseAuthorizer interface {
	Authorize(context.Context, providerauth.RepositoryCredentialRequest) (providerauth.RepositoryCredentialAuthorization, error)
	RecordIssued(context.Context, providerauth.RepositoryCredentialIssuance) error
	RecordNotIssued(context.Context, providerauth.RepositoryCredentialNonIssuance) error
	AuthorizeCleanup(context.Context, providerauth.RepositoryCredentialCleanup) error
	ConfirmCleanup(context.Context, providerauth.RepositoryCredentialCleanup) error
}

type RepositoryCredentialRevoker interface {
	RevokeCredential(context.Context, string) error
}

// WorkerPeerAuthenticator derives the organization and runner identity from
// verified transport state. Request content is never peer identity authority.
type WorkerPeerAuthenticator interface {
	AuthenticateWorker(context.Context, *tls.ConnectionState) (organizationID, runnerID string, err error)
}

type BrokerHandler struct {
	source     providerauth.RepositoryCredentialSource
	revoker    RepositoryCredentialRevoker
	authorizer LeaseAuthorizer
	audit      AuditSink
	peer       WorkerPeerAuthenticator
	now        func() time.Time
	slots      chan struct{}
}

func NewBrokerHandler(source providerauth.RepositoryCredentialSource, authorizer LeaseAuthorizer, audit AuditSink, now func() time.Time, maximumConcurrent int) (*BrokerHandler, error) {
	return newBrokerHandler(source, authorizer, audit, nil, now, maximumConcurrent)
}

// NewAuthenticatedBrokerHandler requires a verified worker mTLS identity at
// the HTTP boundary. Same-host Unix deployments continue to authenticate at
// the kernel listener and use NewBrokerHandler.
func NewAuthenticatedBrokerHandler(source providerauth.RepositoryCredentialSource, authorizer LeaseAuthorizer,
	audit AuditSink, peer WorkerPeerAuthenticator, now func() time.Time, maximumConcurrent int) (*BrokerHandler, error) {
	if peer == nil {
		return nil, errors.New("credential broker server: worker peer authenticator is required")
	}
	return newBrokerHandler(source, authorizer, audit, peer, now, maximumConcurrent)
}

func newBrokerHandler(source providerauth.RepositoryCredentialSource, authorizer LeaseAuthorizer, audit AuditSink,
	peer WorkerPeerAuthenticator, now func() time.Time, maximumConcurrent int) (*BrokerHandler, error) {
	revoker, supportsRevocation := source.(RepositoryCredentialRevoker)
	if source == nil || !supportsRevocation || revoker == nil || authorizer == nil || audit == nil || now == nil || maximumConcurrent < 1 || maximumConcurrent > 32 {
		return nil, errors.New("credential broker server: source, lease authorizer, audit, clock, and bounded concurrency are required")
	}
	return &BrokerHandler{source: source, revoker: revoker, authorizer: authorizer, audit: audit, peer: peer,
		now: now, slots: make(chan struct{}, maximumConcurrent)}, nil
}

func (handler *BrokerHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	if request.Method != http.MethodPost || request.URL.RawQuery != "" ||
		(request.URL.Path != "/v1/repository-credentials" && request.URL.Path != "/v1/repository-credential-cleanups") {
		writeBrokerError(writer, http.StatusNotFound, "not_found")
		return
	}
	var peerOrganizationID, peerRunnerID string
	if handler.peer != nil {
		var err error
		peerOrganizationID, peerRunnerID, err = handler.peer.AuthenticateWorker(request.Context(), request.TLS)
		if err != nil || peerOrganizationID == "" || peerRunnerID == "" {
			writeBrokerError(writer, http.StatusUnauthorized, "unauthenticated")
			return
		}
	}
	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		writeBrokerError(writer, http.StatusServiceUnavailable, "busy")
		return
	}
	if request.URL.Path == "/v1/repository-credential-cleanups" {
		handler.confirmCleanup(writer, request)
		return
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeBrokerError(writer, http.StatusUnsupportedMediaType, "invalid_request")
		return
	}
	encoded, err := io.ReadAll(io.LimitReader(request.Body, maxBrokerRequestBytes+1))
	if err != nil || int64(len(encoded)) > maxBrokerRequestBytes {
		writeBrokerError(writer, http.StatusRequestEntityTooLarge, "invalid_request")
		return
	}
	var scope providerauth.RepositoryCredentialRequest
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&scope); err != nil {
		writeBrokerError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || providerauth.ValidateRequest(scope) != nil {
		writeBrokerError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	if handler.peer != nil && (scope.Authority.OrganizationID != peerOrganizationID || scope.Authority.RunnerID != peerRunnerID) {
		writeBrokerError(writer, http.StatusForbidden, "not_authorized")
		return
	}
	now := handler.now().UTC()
	authorization, err := handler.authorizer.Authorize(request.Context(), scope)
	if err != nil || providerauth.ValidateAuthorization(authorization, now) != nil || !authorization.AuthorizedUntil.After(now.Add(30*time.Second)) {
		writeBrokerError(writer, http.StatusForbidden, "not_authorized")
		return
	}
	credential, err := handler.source.Credential(request.Context(), scope)
	if err != nil {
		_, returnedTokenErr := providerauth.CredentialFingerprint(credential.AccessToken)
		if errors.Is(err, ErrRepositoryNotGoverned) && returnedTokenErr != nil {
			_ = handler.authorizer.RecordNotIssued(context.WithoutCancel(request.Context()), providerauth.RepositoryCredentialNonIssuance{
				SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: authorization.CredentialID,
			})
			writeBrokerError(writer, http.StatusForbidden, "not_authorized")
			return
		}
		handler.recordReturnedCredentialUncertainty(request.Context(), authorization, credential)
		writeBrokerError(writer, http.StatusBadGateway, "issuer_unavailable")
		return
	}
	if err := providerauth.ValidateCredential(credential, now); err != nil {
		handler.recordReturnedCredentialUncertainty(request.Context(), authorization, credential)
		writeBrokerError(writer, http.StatusBadGateway, "issuer_unavailable")
		return
	}
	fingerprint, err := providerauth.CredentialFingerprint(credential.AccessToken)
	if err != nil || handler.authorizer.RecordIssued(context.WithoutCancel(request.Context()), providerauth.RepositoryCredentialIssuance{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: authorization.CredentialID,
		TokenFingerprint: fingerprint, ProviderExpiresAt: credential.ExpiresAt,
	}) != nil {
		writeBrokerError(writer, http.StatusServiceUnavailable, "lifecycle_unavailable")
		return
	}
	if credential.ExpiresAt.After(authorization.AuthorizedUntil) {
		credential.ExpiresAt = authorization.AuthorizedUntil
	}
	credential.CredentialID = authorization.CredentialID
	authority := scope.Authority
	if err := handler.audit.Record(request.Context(), AuditEvent{Code: "repository_credential_issued", Provider: scope.Provider,
		IntegrationID: scope.IntegrationID, RepositoryID: scope.RepositoryID, OrganizationID: authority.OrganizationID,
		RunnerID: authority.RunnerID, JobID: authority.JobID, LeaseID: authority.LeaseID, LeaseAttempt: authority.LeaseAttempt,
		CommitSHA: authority.CommitSHA, IssuedAt: now, ExpiresAt: credential.ExpiresAt}); err != nil {
		writeBrokerError(writer, http.StatusServiceUnavailable, "audit_unavailable")
		return
	}
	writer.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(writer).Encode(credential)
}

func (handler *BrokerHandler) recordReturnedCredentialUncertainty(parent context.Context, authorization providerauth.RepositoryCredentialAuthorization,
	credential providerauth.ShortLivedCredential) {
	ctx := context.WithoutCancel(parent)
	if fingerprint, err := providerauth.CredentialFingerprint(credential.AccessToken); err == nil {
		_ = handler.authorizer.RecordIssued(ctx, providerauth.RepositoryCredentialIssuance{
			SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: authorization.CredentialID,
			TokenFingerprint: fingerprint, ProviderExpiresAt: authorization.QuarantineUntil,
		})
	}
}

func (handler *BrokerHandler) confirmCleanup(writer http.ResponseWriter, request *http.Request) {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeBrokerError(writer, http.StatusUnsupportedMediaType, "invalid_request")
		return
	}
	encoded, err := io.ReadAll(io.LimitReader(request.Body, maxBrokerRequestBytes+1))
	if err != nil || int64(len(encoded)) > maxBrokerRequestBytes {
		writeBrokerError(writer, http.StatusRequestEntityTooLarge, "invalid_request")
		return
	}
	var cleanupRequest providerauth.RepositoryCredentialCleanupRequest
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cleanupRequest); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		providerauth.ValidateCleanupRequest(cleanupRequest) != nil {
		writeBrokerError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	fingerprint, err := providerauth.CredentialFingerprint(cleanupRequest.AccessToken)
	cleanup := providerauth.RepositoryCredentialCleanup{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: cleanupRequest.CredentialID, TokenFingerprint: fingerprint}
	if err != nil || handler.authorizer.AuthorizeCleanup(request.Context(), cleanup) != nil {
		writeBrokerError(writer, http.StatusForbidden, "not_authorized")
		return
	}
	if err := handler.revoker.RevokeCredential(request.Context(), cleanupRequest.AccessToken); err != nil {
		writeBrokerError(writer, http.StatusBadGateway, "cleanup_unavailable")
		return
	}
	cleanupRequest.AccessToken = ""
	if handler.authorizer.ConfirmCleanup(context.WithoutCancel(request.Context()), cleanup) != nil {
		writeBrokerError(writer, http.StatusServiceUnavailable, "lifecycle_unavailable")
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func writeBrokerError(writer http.ResponseWriter, status int, code string) {
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(struct {
		Error string `json:"error"`
	}{Error: code})
}

var _ http.Handler = (*BrokerHandler)(nil)
