package credentialbroker

import (
	"bytes"
	"context"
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
	Authorize(context.Context, providerauth.RepositoryCredentialRequest) (time.Time, error)
}

type BrokerHandler struct {
	source     providerauth.RepositoryCredentialSource
	authorizer LeaseAuthorizer
	audit      AuditSink
	now        func() time.Time
	slots      chan struct{}
}

func NewBrokerHandler(source providerauth.RepositoryCredentialSource, authorizer LeaseAuthorizer, audit AuditSink, now func() time.Time, maximumConcurrent int) (*BrokerHandler, error) {
	if source == nil || authorizer == nil || audit == nil || now == nil || maximumConcurrent < 1 || maximumConcurrent > 32 {
		return nil, errors.New("credential broker server: source, lease authorizer, audit, clock, and bounded concurrency are required")
	}
	return &BrokerHandler{source: source, authorizer: authorizer, audit: audit, now: now, slots: make(chan struct{}, maximumConcurrent)}, nil
}

func (handler *BrokerHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	if request.Method != http.MethodPost || request.URL.Path != "/v1/repository-credentials" || request.URL.RawQuery != "" {
		writeBrokerError(writer, http.StatusNotFound, "not_found")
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
	now := handler.now().UTC()
	authorizedUntil, err := handler.authorizer.Authorize(request.Context(), scope)
	if err != nil || authorizedUntil.IsZero() || !authorizedUntil.After(now.Add(30*time.Second)) || authorizedUntil.After(now.Add(65*time.Minute)) {
		writeBrokerError(writer, http.StatusForbidden, "not_authorized")
		return
	}
	credential, err := handler.source.Credential(request.Context(), scope)
	if err != nil {
		if errors.Is(err, ErrRepositoryNotGoverned) {
			writeBrokerError(writer, http.StatusForbidden, "not_authorized")
			return
		}
		writeBrokerError(writer, http.StatusBadGateway, "issuer_unavailable")
		return
	}
	if credential.ExpiresAt.After(authorizedUntil) {
		credential.ExpiresAt = authorizedUntil
	}
	if err := providerauth.ValidateCredential(credential, now); err != nil {
		writeBrokerError(writer, http.StatusBadGateway, "issuer_unavailable")
		return
	}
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

func writeBrokerError(writer http.ResponseWriter, status int, code string) {
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(struct {
		Error string `json:"error"`
	}{Error: code})
}

var _ http.Handler = (*BrokerHandler)(nil)
