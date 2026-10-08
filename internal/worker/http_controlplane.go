package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/execution"
)

const defaultHTTPResponseBytes int64 = 4 << 20

const (
	HTTPAuthenticationDevelopmentBearer = "development_bearer"
	HTTPAuthenticationMTLS              = "mtls"
)

type TokenSource func(context.Context) (string, error)

type HTTPControlPlaneConfig struct {
	BaseURL                string
	Client                 *http.Client
	Authentication         string
	TokenSource            TokenSource
	AllowPlaintextLoopback bool
	MaxResponseBytes       int64
}

type HTTPControlPlane struct {
	baseURL          *url.URL
	client           *http.Client
	authentication   string
	tokenSource      TokenSource
	maxResponseBytes int64
}

func NewHTTPControlPlane(config HTTPControlPlaneConfig) (*HTTPControlPlane, error) {
	baseURL, err := url.Parse(strings.TrimSpace(config.BaseURL))
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" || baseURL.User != nil || baseURL.RawQuery != "" || baseURL.Fragment != "" || (baseURL.Path != "" && baseURL.Path != "/") {
		return nil, errors.New("worker HTTP client: base URL must be an origin without credentials, query, fragment, or path")
	}
	if baseURL.Scheme != "https" {
		host := baseURL.Hostname()
		ip := net.ParseIP(host)
		loopback := strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
		if baseURL.Scheme != "http" || !config.AllowPlaintextLoopback || !loopback {
			return nil, errors.New("worker HTTP client: HTTPS is required except for explicitly allowed loopback development")
		}
	}
	if config.Client == nil || config.Client.Timeout <= 0 || config.Client.Timeout > 2*time.Minute {
		return nil, errors.New("worker HTTP client: a client timeout greater than zero and at most two minutes is required")
	}
	authentication := config.Authentication
	if authentication == "" {
		authentication = HTTPAuthenticationDevelopmentBearer
	}
	if authentication == HTTPAuthenticationDevelopmentBearer && config.TokenSource == nil {
		return nil, errors.New("worker HTTP client: development bearer authentication requires a token source")
	}
	if authentication == HTTPAuthenticationMTLS && (config.TokenSource != nil || baseURL.Scheme != "https" || config.AllowPlaintextLoopback) {
		return nil, errors.New("worker HTTP client: mTLS requires HTTPS and must not configure bearer or plaintext authority")
	}
	if authentication != HTTPAuthenticationDevelopmentBearer && authentication != HTTPAuthenticationMTLS {
		return nil, errors.New("worker HTTP client: authentication must be development_bearer or mtls")
	}
	maxBytes := config.MaxResponseBytes
	if maxBytes == 0 {
		maxBytes = defaultHTTPResponseBytes
	}
	if maxBytes < 1024 || maxBytes > 16<<20 {
		return nil, errors.New("worker HTTP client: response limit must be between 1 KiB and 16 MiB")
	}
	clientCopy := *config.Client
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	baseURL.Path = ""
	return &HTTPControlPlane{baseURL: baseURL, client: &clientCopy, authentication: authentication,
		tokenSource: config.TokenSource, maxResponseBytes: maxBytes}, nil
}

func (control *HTTPControlPlane) Lease(ctx context.Context, request LeaseRequest) (*LeaseGrant, error) {
	if request.TTL%time.Second != 0 {
		return nil, errors.New("worker HTTP client: lease TTL must be whole seconds")
	}
	body := struct {
		RunnerVersion                  string                      `json:"runner_version"`
		ExecutionMode                  execution.ExecutionMode     `json:"execution_mode"`
		SignatureProfile               string                      `json:"signature_profile"`
		Signers                        []execution.SignatureKeyRef `json:"signers"`
		TTLSeconds                     int64                       `json:"ttl_seconds"`
		PolicyResultSchemaVersion      string                      `json:"policy_result_schema_version,omitempty"`
		NPMReconciliationSchemaVersion string                      `json:"npm_reconciliation_schema_version,omitempty"`
		SourceContextSchemaVersion     string                      `json:"source_context_schema_version,omitempty"`
	}{request.RunnerVersion, request.ExecutionMode, request.SignatureProfile, request.Signers[:], int64(request.TTL / time.Second), request.PolicyResultSchemaVersion, request.NPMReconciliationSchemaVersion, request.SourceContextSchemaVersion}
	response, err := control.post(ctx, "/v1/runner/leases", body)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("worker HTTP client: lease returned HTTP %d", response.StatusCode)
	}
	var payload struct {
		Job              execution.ScanJob `json:"job"`
		AcquisitionGrant string            `json:"acquisition_grant"`
		Lease            struct {
			ID                      string                             `json:"id"`
			Attempt                 uint64                             `json:"attempt"`
			JobID                   string                             `json:"job_id"`
			OrganizationID          string                             `json:"organization_id"`
			RunnerID                string                             `json:"runner_id"`
			SignatureProfile        string                             `json:"signature_profile"`
			Signers                 []execution.SignatureKeyRef        `json:"signers"`
			SourceContextCapability *execution.SourceContextCapability `json:"source_context_capability,omitempty"`
			AcquiredAt              time.Time                          `json:"acquired_at"`
			ExpiresAt               time.Time                          `json:"expires_at"`
		} `json:"lease"`
	}
	if err := control.decode(response, &payload); err != nil {
		return nil, fmt.Errorf("worker HTTP client: decode lease: %w", err)
	}
	if err := execution.ValidateJob(payload.Job); err != nil {
		return nil, fmt.Errorf("worker HTTP client: invalid leased job: %w", err)
	}
	if err := execution.ValidateHybridSignatureKeyRefs(payload.Lease.SignatureProfile, payload.Lease.Signers); err != nil {
		return nil, fmt.Errorf("worker HTTP client: invalid lease signer profile: %w", err)
	}
	signers := [2]execution.SignatureKeyRef{payload.Lease.Signers[0], payload.Lease.Signers[1]}
	return &LeaseGrant{Job: payload.Job, AcquisitionGrant: payload.AcquisitionGrant, Lease: execution.ResultLease{
		ID: payload.Lease.ID, Attempt: payload.Lease.Attempt, JobID: payload.Lease.JobID,
		OrganizationID: payload.Lease.OrganizationID, RunnerID: payload.Lease.RunnerID,
		SignatureProfile: payload.Lease.SignatureProfile, Signers: signers,
		SourceContextCapability: payload.Lease.SourceContextCapability,
		AcquiredAt:              payload.Lease.AcquiredAt.UTC(), ExpiresAt: payload.Lease.ExpiresAt.UTC(), Active: true,
	}}, nil
}

func (control *HTTPControlPlane) Heartbeat(ctx context.Context, request HeartbeatRequest) (execution.LeaseHeartbeat, error) {
	if request.TTL%time.Second != 0 {
		return execution.LeaseHeartbeat{}, errors.New("worker HTTP client: heartbeat TTL must be whole seconds")
	}
	body := struct {
		JobID        string `json:"job_id"`
		LeaseAttempt uint64 `json:"lease_attempt"`
		TTLSeconds   int64  `json:"ttl_seconds"`
	}{request.JobID, request.LeaseAttempt, int64(request.TTL / time.Second)}
	response, err := control.post(ctx, "/v1/runner/leases/"+url.PathEscape(request.LeaseID)+"/heartbeat", body)
	if err != nil {
		return execution.LeaseHeartbeat{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return execution.LeaseHeartbeat{}, fmt.Errorf("worker HTTP client: heartbeat returned HTTP %d", response.StatusCode)
	}
	var heartbeat execution.LeaseHeartbeat
	if err := control.decode(response, &heartbeat); err != nil {
		return execution.LeaseHeartbeat{}, fmt.Errorf("worker HTTP client: decode heartbeat: %w", err)
	}
	heartbeat.ExpiresAt = heartbeat.ExpiresAt.UTC()
	return heartbeat, nil
}

func (control *HTTPControlPlane) ReportFailure(ctx context.Context, report execution.JobFailureReport) (execution.JobFailureDecision, error) {
	if err := execution.ValidateJobFailureReport(report); err != nil {
		return execution.JobFailureDecision{}, fmt.Errorf("worker HTTP client: invalid failure report: %w", err)
	}
	response, err := control.post(ctx, "/v1/runner/failures", report)
	if err != nil {
		return execution.JobFailureDecision{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return execution.JobFailureDecision{}, fmt.Errorf("worker HTTP client: failure report returned HTTP %d", response.StatusCode)
	}
	var decision execution.JobFailureDecision
	if err := control.decode(response, &decision); err != nil {
		return execution.JobFailureDecision{}, fmt.Errorf("worker HTTP client: decode failure decision: %w", err)
	}
	decision.RecordedAt = decision.RecordedAt.UTC()
	return decision, nil
}

func (control *HTTPControlPlane) Submit(ctx context.Context, submission execution.HybridResultSubmission) (execution.AcceptanceDecision, error) {
	response, err := control.post(ctx, "/v1/runner/results/hybrid", submission)
	if err != nil {
		return execution.AcceptanceDecision{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return execution.AcceptanceDecision{}, fmt.Errorf("worker HTTP client: result upload returned HTTP %d", response.StatusCode)
	}
	var payload struct {
		Status  execution.AcceptanceStatus `json:"status"`
		Receipt struct {
			JobID            string                      `json:"job_id"`
			OrganizationID   string                      `json:"organization_id"`
			RunnerID         string                      `json:"runner_id"`
			LeaseID          string                      `json:"lease_id"`
			LeaseAttempt     uint64                      `json:"lease_attempt"`
			IdempotencyKey   string                      `json:"idempotency_key"`
			SubmissionDigest string                      `json:"submission_digest"`
			EnvelopeDigest   string                      `json:"envelope_digest"`
			Outcome          execution.ResultOutcome     `json:"outcome"`
			SignatureProfile string                      `json:"signature_profile"`
			Signers          []execution.SignatureKeyRef `json:"signers"`
			AcceptedAt       time.Time                   `json:"accepted_at"`
		} `json:"receipt"`
	}
	if err := control.decode(response, &payload); err != nil {
		return execution.AcceptanceDecision{}, fmt.Errorf("worker HTTP client: decode acceptance: %w", err)
	}
	if err := execution.ValidateHybridSignatureKeyRefs(payload.Receipt.SignatureProfile, payload.Receipt.Signers); err != nil {
		return execution.AcceptanceDecision{}, fmt.Errorf("worker HTTP client: invalid receipt signer profile: %w", err)
	}
	return execution.AcceptanceDecision{Status: payload.Status, Receipt: execution.ResultReceipt{
		JobID: payload.Receipt.JobID, OrganizationID: payload.Receipt.OrganizationID, RunnerID: payload.Receipt.RunnerID,
		LeaseID: payload.Receipt.LeaseID, LeaseAttempt: payload.Receipt.LeaseAttempt, IdempotencyKey: payload.Receipt.IdempotencyKey,
		SubmissionDigest: payload.Receipt.SubmissionDigest, EnvelopeDigest: payload.Receipt.EnvelopeDigest,
		Outcome: payload.Receipt.Outcome, SignatureProfile: payload.Receipt.SignatureProfile,
		Signers: [2]execution.SignatureKeyRef{payload.Receipt.Signers[0], payload.Receipt.Signers[1]}, AcceptedAt: payload.Receipt.AcceptedAt.UTC(),
	}}, nil
}

func (control *HTTPControlPlane) post(ctx context.Context, path string, value any) (*http.Response, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("worker HTTP client: encode request: %w", err)
	}
	endpoint := *control.baseURL
	endpoint.Path = path
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("worker HTTP client: create request: %w", err)
	}
	if control.authentication == HTTPAuthenticationDevelopmentBearer {
		token, err := control.tokenSource(ctx)
		if err != nil {
			return nil, fmt.Errorf("worker HTTP client: load authentication token: %w", err)
		}
		if len(token) < 32 || len(token) > 4096 || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
			return nil, errors.New("worker HTTP client: token source returned an invalid token")
		}
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := control.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("worker HTTP client: request failed: %w", err)
	}
	return response, nil
}

func (control *HTTPControlPlane) decode(response *http.Response, target any) error {
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errors.New("response Content-Type must be application/json")
	}
	limited := io.LimitReader(response.Body, control.maxResponseBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return err
	}
	if int64(len(body)) > control.maxResponseBytes {
		return errors.New("response exceeds configured limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("response must contain exactly one JSON value")
	}
	return nil
}
