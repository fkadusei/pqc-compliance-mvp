package worker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/execution"
)

func TestHTTPControlPlaneLeaseAndSubmit(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	if _, err := fixture.runner.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	submission := fixture.control.submissions[0]
	signed := fixture.control.submissions[0]
	signers := execution.HybridSignatureKeyRefs(submission.Signatures[0].KeyID, submission.Signatures[1].KeyID)
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		if request.Header.Get("Authorization") != "Bearer "+strings.Repeat("t", 40) || request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("missing authenticated JSON headers: %+v", request.Header)
		}
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/v1/runner/leases":
			var body struct {
				SignatureProfile string                      `json:"signature_profile"`
				Signers          []execution.SignatureKeyRef `json:"signers"`
			}
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if body.SignatureProfile != execution.HybridSignatureProfile || len(body.Signers) != 2 {
				t.Errorf("lease request did not carry signer profile: %+v", body)
			}
			_ = json.NewEncoder(writer).Encode(map[string]any{"job": fixture.job, "lease": map[string]any{
				"id": signed.LeaseID, "attempt": signed.LeaseAttempt, "job_id": fixture.job.JobID,
				"organization_id": fixture.job.OrganizationID, "runner_id": "runner-001",
				"signature_profile": execution.HybridSignatureProfile, "signers": signers,
				"acquired_at": fixture.job.RequestedAt.Add(time.Minute), "expires_at": fixture.job.RequestedAt.Add(6 * time.Minute),
			}})
		case "/v1/runner/results/hybrid":
			var received execution.HybridResultSubmission
			if err := json.NewDecoder(request.Body).Decode(&received); err != nil {
				t.Error(err)
			}
			if received.IdempotencyKey != submission.IdempotencyKey || len(received.Signatures) != 2 {
				t.Errorf("wrong hybrid submission: %+v", received)
			}
			_ = json.NewEncoder(writer).Encode(map[string]any{"status": execution.AcceptanceNew, "receipt": map[string]any{
				"job_id": submission.Envelope.JobID, "organization_id": submission.Envelope.OrganizationID,
				"runner_id": submission.Envelope.Runner.ID, "lease_id": submission.LeaseID, "lease_attempt": submission.LeaseAttempt,
				"idempotency_key": submission.IdempotencyKey, "submission_digest": workerDigest, "envelope_digest": workerDigest,
				"outcome": submission.Envelope.Outcome, "signature_profile": execution.HybridSignatureProfile,
				"signers": signers, "accepted_at": fixture.control.now,
			}})
		case "/v1/runner/leases/lease-001/heartbeat":
			var body struct {
				JobID   string `json:"job_id"`
				Attempt uint64 `json:"lease_attempt"`
				TTL     int64  `json:"ttl_seconds"`
			}
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if body.JobID != fixture.job.JobID || body.Attempt != 1 || body.TTL != 300 {
				t.Errorf("wrong heartbeat body: %+v", body)
			}
			_ = json.NewEncoder(writer).Encode(execution.LeaseHeartbeat{JobID: body.JobID, LeaseID: "lease-001",
				LeaseAttempt: body.Attempt, ExpiresAt: fixture.job.RequestedAt.Add(7 * time.Minute), Active: true, JobState: execution.JobRunning})
		case "/v1/runner/failures":
			var report execution.JobFailureReport
			if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
				t.Error(err)
			}
			_ = json.NewEncoder(writer).Encode(execution.JobFailureDecision{ReportID: report.ReportID, JobID: report.JobID,
				Disposition: execution.FailureRetryQueued, JobState: execution.JobQueued, Attempt: report.LeaseAttempt, RecordedAt: fixture.control.now})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	client, err := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: server.URL, Client: &http.Client{Timeout: time.Second},
		TokenSource: func(context.Context) (string, error) { return strings.Repeat("t", 40), nil }, AllowPlaintextLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := client.Lease(t.Context(), LeaseRequest{RunnerVersion: "0.24.0", ExecutionMode: execution.ExecutionManaged,
		SignatureProfile: execution.HybridSignatureProfile, Signers: signers, TTL: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if grant.Job.JobID != fixture.job.JobID || grant.Lease.Signers != signers || !grant.Lease.Active {
		t.Fatalf("unexpected HTTP lease: %+v", grant)
	}
	heartbeat, err := client.Heartbeat(t.Context(), HeartbeatRequest{JobID: fixture.job.JobID, LeaseID: "lease-001", LeaseAttempt: 1, TTL: 5 * time.Minute})
	if err != nil || !heartbeat.Active || heartbeat.JobID != fixture.job.JobID {
		t.Fatalf("unexpected heartbeat=%+v error=%v", heartbeat, err)
	}
	report := execution.JobFailureReport{ReportID: strings.Repeat("f", 32), JobID: fixture.job.JobID, LeaseID: "lease-001",
		LeaseAttempt: 1, Stage: execution.FailureStageScan, Code: execution.FailureScan, Retryable: true}
	failureDecision, err := client.ReportFailure(t.Context(), report)
	if err != nil || failureDecision.Disposition != execution.FailureRetryQueued {
		t.Fatalf("unexpected failure decision=%+v error=%v", failureDecision, err)
	}
	decision, err := client.Submit(t.Context(), submission)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Status != execution.AcceptanceNew || decision.Receipt.Signers != signers || requests != 4 {
		t.Fatalf("unexpected HTTP acceptance: %+v requests=%d", decision, requests)
	}
}

func TestHTTPControlPlaneSecurityDefaults(t *testing.T) {
	for _, baseURL := range []string{"http://example.com", "https://user:secret@example.com", "https://example.com/path"} {
		if _, err := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: baseURL, Client: &http.Client{Timeout: time.Second}, TokenSource: func(context.Context) (string, error) { return strings.Repeat("t", 40), nil }}); err == nil {
			t.Fatalf("unsafe base URL accepted: %s", baseURL)
		}
	}
	redirected := false
	destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected = true }))
	defer destination.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, destination.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()
	client, err := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: redirector.URL, Client: &http.Client{Timeout: time.Second},
		TokenSource: func(context.Context) (string, error) { return strings.Repeat("t", 40), nil }, AllowPlaintextLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Lease(t.Context(), LeaseRequest{TTL: time.Minute}); err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("redirect response error=%v", err)
	}
	if redirected {
		t.Fatal("authenticated request followed a redirect")
	}
}

func TestHTTPControlPlaneMTLSModeSendsNoBearerAuthority(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "" || request.URL.Path != "/v1/runner/leases" {
			http.Error(writer, "mixed authority", http.StatusBadRequest)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	httpClient := server.Client()
	httpClient.Timeout = time.Second
	client, err := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: server.URL, Client: httpClient, Authentication: HTTPAuthenticationMTLS})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := client.Lease(t.Context(), LeaseRequest{TTL: time.Minute})
	if err != nil || grant != nil {
		t.Fatalf("grant=%+v error=%v", grant, err)
	}
	for name, config := range map[string]HTTPControlPlaneConfig{
		"bearer with mtls": {BaseURL: server.URL, Client: httpClient, Authentication: HTTPAuthenticationMTLS,
			TokenSource: func(context.Context) (string, error) { return strings.Repeat("t", 40), nil }},
		"plaintext mtls": {BaseURL: "http://127.0.0.1:8080", Client: httpClient, Authentication: HTTPAuthenticationMTLS,
			AllowPlaintextLoopback: true},
		"unknown": {BaseURL: server.URL, Client: httpClient, Authentication: "ambient"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewHTTPControlPlane(config); err == nil {
				t.Fatal("unsafe authentication configuration accepted")
			}
		})
	}
}
