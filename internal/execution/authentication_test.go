package execution

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSignedResultSubmissionAcceptance(t *testing.T) {
	input, submission, _ := validAcceptanceFixture(t)
	decision, err := AcceptResultSubmission(input, submission)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Status != AcceptanceNew || !decision.Receipt.AcceptedAt.Equal(input.ReceivedAt) {
		t.Fatalf("unexpected acceptance decision: %+v", decision)
	}
	if decision.Receipt.JobID != input.Job.JobID || decision.Receipt.RunnerID != submission.Envelope.Runner.ID || decision.Receipt.LeaseAttempt != input.Lease.Attempt || decision.Receipt.Outcome != OutcomeCompleted {
		t.Fatalf("receipt lost authoritative bindings: %+v", decision.Receipt)
	}
	if !strings.HasPrefix(decision.Receipt.SubmissionDigest, "sha256:") || !strings.HasPrefix(decision.Receipt.EnvelopeDigest, "sha256:") {
		t.Fatalf("receipt digests missing: %+v", decision.Receipt)
	}
}

func TestSubmissionJSONRoundTripAndStrictSchema(t *testing.T) {
	input, submission, _ := validAcceptanceFixture(t)
	data, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseResultSubmission(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.Signature, submission.Signature) || parsed.IdempotencyKey != submission.IdempotencyKey {
		t.Fatalf("submission changed during round trip: %+v", parsed)
	}
	if _, err := AcceptResultSubmission(input, parsed); err != nil {
		t.Fatal(err)
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	raw["credential"] = "must-not-be-accepted"
	malformed, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseResultSubmission(malformed); err == nil {
		t.Fatal("submission with an unknown credential field unexpectedly passed")
	}
}

func TestSignatureCoversClaimsAndEnvelope(t *testing.T) {
	input, submission, _ := validAcceptanceFixture(t)

	t.Run("envelope", func(t *testing.T) {
		changed := submission
		changed.Envelope.Report.Conclusion = "tampered after signing"
		if _, err := AcceptResultSubmission(input, changed); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("expected signature rejection, got %v", err)
		}
	})

	t.Run("idempotency claim", func(t *testing.T) {
		changed := submission
		changed.IdempotencyKey = strings.Repeat("b", 32)
		if _, err := AcceptResultSubmission(input, changed); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("expected signature rejection, got %v", err)
		}
	})

	t.Run("wrong public key", func(t *testing.T) {
		changed := input
		otherPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
		changed.Key.PublicKey = otherPrivate.Public().(ed25519.PublicKey)
		if _, err := AcceptResultSubmission(changed, submission); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("expected signature rejection, got %v", err)
		}
	})
}

func TestLeaseAndRunnerBindingsRejectReplay(t *testing.T) {
	base, submission, _ := validAcceptanceFixture(t)
	tests := []struct {
		name   string
		mutate func(*AcceptanceInput)
		want   string
	}{
		{"wrong lease", func(input *AcceptanceInput) { input.Lease.ID = "lease-002" }, "lease identity"},
		{"superseded attempt", func(input *AcceptanceInput) { input.Lease.Attempt++ }, "lease identity"},
		{"wrong runner", func(input *AcceptanceInput) { input.Lease.RunnerID = "runner-002" }, "lease job"},
		{"wrong organization key", func(input *AcceptanceInput) { input.Key.OrganizationID = "organization-002" }, "runner key binding"},
		{"inactive lease", func(input *AcceptanceInput) { input.Lease.Active = false }, "not active"},
		{"expired receipt", func(input *AcceptanceInput) { input.ReceivedAt = input.Lease.ExpiresAt.Add(time.Nanosecond) }, "receipt time"},
		{"terminal job", func(input *AcceptanceInput) { input.JobState = JobCompleted }, "not running"},
		{"revoked key", func(input *AcceptanceInput) { input.Key.RevokedAt = input.ReceivedAt.Add(-time.Second) }, "revoked"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := base
			test.mutate(&input)
			if _, err := AcceptResultSubmission(input, submission); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q rejection, got %v", test.want, err)
			}
		})
	}
}

func TestIdempotentRetryReturnsOriginalServerReceipt(t *testing.T) {
	input, submission, privateKey := validAcceptanceFixture(t)
	first, err := AcceptResultSubmission(input, submission)
	if err != nil {
		t.Fatal(err)
	}
	retry := input
	retry.JobState = JobCompleted
	retry.Lease.Active = false
	retry.ReceivedAt = input.Lease.ExpiresAt.Add(time.Hour)
	retry.Key.RevokedAt = first.Receipt.AcceptedAt.Add(time.Minute)
	retry.Compatibility.RunnerVersions = []string{"newly-required-version"}
	retry.ExistingReceipt = &first.Receipt
	duplicate, err := AcceptResultSubmission(retry, submission)
	if err != nil {
		t.Fatal(err)
	}
	if duplicate.Status != AcceptanceDuplicate || duplicate.Receipt != first.Receipt {
		t.Fatalf("retry did not return the original receipt: %+v", duplicate)
	}

	changed, err := SignResultSubmission(privateKey, submission.LeaseID, submission.LeaseAttempt, submission.IdempotencyKey, submission.KeyID, submission.SignedAt.Add(time.Second), submission.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptResultSubmission(retry, changed); err == nil || !strings.Contains(err.Error(), "different content") {
		t.Fatalf("expected idempotency conflict, got %v", err)
	}
}

func TestNewIdempotencyKeyCannotReopenTerminalJob(t *testing.T) {
	input, submission, privateKey := validAcceptanceFixture(t)
	input.JobState = JobCompleted
	changed, err := SignResultSubmission(privateKey, submission.LeaseID, submission.LeaseAttempt, strings.Repeat("c", 32), submission.KeyID, submission.SignedAt, submission.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptResultSubmission(input, changed); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("expected terminal-state rejection, got %v", err)
	}
}

func TestCompatibilityFailsClosed(t *testing.T) {
	base, submission, _ := validAcceptanceFixture(t)
	tests := []struct {
		name   string
		mutate func(*CompatibilityPolicy)
	}{
		{"result schema", func(policy *CompatibilityPolicy) { policy.ResultSchemaVersions = []string{"2.0.0"} }},
		{"report schema", func(policy *CompatibilityPolicy) { policy.ReportSchemaVersions = []string{"2.0.0"} }},
		{"runner version", func(policy *CompatibilityPolicy) { policy.RunnerVersions = []string{"9.9.9"} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := base
			test.mutate(&input.Compatibility)
			if _, err := AcceptResultSubmission(input, submission); err == nil || !strings.Contains(err.Error(), "incompatible") {
				t.Fatalf("expected compatibility rejection, got %v", err)
			}
		})
	}

	input := base
	input.Compatibility.RunnerVersions = nil
	if _, err := AcceptResultSubmission(input, submission); err == nil || !strings.Contains(err.Error(), "policy is invalid") {
		t.Fatalf("empty compatibility policy did not fail closed: %v", err)
	}
}

func TestRunnerChronologyMustFitLeaseAndDeadline(t *testing.T) {
	input, submission, privateKey := validAcceptanceFixture(t)
	input.Lease.ExpiresAt = input.Job.Deadline.Add(10 * time.Minute)
	input.ReceivedAt = input.Job.Deadline.Add(2 * time.Minute)
	submission.Envelope.StartedAt = input.Job.Deadline.Add(30 * time.Second)
	submission.Envelope.CompletedAt = input.Job.Deadline.Add(time.Minute)
	submission.Envelope.Report.GeneratedAt = submission.Envelope.CompletedAt
	submission.Envelope.Report.Asset.LastScanned = submission.Envelope.CompletedAt
	changed, err := SignResultSubmission(privateKey, submission.LeaseID, submission.LeaseAttempt, submission.IdempotencyKey, submission.KeyID, submission.Envelope.CompletedAt.Add(time.Second), submission.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptResultSubmission(input, changed); err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("expected deadline rejection, got %v", err)
	}
}

func TestSigningRejectsInvalidInputs(t *testing.T) {
	_, submission, privateKey := validAcceptanceFixture(t)
	if _, err := SignResultSubmission(privateKey[:10], submission.LeaseID, submission.LeaseAttempt, submission.IdempotencyKey, submission.KeyID, submission.SignedAt, submission.Envelope); err == nil {
		t.Fatal("short private key unexpectedly passed")
	}
	if _, err := SignResultSubmission(privateKey, submission.LeaseID, 0, "short", submission.KeyID, submission.SignedAt, submission.Envelope); err == nil {
		t.Fatal("invalid lease attempt and idempotency key unexpectedly passed")
	}
}

func validAcceptanceFixture(t *testing.T) (AcceptanceInput, ResultSubmission, ed25519.PrivateKey) {
	t.Helper()
	job := validJob()
	envelope := validResult()
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x21}, ed25519.SeedSize))
	lease := ResultLease{
		ID:               "lease-001",
		Attempt:          1,
		JobID:            job.JobID,
		OrganizationID:   job.OrganizationID,
		RunnerID:         envelope.Runner.ID,
		SignatureProfile: LegacySignatureProfile,
		AcquiredAt:       job.RequestedAt.Add(30 * time.Second),
		ExpiresAt:        job.RequestedAt.Add(10 * time.Minute),
		Active:           true,
	}
	signedAt := envelope.CompletedAt.Add(time.Second)
	submission, err := SignResultSubmission(privateKey, lease.ID, lease.Attempt, strings.Repeat("a", 32), "runner-key-001", signedAt, envelope)
	if err != nil {
		t.Fatal(err)
	}
	input := AcceptanceInput{
		ReceivedAt: job.RequestedAt.Add(3 * time.Minute),
		JobState:   JobRunning,
		Job:        job,
		Lease:      lease,
		Key: RunnerVerificationKey{
			OrganizationID: job.OrganizationID,
			RunnerID:       envelope.Runner.ID,
			KeyID:          submission.KeyID,
			Algorithm:      SignatureEd25519,
			PublicKey:      privateKey.Public().(ed25519.PublicKey),
			ValidFrom:      job.RequestedAt.Add(-time.Hour),
			ValidUntil:     job.RequestedAt.Add(time.Hour),
		},
		Compatibility: CompatibilityPolicy{
			ResultSchemaVersions: []string{ResultSchemaVersion},
			ReportSchemaVersions: []string{"1.4.0"},
			RunnerVersions:       []string{envelope.Runner.Version},
			MaxClockSkew:         30 * time.Second,
		},
	}
	return input, submission, privateKey
}
