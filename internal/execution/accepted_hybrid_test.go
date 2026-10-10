package execution

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func acceptedHybridFixture(t *testing.T) (HybridAcceptanceInput, HybridResultSubmission, time.Time) {
	t.Helper()
	input, submission, _, _ := validHybridAcceptanceFixture(t)
	input.Context = t.Context()
	decision, err := AcceptHybridResultSubmission(input, submission)
	if err != nil {
		t.Fatal(err)
	}
	input.ExistingReceipt = &decision.Receipt
	input.JobState = JobState(decision.Receipt.Outcome)
	input.Lease.Active = false
	return input, submission, input.ReceivedAt.Add(time.Hour)
}

func TestRevalidateAcceptedHybrid(t *testing.T) {
	input, submission, readAt := acceptedHybridFixture(t)
	before, err := json.Marshal(struct {
		Input      HybridAcceptanceInput
		Submission HybridResultSubmission
	}{input, submission})
	if err != nil {
		t.Fatal(err)
	}
	if err := RevalidateAcceptedHybrid(input, submission, readAt); err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(struct {
		Input      HybridAcceptanceInput
		Submission HybridResultSubmission
	}{input, submission})
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("revalidation mutated inputs")
	}
}

func TestRevalidateAcceptedHybridRejectsSubstitution(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*HybridAcceptanceInput, *HybridResultSubmission, *time.Time)
	}{
		{"missing receipt", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) { i.ExistingReceipt = nil }},
		{"active lease", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) { i.Lease.Active = true }},
		{"queued job", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) { i.JobState = JobQueued }},
		{"tenant", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) {
			i.Job.OrganizationID = "other-org"
		}},
		{"asset", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) {
			i.Job.Asset.ID = "other-asset"
		}},
		{"commit", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) {
			i.Job.Target.Repository.CommitSHA = "ffffffffffffffffffffffffffffffffffffffff"
		}},
		{"receipt envelope digest", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) {
			i.ExistingReceipt.EnvelopeDigest = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
		}},
		{"receipt submission digest", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) {
			i.ExistingReceipt.SubmissionDigest = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
		}},
		{"receipt time before lease", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) {
			i.ExistingReceipt.AcceptedAt = i.Lease.AcquiredAt.Add(-time.Second)
		}},
		{"receipt time after expiry", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, at *time.Time) {
			i.ExistingReceipt.AcceptedAt = i.Lease.ExpiresAt.Add(time.Second)
			*at = i.ExistingReceipt.AcceptedAt.Add(time.Second)
		}},
		{"revoked before acceptance", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) {
			i.Keys[0].RevokedAt = i.ExistingReceipt.AcceptedAt
		}},
		{"ML-DSA substitution", func(_ *HybridAcceptanceInput, s *HybridResultSubmission, _ *time.Time) {
			s.Signatures[0].Signature[0] ^= 1
		}},
		{"Ed25519 substitution", func(_ *HybridAcceptanceInput, s *HybridResultSubmission, _ *time.Time) {
			s.Signatures[1].Signature[0] ^= 1
		}},
		{"report substitution", func(_ *HybridAcceptanceInput, s *HybridResultSubmission, _ *time.Time) {
			s.Envelope.Report.Conclusion = "PRIVATE KEY CANARY"
		}},
		{"compatibility rollback", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) {
			i.Compatibility.RunnerVersions = []string{"99.0.0"}
		}},
		{"hosted 1.7", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) {
			i.Compatibility.ReportSchemaVersions = []string{"1.7.0"}
		}},
		{"report 1.7 displacement", func(_ *HybridAcceptanceInput, s *HybridResultSubmission, _ *time.Time) {
			s.Envelope.Report.SchemaVersion = "1.7.0"
		}},
		{"job 1.3", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) {
			i.Job.SchemaVersion = SourceContextJobSchemaVersion
		}},
		{"future receipt", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, at *time.Time) {
			*at = i.ExistingReceipt.AcceptedAt.Add(-time.Second)
		}},
		{"non UTC", func(_ *HybridAcceptanceInput, _ *HybridResultSubmission, at *time.Time) {
			*at = at.In(time.FixedZone("offset", 3600))
		}},
		{"nil context", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) { i.Context = nil }},
		{"cancelled", func(i *HybridAcceptanceInput, _ *HybridResultSubmission, _ *time.Time) {
			c, cancel := context.WithCancel(t.Context())
			cancel()
			i.Context = c
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input, submission, readAt := acceptedHybridFixture(t)
			tc.mutate(&input, &submission, &readAt)
			if err := RevalidateAcceptedHybrid(input, submission, readAt); err != ErrAcceptedHybridUnavailable {
				t.Fatalf("expected fixed denial, got %v", err)
			}
		})
	}
}

func TestAcceptedHybridHistoricalRevocationIsNotCurrentAuthority(t *testing.T) {
	input, submission, at := acceptedHybridFixture(t)
	input.Keys[0].RevokedAt = input.ExistingReceipt.AcceptedAt.Add(time.Second)
	if err := RevalidateAcceptedHybrid(input, submission, at); err != nil {
		t.Fatal("later revocation must not erase historical integrity", err)
	}
}

func TestAcceptedHybridRecomputesPolicy(t *testing.T) {
	for _, kind := range []string{"valid", "missing profile", "substituted content", "substituted digest"} {
		t.Run(kind, func(t *testing.T) {
			input, submission, _, _ := policyAcceptanceFixture(t, 3072)
			input.Context = t.Context()
			decision, err := AcceptHybridResultSubmission(input, submission)
			if err != nil {
				t.Fatal(err)
			}
			input.ExistingReceipt = &decision.Receipt
			input.JobState, input.Lease.Active = JobState(decision.Receipt.Outcome), false
			switch kind {
			case "missing profile":
				input.PolicyProfile = nil
			case "substituted content":
				input.PolicyProfile.Description = "PRIVATE KEY CANARY"
			case "substituted digest":
				input.PolicyRegistryDigest = "sha3-384:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
			}
			err = RevalidateAcceptedHybrid(input, submission, input.ReceivedAt.Add(time.Minute))
			if kind == "valid" && err != nil {
				t.Fatal(err)
			}
			if kind != "valid" && err != ErrAcceptedHybridUnavailable {
				t.Fatalf("expected fixed denial, got %v", err)
			}
		})
	}
}

func TestAcceptedHybridDoesNotAuthenticateJobCreator(t *testing.T) {
	input, submission, at := acceptedHybridFixture(t)
	// Runner signatures do not attest the administrator that created a job.
	// Internally consistent forged provenance is intentionally NOT solved by
	// this checkpoint. A product caller must stay prohibited until guarded
	// creation and an independently authenticated current actor are implemented.
	input.Job.RequestedBy = "forged-admin"
	if err := RevalidateAcceptedHybrid(input, submission, at); err != nil {
		t.Fatal("the integrity checkpoint was mislabeled as creator authentication", err)
	}
}
