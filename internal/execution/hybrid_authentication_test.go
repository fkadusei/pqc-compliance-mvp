package execution

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestHybridResultSubmissionRequiresBothSignatures(t *testing.T) {
	_, legacy, _ := validAcceptanceFixture(t)
	mlPublic, mlPrivate := deterministicMLDSA65Key()
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, ed25519.SeedSize))
	submission, err := SignHybridResultSubmission(mlPrivate, edPrivate, legacy.LeaseID, legacy.LeaseAttempt, legacy.IdempotencyKey, "ml-key-001", "ed-key-001", legacy.SignedAt, legacy.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHybridResultSubmission(submission, mlPublic, edPrivate.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*HybridResultSubmission)
		want   string
	}{
		{"ML-DSA signature", func(s *HybridResultSubmission) { s.Signatures[0].Signature[0] ^= 1 }, "ML-DSA-65"},
		{"Ed25519 signature", func(s *HybridResultSubmission) { s.Signatures[1].Signature[0] ^= 1 }, "Ed25519"},
		{"envelope", func(s *HybridResultSubmission) { s.Envelope.Report.Conclusion = "tampered" }, "signature"},
		{"profile", func(s *HybridResultSubmission) { s.SignatureProfile = "ML-DSA-65-only" }, "profile"},
		{"signer order", func(s *HybridResultSubmission) { s.Signatures[0], s.Signatures[1] = s.Signatures[1], s.Signatures[0] }, "ordered"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			changed := deepCopyHybrid(t, submission)
			test.mutate(&changed)
			if err := VerifyHybridResultSubmission(changed, mlPublic, edPrivate.Public().(ed25519.PublicKey)); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q rejection, got %v", test.want, err)
			}
		})
	}
}

func TestHybridResultSigningPlanOwnsCanonicalClaims(t *testing.T) {
	_, legacy, _ := validAcceptanceFixture(t)
	mlPublic, mlPrivate := deterministicMLDSA65Key()
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x35}, ed25519.SeedSize))
	plan, err := PrepareHybridResultSigning(legacy.LeaseID, legacy.LeaseAttempt, legacy.IdempotencyKey,
		"ml-key-plan", "ed-key-plan", legacy.SignedAt, legacy.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	var summaryKey = legacy.Envelope.Report.Status
	originalSummary := legacy.Envelope.Report.Summary[summaryKey]
	legacy.Envelope.Report.Summary[summaryKey] = originalSummary + 1
	mlMessage, signatureContext := plan.MLDSA65Input()
	edMessage := plan.Ed25519Input()
	if !bytes.Equal(mlMessage, edMessage) || len(signatureContext) == 0 {
		t.Fatal("hybrid plan did not provide identical claims and a domain context")
	}
	mlMessage[0] ^= 1
	signatureContext[0] ^= 1
	pristineMessage, pristineContext := plan.MLDSA65Input()
	if bytes.Equal(mlMessage, pristineMessage) || bytes.Equal(signatureContext, pristineContext) {
		t.Fatal("hybrid plan exposed mutable canonical input")
	}
	mlSignature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(mlPrivate, pristineMessage, pristineContext, true, mlSignature); err != nil {
		t.Fatal(err)
	}
	edSignature := ed25519.Sign(edPrivate, plan.Ed25519Input())
	submission, err := plan.Complete(mlSignature, edSignature)
	if err != nil {
		t.Fatal(err)
	}
	mlSignature[0] ^= 1
	edSignature[0] ^= 1
	if err := VerifyHybridResultSubmission(submission, mlPublic, edPrivate.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("completed plan did not retain defensive signature copies: %v", err)
	}
	if submission.Envelope.Report.Summary[summaryKey] != originalSummary {
		t.Fatal("signing plan retained caller-owned nested result storage")
	}
	submission.Envelope.Report.Summary[summaryKey] = originalSummary + 2
	second, err := plan.Complete(submission.Signatures[0].Signature, submission.Signatures[1].Signature)
	if err != nil {
		t.Fatal(err)
	}
	if second.Envelope.Report.Summary[summaryKey] != originalSummary {
		t.Fatal("completed submission retained signing-plan nested storage")
	}
}

func TestHybridResultSubmissionStrictJSONRoundTrip(t *testing.T) {
	_, legacy, _ := validAcceptanceFixture(t)
	mlPublic, mlPrivate := deterministicMLDSA65Key()
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x32}, ed25519.SeedSize))
	submission, err := SignHybridResultSubmission(mlPrivate, edPrivate, legacy.LeaseID, legacy.LeaseAttempt, legacy.IdempotencyKey, "ml-key-002", "ed-key-002", legacy.SignedAt, legacy.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHybridResultSubmission(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHybridResultSubmission(parsed, mlPublic, edPrivate.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	raw["private_key"] = "forbidden"
	malformed, _ := json.Marshal(raw)
	if _, err := ParseHybridResultSubmission(malformed); err == nil {
		t.Fatal("unknown private_key field unexpectedly accepted")
	}
}

func TestValidateRunnerPublicKeySupportsOnlyProfileAlgorithms(t *testing.T) {
	mlPublic, mlPrivate := deterministicMLDSA65Key()
	edPublic := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x41}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for _, test := range []struct {
		name      string
		algorithm string
		key       []byte
		wantError bool
	}{
		{"Ed25519", SignatureEd25519, edPublic, false},
		{"ML-DSA-65", SignatureMLDSA65, mlPublic.Bytes(), false},
		{"unsupported algorithm", "ML-DSA-44", mlPublic.Bytes(), true},
		{"algorithm substitution", SignatureEd25519, mlPublic.Bytes(), true},
		{"truncated ML-DSA-65", SignatureMLDSA65, mlPublic.Bytes()[:100], true},
		{"ML-DSA-65 private key", SignatureMLDSA65, mlPrivate.Bytes(), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateRunnerPublicKey(test.algorithm, test.key)
			if (err != nil) != test.wantError {
				t.Fatalf("error=%v wantError=%v", err, test.wantError)
			}
		})
	}
}

func TestHybridResultSubmissionAcceptanceBindsLeaseAndBothKeys(t *testing.T) {
	input, submission, _, _ := validHybridAcceptanceFixture(t)
	decision, err := AcceptHybridResultSubmission(input, submission)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Status != AcceptanceNew || decision.Receipt.SignatureProfile != HybridSignatureProfile || decision.Receipt.Signers != input.Lease.Signers || decision.Receipt.KeyID != "" || !decision.Receipt.AcceptedAt.Equal(input.ReceivedAt) {
		t.Fatalf("unexpected hybrid acceptance: %+v", decision)
	}

	for _, test := range []struct {
		name   string
		mutate func(*HybridAcceptanceInput, *HybridResultSubmission)
		want   string
	}{
		{"lease profile downgrade", func(in *HybridAcceptanceInput, _ *HybridResultSubmission) {
			in.Lease.SignatureProfile = LegacySignatureProfile
		}, "profile"},
		{"lease signer substitution", func(in *HybridAcceptanceInput, _ *HybridResultSubmission) { in.Lease.Signers[0].KeyID = "other-key" }, "key pair"},
		{"submission signer substitution", func(_ *HybridAcceptanceInput, sub *HybridResultSubmission) { sub.Signatures[0].KeyID = "other-key" }, "lease"},
		{"wrong ML-DSA key", func(in *HybridAcceptanceInput, _ *HybridResultSubmission) {
			public, _ := deterministicMLDSA65KeyWithOffset(50)
			in.Keys[0].PublicKey = public.Bytes()
		}, "ML-DSA-65"},
		{"revoked ML-DSA key", func(in *HybridAcceptanceInput, _ *HybridResultSubmission) {
			in.Keys[0].RevokedAt = in.ReceivedAt.Add(-time.Second)
		}, "revoked"},
		{"revoked Ed25519 key", func(in *HybridAcceptanceInput, _ *HybridResultSubmission) {
			in.Keys[1].RevokedAt = in.ReceivedAt.Add(-time.Second)
		}, "revoked"},
		{"missing Ed25519 signature", func(_ *HybridAcceptanceInput, sub *HybridResultSubmission) { sub.Signatures[1].Signature = nil }, "size"},
	} {
		t.Run(test.name, func(t *testing.T) {
			changedInput, changedSubmission := input, deepCopyHybrid(t, submission)
			test.mutate(&changedInput, &changedSubmission)
			if _, err := AcceptHybridResultSubmission(changedInput, changedSubmission); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q rejection, got %v", test.want, err)
			}
		})
	}
}

func TestHybridResultSubmissionExactRetryAndResignConflict(t *testing.T) {
	input, submission, mlPrivate, edPrivate := validHybridAcceptanceFixture(t)
	first, err := AcceptHybridResultSubmission(input, submission)
	if err != nil {
		t.Fatal(err)
	}
	retry := input
	retry.JobState = JobCompleted
	retry.Lease.Active = false
	retry.ReceivedAt = input.Lease.ExpiresAt.Add(time.Hour)
	retry.Keys[0].RevokedAt = first.Receipt.AcceptedAt.Add(time.Minute)
	retry.Keys[1].RevokedAt = first.Receipt.AcceptedAt.Add(time.Minute)
	retry.ExistingReceipt = &first.Receipt
	duplicate, err := AcceptHybridResultSubmission(retry, submission)
	if err != nil || duplicate.Status != AcceptanceDuplicate || duplicate.Receipt != first.Receipt {
		t.Fatalf("exact hybrid retry failed: decision=%+v error=%v", duplicate, err)
	}
	resigned, err := SignHybridResultSubmission(mlPrivate, edPrivate, submission.LeaseID, submission.LeaseAttempt, submission.IdempotencyKey,
		submission.Signatures[0].KeyID, submission.Signatures[1].KeyID, submission.SignedAt, submission.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(resigned.Signatures[0].Signature, submission.Signatures[0].Signature) {
		t.Fatal("randomized ML-DSA signature unexpectedly repeated")
	}
	if _, err := AcceptHybridResultSubmission(retry, resigned); err == nil || !strings.Contains(err.Error(), "different content") {
		t.Fatalf("re-signed idempotency reuse was not rejected: %v", err)
	}
}

func validHybridAcceptanceFixture(t *testing.T) (HybridAcceptanceInput, HybridResultSubmission, *mldsa65.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	legacyInput, legacySubmission, _ := validAcceptanceFixture(t)
	mlPublic, mlPrivate := deterministicMLDSA65Key()
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x61}, ed25519.SeedSize))
	signers := HybridSignatureKeyRefs("ml-key-001", "ed-key-001")
	lease := legacyInput.Lease
	lease.SignatureProfile, lease.Signers = HybridSignatureProfile, signers
	submission, err := SignHybridResultSubmission(mlPrivate, edPrivate, lease.ID, lease.Attempt, legacySubmission.IdempotencyKey,
		signers[0].KeyID, signers[1].KeyID, legacySubmission.SignedAt, legacySubmission.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	input := HybridAcceptanceInput{
		ReceivedAt: legacyInput.ReceivedAt, JobState: legacyInput.JobState, Job: legacyInput.Job, Lease: lease,
		Keys: [2]RunnerVerificationKey{
			{OrganizationID: legacyInput.Job.OrganizationID, RunnerID: legacySubmission.Envelope.Runner.ID, KeyID: signers[0].KeyID, Algorithm: SignatureMLDSA65, PublicKey: mlPublic.Bytes(), ValidFrom: legacyInput.Job.RequestedAt.Add(-time.Hour), ValidUntil: legacyInput.Job.RequestedAt.Add(time.Hour)},
			{OrganizationID: legacyInput.Job.OrganizationID, RunnerID: legacySubmission.Envelope.Runner.ID, KeyID: signers[1].KeyID, Algorithm: SignatureEd25519, PublicKey: edPrivate.Public().(ed25519.PublicKey), ValidFrom: legacyInput.Job.RequestedAt.Add(-time.Hour), ValidUntil: legacyInput.Job.RequestedAt.Add(time.Hour)},
		},
		Compatibility: legacyInput.Compatibility,
	}
	return input, submission, mlPrivate, edPrivate
}

func deterministicMLDSA65KeyWithOffset(offset byte) (*mldsa65.PublicKey, *mldsa65.PrivateKey) {
	var seed [mldsa65.SeedSize]byte
	for index := range seed {
		seed[index] = byte(index) + offset
	}
	return mldsa65.NewKeyFromSeed(&seed)
}

func deterministicMLDSA65Key() (*mldsa65.PublicKey, *mldsa65.PrivateKey) {
	return deterministicMLDSA65KeyWithOffset(1)
}

func deepCopyHybrid(t *testing.T, submission HybridResultSubmission) HybridResultSubmission {
	t.Helper()
	data, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	var copied HybridResultSubmission
	if err := json.Unmarshal(data, &copied); err != nil {
		t.Fatal(err)
	}
	return copied
}
