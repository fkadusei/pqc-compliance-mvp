package execution

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/actionproposal"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyresult"
	"github.com/example/pqcscan/internal/report"
	"github.com/example/pqcscan/internal/sourcecontext"
)

// This is a contract proof over synthetic public facts, not a report-1.7
// producer. Current signing, parsing, worker and acceptance APIs must remain
// closed even when the proposed digest and signature inputs are coherent.
func TestReport17CandidateBindsFullContextWithoutIssuance(t *testing.T) {
	_, old, _, _ := policyAcceptanceFixture(t, 2048)
	envelope := old.Envelope
	envelope.Report.SchemaVersion = "1.7.0"
	envelope.Report.Findings[0].ID = "0000000000000001"
	envelope.Report.Findings[0].Detector = "go-ast-v6"
	envelope.Report.Findings[0].Location.File = "internal/hash_test.go"
	context, err := sourcecontext.BuildCandidate(envelope.Report)
	if err != nil || context.GoTestSourceCount != 1 || context.BuildSelection != model.FindingSourceContextUnverified {
		t.Fatalf("candidate context is not exact and unverified: %v", err)
	}
	envelope.Report.SourceContext = &context
	fullDigest, err := candidateReport17EvidenceDigest(envelope.Report)
	if err != nil {
		t.Fatalf("complete report candidate was rejected: %v", err)
	}
	completeReport, err := json.Marshal(envelope.Report)
	if err != nil || report.ValidateJSON(completeReport) != nil {
		t.Fatal("candidate report was not independently valid")
	}
	computed, err := contentdigest.Compute(completeReport, contentdigest.DefaultAlgorithm)
	if err != nil || fullDigest != computed {
		t.Fatal("policy evidence digest did not cover complete report bytes")
	}
	proposal, err := actionproposal.BuildCandidate(envelope.Report)
	if err != nil || proposal.ReportDigest != fullDigest || proposal.Authority != actionproposal.Authority {
		t.Fatal("non-issuing action review did not bind the same complete report identity")
	}
	decision := *envelope.PolicyDecision
	decision.Decisions = append([]policyresult.Decision(nil), decision.Decisions...)
	decision.Decisions[0].FindingID = envelope.Report.Findings[0].ID
	decision.EvidenceDigest = fullDigest
	envelope.PolicyDecision = &decision
	if _, err := policyresult.Marshal(decision); err != nil {
		t.Fatalf("synthetic policy result shape was invalid: %v", err)
	}
	submission := HybridResultSubmission{
		SchemaVersion: HybridSubmissionSchemaVersion, SignatureProfile: HybridSignatureProfile,
		LeaseID: old.LeaseID, LeaseAttempt: old.LeaseAttempt,
		IdempotencyKey: old.IdempotencyKey, SignedAt: old.SignedAt, Envelope: envelope,
		Signatures: []SubmissionSignature{{KeyID: "ml-key-001", Algorithm: SignatureMLDSA65}, {KeyID: "ed-key-001", Algorithm: SignatureEd25519}},
	}
	claims, envelopeDigest, err := hybridSubmissionClaims(submission)
	if err != nil {
		t.Fatal(err)
	}
	envelopeBytes, err := json.Marshal(envelope)
	if err != nil || envelopeDigest != digestBytes(envelopeBytes) || bytes.Contains(claims, []byte("hash_test.go")) {
		t.Fatal("hybrid claims did not bind the complete envelope by digest")
	}
	mlPublic, mlPrivate := deterministicMLDSA65Key()
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x6c}, ed25519.SeedSize))
	mlSignature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(mlPrivate, claims, hybridSignatureContext, true, mlSignature); err != nil {
		t.Fatal(err)
	}
	edSignature := ed25519.Sign(edPrivate, claims)
	if !mldsa65.Verify(mlPublic, claims, hybridSignatureContext, mlSignature) || !ed25519.Verify(edPrivate.Public().(ed25519.PublicKey), claims, edSignature) {
		t.Fatal("test-only hybrid signatures did not verify over complete claims")
	}

	// A context-only substitution invalidates both component signatures and
	// cannot retain the policy evidence digest, even if all findings stay put.
	changed := deepCopyHybrid(t, submission)
	changed.Envelope.Report.SourceContext.Entries[0].FindingID = "0000000000000002"
	if _, err := candidateReport17EvidenceDigest(changed.Envelope.Report); err == nil {
		t.Fatal("forged context passed standalone candidate validation")
	}
	changedClaims, changedEnvelopeDigest, err := hybridSubmissionClaims(changed)
	if err != nil || bytes.Equal(changedClaims, claims) || changedEnvelopeDigest == envelopeDigest ||
		mldsa65.Verify(mlPublic, changedClaims, hybridSignatureContext, mlSignature) ||
		ed25519.Verify(edPrivate.Public().(ed25519.PublicKey), changedClaims, edSignature) {
		t.Fatal("context substitution retained signature authority")
	}
	changedReportBytes, err := json.Marshal(changed.Envelope.Report)
	if err != nil {
		t.Fatal(err)
	}
	changedDigest, err := contentdigest.Compute(changedReportBytes, contentdigest.DefaultAlgorithm)
	if err != nil || changedDigest == decision.EvidenceDigest {
		t.Fatal("context substitution retained policy evidence identity")
	}

	// A producer, receiver, or old job cannot turn these test-only bytes into
	// an operationally signed report by claiming the old compatibility path.
	if _, err := SignHybridResultSubmission(mlPrivate, edPrivate, old.LeaseID, old.LeaseAttempt,
		old.IdempotencyKey, "ml-key-001", "ed-key-001", old.SignedAt, envelope); err == nil {
		t.Fatal("current runner signer issued report 1.7")
	}
	if _, err := ParseResult(envelopeBytes); err == nil {
		t.Fatal("current receiver parsed report 1.7 as hosted result")
	}
	submission.Signatures[0].Signature = mlSignature
	submission.Signatures[1].Signature = edSignature
	wire, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHybridResultSubmission(wire); err == nil {
		t.Fatal("current hybrid receiver accepted candidate signatures")
	}
	if err := VerifyHybridResultSubmission(submission, mlPublic, edPrivate.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("current hybrid verifier accepted report 1.7")
	}
	if err := ValidateResultForJob(sourceContextJob(), envelope); err == nil {
		t.Fatal("dormant job accepted a candidate result")
	}
	oldReport := envelope.Report
	oldReport.SchemaVersion = "1.5.0"
	oldReport.SourceContext = nil
	if _, err := candidateReport17EvidenceDigest(oldReport); err == nil {
		t.Fatal("old report was accepted as source-context evidence")
	}
	claimedSuppression := envelope.Report
	claimedSuppression.Findings = append([]model.Finding(nil), envelope.Report.Findings...)
	claimedSuppression.Findings[0].Suppressed = true
	if _, err := candidateReport17EvidenceDigest(claimedSuppression); err == nil {
		t.Fatal("report 1.7 candidate accepted ungoverned suppression authority")
	}
	oldEnvelope := envelope
	oldEnvelope.Report = oldReport
	if err := ValidateResultForJob(sourceContextJob(), oldEnvelope); err == nil {
		t.Fatal("job 1.3 accepted report-version downgrade")
	}
}
