package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
)

const workerDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type fakeControl struct {
	grant          *LeaseGrant
	leaseCalls     int
	submitCalls    int
	submissions    []execution.HybridResultSubmission
	submitErr      error
	cleanupChecked func() bool
	now            time.Time
}

func (control *fakeControl) Lease(_ context.Context, _ LeaseRequest) (*LeaseGrant, error) {
	control.leaseCalls++
	grant := control.grant
	control.grant = nil
	return grant, nil
}

func (control *fakeControl) Submit(_ context.Context, submission execution.HybridResultSubmission) (execution.AcceptanceDecision, error) {
	control.submitCalls++
	control.submissions = append(control.submissions, submission)
	if control.cleanupChecked != nil && !control.cleanupChecked() {
		return execution.AcceptanceDecision{}, errors.New("source cleanup did not precede upload")
	}
	if control.submitErr != nil {
		return execution.AcceptanceDecision{}, control.submitErr
	}
	signers := execution.HybridSignatureKeyRefs(submission.Signatures[0].KeyID, submission.Signatures[1].KeyID)
	return execution.AcceptanceDecision{Status: execution.AcceptanceNew, Receipt: execution.ResultReceipt{
		JobID: submission.Envelope.JobID, OrganizationID: submission.Envelope.OrganizationID,
		RunnerID: submission.Envelope.Runner.ID, LeaseID: submission.LeaseID, LeaseAttempt: submission.LeaseAttempt,
		IdempotencyKey: submission.IdempotencyKey, SubmissionDigest: workerDigest, EnvelopeDigest: workerDigest,
		Outcome: submission.Envelope.Outcome, SignatureProfile: execution.HybridSignatureProfile,
		Signers: signers, AcceptedAt: control.now,
	}}, nil
}

type fakeAcquirer struct {
	result AcquiredRepository
	calls  int
}

func (acquirer *fakeAcquirer) Acquire(_ context.Context, _ execution.RepositoryTarget) (AcquiredRepository, error) {
	acquirer.calls++
	return acquirer.result, nil
}

type fakeEngine struct {
	report model.Report
	calls  int
	target string
}

func (scanEngine *fakeEngine) ScanRepository(_ context.Context, request engine.RepositoryRequest) (model.Report, error) {
	scanEngine.calls++
	scanEngine.target = request.Target
	return scanEngine.report, nil
}

type memoryOutbox struct {
	pending []execution.HybridResultSubmission
	puts    int
	deletes int
}

type mutatingSigner struct {
	HybridSigner
	mutate func(*execution.HybridResultSubmission)
}

func (signer mutatingSigner) Sign(ctx context.Context, leaseID string, leaseAttempt uint64, idempotencyKey string, signedAt time.Time, envelope execution.ScanResultEnvelope) (execution.HybridResultSubmission, error) {
	submission, err := signer.HybridSigner.Sign(ctx, leaseID, leaseAttempt, idempotencyKey, signedAt, envelope)
	if err == nil {
		signer.mutate(&submission)
	}
	return submission, err
}

func (outbox *memoryOutbox) Pending(context.Context) ([]execution.HybridResultSubmission, error) {
	return append([]execution.HybridResultSubmission(nil), outbox.pending...), nil
}

func (outbox *memoryOutbox) Put(_ context.Context, submission execution.HybridResultSubmission) error {
	outbox.puts++
	outbox.pending = append(outbox.pending, submission)
	return nil
}

func (outbox *memoryOutbox) Delete(_ context.Context, jobID, idempotencyKey string) error {
	for index, submission := range outbox.pending {
		if submission.Envelope.JobID == jobID && submission.IdempotencyKey == idempotencyKey {
			outbox.pending = append(outbox.pending[:index], outbox.pending[index+1:]...)
			outbox.deletes++
			return nil
		}
	}
	return errors.New("pending result not found")
}

func TestRunOnceAcquiresScansCleansSignsAndPublishes(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	result, err := fixture.runner.RunOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != execution.AcceptanceNew || result.Retried || result.JobID != fixture.job.JobID {
		t.Fatalf("unexpected result: %+v", result)
	}
	if fixture.control.leaseCalls != 1 || fixture.control.submitCalls != 1 || fixture.acquirer.calls != 1 || fixture.scanEngine.calls != 1 || fixture.outbox.puts != 1 || fixture.outbox.deletes != 1 || len(fixture.outbox.pending) != 0 || !fixture.cleaned {
		t.Fatalf("unexpected lifecycle: control=%+v acquirer=%+v engine=%+v outbox=%+v cleaned=%v", fixture.control, fixture.acquirer, fixture.scanEngine, fixture.outbox, fixture.cleaned)
	}
	submission := fixture.control.submissions[0]
	if submission.Envelope.Report.Target != fixture.job.Target.Repository.RepositoryID+"@"+fixture.job.Target.Repository.CommitSHA || submission.Envelope.Report.Findings[0].Evidence != "" || len(submission.Envelope.Report.Findings[0].SemanticFacts) != 0 {
		t.Fatalf("report was not rebound and metadata-redacted: %+v", submission.Envelope.Report)
	}
	if err := execution.VerifyHybridResultSubmission(submission, fixture.mlPublic, fixture.edPrivate.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("worker submission did not verify: %v", err)
	}
}

func TestRunOncePersistsExactSubmissionAndRetriesBeforeLeasing(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.control.submitErr = errors.New("network unavailable")
	if _, err := fixture.runner.RunOnce(t.Context()); err == nil || !strings.Contains(err.Error(), "submit signed result") {
		t.Fatalf("submission failure=%v", err)
	}
	if len(fixture.outbox.pending) != 1 || fixture.control.leaseCalls != 1 {
		t.Fatalf("signed submission was not retained: %+v", fixture.outbox)
	}
	firstJSON, err := json.Marshal(fixture.outbox.pending[0])
	if err != nil {
		t.Fatal(err)
	}
	fixture.control.submitErr = nil
	result, err := fixture.runner.RunOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !result.Retried || fixture.control.leaseCalls != 1 || fixture.control.submitCalls != 2 || len(fixture.outbox.pending) != 0 {
		t.Fatalf("pending result was not retried first: result=%+v control=%+v", result, fixture.control)
	}
	secondJSON, err := json.Marshal(fixture.control.submissions[1])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstJSON, secondJSON) {
		t.Fatal("retry changed the randomized signed submission")
	}
}

func TestRunOnceRejectsAcquisitionIdentityAndCleansWorkspace(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.acquirer.result.CommitSHA = strings.Repeat("f", 40)
	if _, err := fixture.runner.RunOnce(t.Context()); err == nil || !strings.Contains(err.Error(), "identity does not match") {
		t.Fatalf("identity mismatch=%v", err)
	}
	if !fixture.cleaned || fixture.scanEngine.calls != 0 || fixture.control.submitCalls != 0 || fixture.outbox.puts != 0 {
		t.Fatalf("mismatched acquisition escaped boundary: cleaned=%v engine=%d submits=%d", fixture.cleaned, fixture.scanEngine.calls, fixture.control.submitCalls)
	}
}

func TestRunOnceRejectsSignerAuthoritySubstitutionBeforeOutboxOrUpload(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.runner.config.Signer = mutatingSigner{HybridSigner: fixture.runner.config.Signer, mutate: func(submission *execution.HybridResultSubmission) {
		submission.LeaseID = "another-lease"
	}}
	if _, err := fixture.runner.RunOnce(t.Context()); err == nil || !strings.Contains(err.Error(), "signer changed") {
		t.Fatalf("signer substitution error=%v", err)
	}
	if !fixture.cleaned || fixture.outbox.puts != 0 || fixture.control.submitCalls != 0 {
		t.Fatalf("signer substitution crossed publication boundary: cleaned=%v puts=%d submits=%d", fixture.cleaned, fixture.outbox.puts, fixture.control.submitCalls)
	}
}

func TestRunOnceNoWorkDoesNotAcquireOrSign(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.control.grant = nil
	if _, err := fixture.runner.RunOnce(t.Context()); !errors.Is(err, ErrNoWork) {
		t.Fatalf("empty queue error=%v", err)
	}
	if fixture.acquirer.calls != 0 || fixture.scanEngine.calls != 0 || fixture.control.submitCalls != 0 {
		t.Fatal("empty queue triggered worker side effects")
	}
}

func TestEvidencePolicyTruncatesUTF8WithoutSplitting(t *testing.T) {
	reportValue := model.Report{Findings: []model.Finding{{Evidence: "abc€secret", SemanticFacts: []string{"xy€secret"}}}}
	applyEvidencePolicy(&reportValue, execution.EvidencePolicy{Mode: execution.EvidenceBounded, MaxSnippetBytes: 5})
	if reportValue.Findings[0].Evidence != "abc" || reportValue.Findings[0].SemanticFacts[0] != "xy€" {
		t.Fatalf("UTF-8 evidence was not bounded safely: %+v", reportValue.Findings[0])
	}
}

type fixtureState struct {
	runner     *Runner
	job        execution.ScanJob
	control    *fakeControl
	acquirer   *fakeAcquirer
	scanEngine *fakeEngine
	outbox     *memoryOutbox
	mlPublic   *mldsa65.PublicKey
	edPrivate  ed25519.PrivateKey
	cleaned    bool
}

func workerFixture(t *testing.T, evidence execution.EvidencePolicy) *fixtureState {
	t.Helper()
	// context.WithDeadline uses the process wall clock even though the worker
	// clock is injected. Keep the fixture's relative lease active regardless of
	// when the test suite runs.
	now := time.Now().UTC().Truncate(time.Second)
	commit := strings.Repeat("a", 40)
	job := execution.ScanJob{
		SchemaVersion: execution.JobSchemaVersion, JobID: "job-001", OrganizationID: "org-001",
		RequestedAt: now.Add(-time.Minute), RequestedBy: "user-001", Deadline: now.Add(10 * time.Minute),
		ExecutionMode: execution.ExecutionManaged,
		Asset: execution.AssetContext{ID: "payments", Name: "Payments", Type: "repository", Platform: "GitHub",
			Owner: execution.OwnerSnapshot{DirectoryID: "user-002", Name: "Alex", Email: "alex@example.com", Team: "Payments"}},
		Target: execution.Target{Kind: "repository", Repository: &execution.RepositoryTarget{
			IntegrationID: "github-001", RepositoryID: "example/payments", Ref: "refs/heads/main", CommitSHA: commit,
		}},
		Ruleset: execution.RulesetRef{Name: "default", Version: "1.0.0", Digest: workerDigest},
		Policy:  execution.PolicyRef{Name: "readiness", Version: "1.0.0", Digest: workerDigest}, Evidence: evidence,
	}
	signers := execution.HybridSignatureKeyRefs("ml-key-001", "ed-key-001")
	lease := execution.ResultLease{ID: "lease-001", Attempt: 1, JobID: job.JobID, OrganizationID: job.OrganizationID,
		RunnerID: "runner-001", SignatureProfile: execution.HybridSignatureProfile, Signers: signers,
		AcquiredAt: now, ExpiresAt: now.Add(5 * time.Minute), Active: true}
	var mlSeed [mldsa65.SeedSize]byte
	for index := range mlSeed {
		mlSeed[index] = byte(index + 41)
	}
	mlPublic, mlPrivate := mldsa65.NewKeyFromSeed(&mlSeed)
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x61}, ed25519.SeedSize))
	reportValue := model.Report{
		SchemaVersion: "1.4.0", ToolVersion: "0.24.0", GeneratedAt: now.Add(2 * time.Second), Target: "local-path",
		Asset: model.Asset{ID: job.Asset.ID, Name: job.Asset.Name, Type: job.Asset.Type, Platform: job.Asset.Platform,
			LastScanned: now.Add(2 * time.Second), Owner: &model.Owner{Name: job.Asset.Owner.Name, Email: job.Asset.Owner.Email, Team: job.Asset.Owner.Team}},
		Status: model.Red, Conclusion: "test", Summary: map[model.Status]int{model.Red: 1, model.Yellow: 0, model.Green: 0, model.Gray: 0},
		Findings: []model.Finding{{ID: "finding-001", RuleID: "rsa", RuleVersion: "1", Scanner: "repository", Category: "asymmetric", Algorithm: "RSA", Use: "signing", QuantumRisk: true, Status: model.Red, Confidence: "HIGH", Detector: "test", EvidenceKind: "code", Location: model.Location{File: "main.go", Line: 1}, Evidence: "secret-like source", SemanticFacts: []string{"rsa.Sign(secret)"}, Remediation: "migrate"}},
		CBOM:     []model.Component{}, Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1}, Errors: []model.ScanError{}, Suppressions: []model.Suppression{},
	}
	state := &fixtureState{job: job, mlPublic: mlPublic, edPrivate: edPrivate}
	control := &fakeControl{grant: &LeaseGrant{Job: job, Lease: lease}, now: now.Add(4 * time.Second), cleanupChecked: func() bool { return state.cleaned }}
	acquirer := &fakeAcquirer{result: AcquiredRepository{Path: t.TempDir(), RepositoryID: job.Target.Repository.RepositoryID, CommitSHA: commit, Cleanup: func() error { state.cleaned = true; return nil }}}
	scanEngine := &fakeEngine{report: reportValue}
	outbox := &memoryOutbox{}
	clockValues := []time.Time{now, now.Add(time.Second), now.Add(3 * time.Second)}
	clockIndex := 0
	clock := func() time.Time {
		if clockIndex >= len(clockValues) {
			return clockValues[len(clockValues)-1]
		}
		value := clockValues[clockIndex]
		clockIndex++
		return value
	}
	runner, err := New(Config{RunnerID: "runner-001", Version: "0.24.0", Mode: execution.ExecutionManaged,
		LeaseTTL: 5 * time.Minute, Now: clock, NewID: func() (string, error) { return strings.Repeat("i", 32), nil },
		Control: control, Acquirer: acquirer, Engine: scanEngine,
		Signer: MemoryHybridSigner{MLKeyID: signers[0].KeyID, EdKeyID: signers[1].KeyID, MLPrivate: mlPrivate, EdPrivate: edPrivate}, Outbox: outbox})
	if err != nil {
		t.Fatal(err)
	}
	state.runner, state.control, state.acquirer, state.scanEngine, state.outbox = runner, control, acquirer, scanEngine, outbox
	return state
}
