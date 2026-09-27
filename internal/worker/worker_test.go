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
	policy         execution.LeasedPolicy
	policyErr      error
	policyReads    int
	heartbeat      execution.LeaseHeartbeat
	heartbeats     []execution.LeaseHeartbeat
	heartbeatErr   error
	leaseCalls     int
	heartbeatCalls int
	failureCalls   int
	failures       []execution.JobFailureReport
	submitCalls    int
	submissions    []execution.HybridResultSubmission
	submitErr      error
	cleanupChecked func() bool
	now            time.Time
}

func (control *fakeControl) ResolvePolicy(_ context.Context, _ LeaseGrant) (execution.LeasedPolicy, error) {
	control.policyReads++
	return control.policy, control.policyErr
}

func (control *fakeControl) Lease(_ context.Context, _ LeaseRequest) (*LeaseGrant, error) {
	control.leaseCalls++
	grant := control.grant
	control.grant = nil
	return grant, nil
}

func (control *fakeControl) Heartbeat(_ context.Context, _ HeartbeatRequest) (execution.LeaseHeartbeat, error) {
	control.heartbeatCalls++
	if control.heartbeatErr != nil {
		return execution.LeaseHeartbeat{}, control.heartbeatErr
	}
	if len(control.heartbeats) > 0 {
		value := control.heartbeats[0]
		control.heartbeats = control.heartbeats[1:]
		return value, nil
	}
	return control.heartbeat, nil
}

func (control *fakeControl) ReportFailure(_ context.Context, report execution.JobFailureReport) (execution.JobFailureDecision, error) {
	control.failureCalls++
	control.failures = append(control.failures, report)
	disposition, state := execution.FailureTerminal, execution.JobFailed
	if report.Retryable {
		disposition, state = execution.FailureRetryQueued, execution.JobQueued
	}
	return execution.JobFailureDecision{ReportID: report.ReportID, JobID: report.JobID, Attempt: report.LeaseAttempt,
		Disposition: disposition, JobState: state, RecordedAt: control.now}, nil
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
	result  AcquiredRepository
	calls   int
	request RepositoryAcquisitionRequest
}

func (acquirer *fakeAcquirer) Acquire(_ context.Context, request RepositoryAcquisitionRequest) (AcquiredRepository, error) {
	acquirer.calls++
	acquirer.request = request
	return acquirer.result, nil
}

type fakeEngine struct {
	report  model.Report
	err     error
	started chan struct{}
	block   bool
	calls   int
	target  string
}

func (scanEngine *fakeEngine) ScanRepository(ctx context.Context, request engine.RepositoryRequest) (model.Report, error) {
	scanEngine.calls++
	scanEngine.target = request.Target
	if scanEngine.started != nil {
		close(scanEngine.started)
	}
	if scanEngine.block {
		<-ctx.Done()
		return model.Report{}, ctx.Err()
	}
	return scanEngine.report, scanEngine.err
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
	if fixture.control.leaseCalls != 1 || fixture.control.heartbeatCalls < 1 || fixture.control.submitCalls != 1 || fixture.acquirer.calls != 1 || fixture.scanEngine.calls != 1 || fixture.outbox.puts != 1 || fixture.outbox.deletes != 1 || len(fixture.outbox.pending) != 0 || !fixture.cleaned {
		t.Fatalf("unexpected lifecycle: control=%+v acquirer=%+v engine=%+v outbox=%+v cleaned=%v", fixture.control, fixture.acquirer, fixture.scanEngine, fixture.outbox, fixture.cleaned)
	}
	if fixture.acquirer.request.Target != *fixture.job.Target.Repository || fixture.acquirer.request.Authority.OrganizationID != fixture.job.OrganizationID || fixture.acquirer.request.Authority.RunnerID != "runner-001" || fixture.acquirer.request.Authority.JobID != fixture.job.JobID || fixture.acquirer.request.Authority.LeaseID != "lease-001" || fixture.acquirer.request.Authority.AcquisitionGrant == "" {
		t.Fatalf("acquisition authority was not bound to the lease: %+v", fixture.acquirer.request)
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

func TestRunOnceRetriesExactPendingSubmissionWhenLeaseCheckFails(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.control.submitErr = errors.New("response lost after server acceptance")
	if _, err := fixture.runner.RunOnce(t.Context()); err == nil {
		t.Fatal("expected the first upload response failure")
	}
	if len(fixture.outbox.pending) != 1 {
		t.Fatalf("signed submission was not retained: %+v", fixture.outbox)
	}
	firstJSON, err := json.Marshal(fixture.outbox.pending[0])
	if err != nil {
		t.Fatal(err)
	}
	fixture.control.submitErr = nil
	fixture.control.heartbeatErr = errors.New("lease is closed")
	result, err := fixture.runner.RunOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !result.Retried || fixture.control.leaseCalls != 1 || fixture.control.submitCalls != 2 || len(fixture.outbox.pending) != 0 {
		t.Fatalf("exact pending result was not recovered: result=%+v control=%+v", result, fixture.control)
	}
	secondJSON, err := json.Marshal(fixture.control.submissions[1])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstJSON, secondJSON) {
		t.Fatal("closed-lease recovery changed the randomized signed submission")
	}
}

func TestRunOnceRejectsAcquisitionIdentityAndCleansWorkspace(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.acquirer.result.CommitSHA = strings.Repeat("f", 40)
	result, err := fixture.runner.RunOnce(t.Context())
	if err != nil || result.FailureDisposition != execution.FailureTerminal || result.FailureCode != execution.FailureTargetIdentity {
		t.Fatalf("identity mismatch result=%+v error=%v", result, err)
	}
	if !fixture.cleaned || fixture.scanEngine.calls != 0 || fixture.control.submitCalls != 0 || fixture.outbox.puts != 0 || fixture.control.failureCalls != 1 {
		t.Fatalf("mismatched acquisition escaped boundary: cleaned=%v engine=%d submits=%d", fixture.cleaned, fixture.scanEngine.calls, fixture.control.submitCalls)
	}
}

func TestRunOnceClassifiesCleanupFailureAfterIdentityRejection(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.acquirer.result.CommitSHA = strings.Repeat("f", 40)
	fixture.acquirer.result.Cleanup = func() error { return errors.New("workspace cleanup failed") }
	result, err := fixture.runner.RunOnce(t.Context())
	if err != nil || result.FailureDisposition != execution.FailureRetryQueued || result.FailureCode != execution.FailureCleanup {
		t.Fatalf("cleanup failure result=%+v error=%v", result, err)
	}
	if fixture.scanEngine.calls != 0 || fixture.control.failureCalls != 1 || fixture.control.failures[0].Stage != execution.FailureStageCleanup {
		t.Fatalf("cleanup failure was not isolated: engine=%d failures=%+v", fixture.scanEngine.calls, fixture.control.failures)
	}
}

func TestRunOnceRejectsSignerAuthoritySubstitutionBeforeOutboxOrUpload(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.runner.config.Signer = mutatingSigner{HybridSigner: fixture.runner.config.Signer, mutate: func(submission *execution.HybridResultSubmission) {
		submission.LeaseID = "another-lease"
	}}
	result, err := fixture.runner.RunOnce(t.Context())
	if err != nil || result.FailureDisposition != execution.FailureTerminal || result.FailureCode != execution.FailureSigning {
		t.Fatalf("signer substitution result=%+v error=%v", result, err)
	}
	if !fixture.cleaned || fixture.outbox.puts != 0 || fixture.control.submitCalls != 0 || fixture.control.failureCalls != 1 {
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

func TestRunOnceHeartbeatCancellationStopsActiveScanWithoutFailureReport(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.runner.config.HeartbeatInterval = 100 * time.Millisecond
	fixture.scanEngine.started, fixture.scanEngine.block = make(chan struct{}), true
	active := fixture.control.heartbeat
	cancelled := active
	cancelled.Active, cancelled.CancelRequested, cancelled.JobState = false, true, execution.JobCancelled
	fixture.control.heartbeats = []execution.LeaseHeartbeat{active, cancelled}
	result, err := fixture.runner.RunOnce(t.Context())
	if err != nil || result.FailureDisposition != execution.FailureCancelled || result.JobID != fixture.job.JobID {
		t.Fatalf("cancellation result=%+v error=%v", result, err)
	}
	if fixture.control.heartbeatCalls < 2 || fixture.control.failureCalls != 0 || fixture.control.submitCalls != 0 || !fixture.cleaned {
		t.Fatalf("cancellation crossed wrong boundary: control=%+v cleaned=%v", fixture.control, fixture.cleaned)
	}
}

func TestRunOnceReportsOnlySafeScanFailureClassification(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.scanEngine.err = errors.New("provider secret PRIVATE KEY /customer/repository")
	result, err := fixture.runner.RunOnce(t.Context())
	if err != nil || result.FailureDisposition != execution.FailureRetryQueued || result.FailureCode != execution.FailureScan {
		t.Fatalf("failure result=%+v error=%v", result, err)
	}
	if fixture.control.failureCalls != 1 || len(fixture.control.failures) != 1 || fixture.control.failures[0].Stage != execution.FailureStageScan || fixture.control.failures[0].Code != execution.FailureScan || !fixture.control.failures[0].Retryable {
		t.Fatalf("unsafe or incorrect failure report: %+v", fixture.control.failures)
	}
	body, err := json.Marshal(fixture.control.failures[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "PRIVATE KEY") || strings.Contains(string(body), "/customer/") {
		t.Fatalf("raw scanner error crossed control-plane boundary: %s", body)
	}
}

func TestRunOnceClassifiesOperatorRuntimeLimit(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.scanEngine.block = true
	fixture.runner.config.Now = func() time.Time { return time.Now().UTC() }
	fixture.runner.config.Resources.MaxJobRuntime = 100 * time.Millisecond
	result, err := fixture.runner.RunOnce(t.Context())
	if err != nil || result.FailureDisposition != execution.FailureRetryQueued || result.FailureCode != execution.FailureRuntimeExceeded {
		t.Fatalf("runtime-limit result=%+v error=%v", result, err)
	}
	if fixture.control.failureCalls != 1 || fixture.control.failures[0].Stage != execution.FailureStageResource || fixture.control.failures[0].Code != execution.FailureRuntimeExceeded {
		t.Fatalf("runtime limit was not safely classified: %+v", fixture.control.failures)
	}
}

func TestEvidencePolicyTruncatesUTF8WithoutSplitting(t *testing.T) {
	reportValue := model.Report{Findings: []model.Finding{{Evidence: "abc€secret", SemanticFacts: []string{"xy€secret"}}}}
	applyEvidencePolicy(&reportValue, execution.EvidencePolicy{Mode: execution.EvidenceBounded, MaxSnippetBytes: 5})
	if reportValue.Findings[0].Evidence != "abc" || reportValue.Findings[0].SemanticFacts[0] != "xy€" {
		t.Fatalf("UTF-8 evidence was not bounded safely: %+v", reportValue.Findings[0])
	}
}

func TestMetadataOnlyEvidenceRetainsTypedCryptographicParameters(t *testing.T) {
	reportValue := model.Report{Findings: []model.Finding{{Evidence: "rsa.GenerateKey(secret, 3072)", SemanticFacts: []string{"rsa.GenerateKey(secret, 3072)"},
		Parameters: &model.CryptographicParameters{KeySizeBits: 3072, EstimatedSecurityStrengthBits: 128, Operation: model.OperationKeyGeneration, OperationConfidence: "HIGH"}}}}
	applyEvidencePolicy(&reportValue, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	finding := reportValue.Findings[0]
	if finding.Evidence != "" || len(finding.SemanticFacts) != 0 || finding.Parameters == nil || finding.Parameters.KeySizeBits != 3072 || finding.Parameters.EstimatedSecurityStrengthBits != 128 {
		t.Fatalf("metadata-only typed parameters were lost or raw evidence survived: %+v", finding)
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
	control := &fakeControl{grant: &LeaseGrant{Job: job, Lease: lease, AcquisitionGrant: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}, now: now.Add(4 * time.Second), cleanupChecked: func() bool { return state.cleaned },
		heartbeat: execution.LeaseHeartbeat{JobID: job.JobID, LeaseID: lease.ID, LeaseAttempt: lease.Attempt,
			ExpiresAt: lease.ExpiresAt, Active: true, JobState: execution.JobRunning}}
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
		LeaseTTL: 5 * time.Minute, HeartbeatInterval: time.Second, Now: clock, NewID: func() (string, error) { return strings.Repeat("i", 32), nil },
		Control: control, Acquirer: acquirer, Engine: scanEngine,
		Signer: MemoryHybridSigner{MLKeyID: signers[0].KeyID, EdKeyID: signers[1].KeyID, MLPrivate: mlPrivate, EdPrivate: edPrivate}, Outbox: outbox})
	if err != nil {
		t.Fatal(err)
	}
	state.runner, state.control, state.acquirer, state.scanEngine, state.outbox = runner, control, acquirer, scanEngine, outbox
	return state
}
