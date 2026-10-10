// Package worker binds authenticated control-plane leases to isolated target
// acquisition, the reusable deterministic engine, hybrid signing, and durable
// result publication. Provider credentials and private keys stay behind
// injected interfaces and never enter jobs, reports, or logs.
package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/providerauth"
)

var (
	ErrNoWork       = errors.New("worker: no work available")
	ErrJobCancelled = errors.New("worker: job cancelled by control plane")
	ErrLeaseLost    = errors.New("worker: lease is no longer active")
)

type LeaseRequest struct {
	RunnerVersion                  string
	ExecutionMode                  execution.ExecutionMode
	SignatureProfile               string
	Signers                        [2]execution.SignatureKeyRef
	TTL                            time.Duration
	PolicyResultSchemaVersion      string
	NPMReconciliationSchemaVersion string
	SourceContextSchemaVersion     string
}

type LeaseGrant struct {
	Job              execution.ScanJob
	Lease            execution.ResultLease
	AcquisitionGrant string
}

type HeartbeatRequest struct {
	JobID        string
	LeaseID      string
	LeaseAttempt uint64
	TTL          time.Duration
}

type ControlPlane interface {
	Lease(context.Context, LeaseRequest) (*LeaseGrant, error)
	ResolvePolicy(context.Context, LeaseGrant) (execution.LeasedPolicy, error)
	Heartbeat(context.Context, HeartbeatRequest) (execution.LeaseHeartbeat, error)
	ReportFailure(context.Context, execution.JobFailureReport) (execution.JobFailureDecision, error)
	Submit(context.Context, execution.HybridResultSubmission) (execution.AcceptanceDecision, error)
}

type AcquiredRepository struct {
	Path         string
	RepositoryID string
	CommitSHA    string
	Cleanup      func() error
}

// RepositoryAcquirer resolves a governed integration reference without
// accepting a URL, credential, or local path from the job. Implementations own
// credential resolution and must return a private, immutable materialization.
type RepositoryAcquirer interface {
	Acquire(context.Context, RepositoryAcquisitionRequest) (AcquiredRepository, error)
}

type RepositoryEngine interface {
	ScanRepository(context.Context, engine.RepositoryRequest) (model.Report, error)
}

// HybridSigner is the private-key custody boundary. Implementations may use a
// KMS, HSM, Vault, or an explicitly local development key; the worker never
// asks for or serializes private key bytes.
type HybridSigner interface {
	Signers() [2]execution.SignatureKeyRef
	Sign(context.Context, string, uint64, string, time.Time, execution.ScanResultEnvelope) (execution.HybridResultSubmission, error)
}

// Outbox makes upload retry crash-safe. Put must durably persist the exact
// signed object before Submit begins. Pending must return previously stored
// objects without re-signing them.
type Outbox interface {
	Pending(context.Context) ([]execution.HybridResultSubmission, error)
	Put(context.Context, execution.HybridResultSubmission) error
	Delete(context.Context, string, string) error
}

type Config struct {
	RunnerID          string
	Version           string
	Mode              execution.ExecutionMode
	LeaseTTL          time.Duration
	HeartbeatInterval time.Duration
	Resources         ResourcePolicy
	Now               func() time.Time
	NewID             func() (string, error)
	Control           ControlPlane
	Acquirer          RepositoryAcquirer
	Engine            RepositoryEngine
	Signer            HybridSigner
	Outbox            Outbox
}

type Runner struct {
	config  Config
	signers [2]execution.SignatureKeyRef
}

type RunResult struct {
	JobID              string
	Status             execution.AcceptanceStatus
	Receipt            execution.ResultReceipt
	Retried            bool
	FailureDisposition execution.FailureDisposition
	FailureCode        execution.FailureCode
}

func New(config Config) (*Runner, error) {
	if config.Resources == (ResourcePolicy{}) {
		config.Resources = DefaultResourcePolicy()
	}
	if err := config.Resources.validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(config.RunnerID) == "" || strings.TrimSpace(config.Version) == "" {
		return nil, errors.New("worker: runner ID and version are required")
	}
	if config.Mode != execution.ExecutionManaged && config.Mode != execution.ExecutionConnector && config.Mode != execution.ExecutionCI {
		return nil, errors.New("worker: supported execution mode is required")
	}
	if config.LeaseTTL < 30*time.Second || config.LeaseTTL > time.Hour {
		return nil, errors.New("worker: lease TTL must be between 30 seconds and 1 hour")
	}
	if config.HeartbeatInterval < 100*time.Millisecond || config.HeartbeatInterval >= config.LeaseTTL/2 {
		return nil, errors.New("worker: heartbeat interval must be at least 100 milliseconds and less than half the lease TTL")
	}
	if config.Now == nil || config.NewID == nil || config.Control == nil || config.Acquirer == nil || config.Engine == nil || config.Signer == nil || config.Outbox == nil {
		return nil, errors.New("worker: clock, ID source, control plane, acquirer, engine, signer, and outbox are required")
	}
	signers := config.Signer.Signers()
	if err := execution.ValidateHybridSignatureKeyRefs(execution.HybridSignatureProfile, signers[:]); err != nil {
		return nil, fmt.Errorf("worker: signer configuration: %w", err)
	}
	return &Runner{config: config, signers: signers}, nil
}

// RunOnce retries one durable pending submission before asking for new work.
// This preserves the exact randomized ML-DSA signature across process or
// network failures and prevents accidental re-signing under an idempotency key.
func (runner *Runner) RunOnce(ctx context.Context) (RunResult, error) {
	if err := ctx.Err(); err != nil {
		return RunResult{}, err
	}
	if result, ok, err := runner.retryPending(ctx); err != nil || ok {
		return result, err
	}
	grant, err := runner.config.Control.Lease(ctx, LeaseRequest{
		RunnerVersion: runner.config.Version, ExecutionMode: runner.config.Mode,
		SignatureProfile: execution.HybridSignatureProfile, Signers: runner.signers, TTL: runner.config.LeaseTTL,
		PolicyResultSchemaVersion:      "1.3.0",
		NPMReconciliationSchemaVersion: "1.0.0",
	})
	if err != nil {
		return RunResult{}, fmt.Errorf("worker: lease: %w", err)
	}
	if grant == nil {
		return RunResult{}, ErrNoWork
	}
	if err := runner.validateGrant(*grant); err != nil {
		return RunResult{}, err
	}
	return runner.executeGrant(ctx, *grant)
}

func (runner *Runner) retryPending(ctx context.Context) (RunResult, bool, error) {
	pending, err := runner.config.Outbox.Pending(ctx)
	if err != nil {
		return RunResult{}, false, fmt.Errorf("worker: load pending result: %w", err)
	}
	if len(pending) == 0 {
		return RunResult{}, false, nil
	}
	submission := pending[0]
	encoded, err := json.Marshal(submission)
	if err != nil {
		return RunResult{}, true, fmt.Errorf("worker: encode pending result: %w", err)
	}
	parsed, err := execution.ParseHybridResultSubmission(encoded)
	if err != nil {
		return RunResult{}, true, fmt.Errorf("worker: invalid pending result: %w", err)
	}
	if parsed.Envelope.Runner.ID != runner.config.RunnerID || parsed.Envelope.Runner.Version != runner.config.Version || parsed.Envelope.Runner.Mode != runner.config.Mode || parsed.SignatureProfile != execution.HybridSignatureProfile || execution.HybridSignatureKeyRefs(parsed.Signatures[0].KeyID, parsed.Signatures[1].KeyID) != runner.signers {
		return RunResult{}, true, errors.New("worker: pending result does not belong to this runner and signer profile")
	}
	heartbeat, err := runner.heartbeat(ctx, HeartbeatRequest{JobID: parsed.Envelope.JobID, LeaseID: parsed.LeaseID,
		LeaseAttempt: parsed.LeaseAttempt, TTL: runner.config.LeaseTTL})
	if err == nil && (heartbeat.CancelRequested || heartbeat.JobState == execution.JobCancelled) {
		if err := runner.config.Outbox.Delete(ctx, parsed.Envelope.JobID, parsed.IdempotencyKey); err != nil {
			return RunResult{}, true, fmt.Errorf("worker: remove cancelled pending result: %w", err)
		}
		return RunResult{JobID: parsed.Envelope.JobID, FailureDisposition: execution.FailureCancelled}, true, nil
	}
	// A closed lease may mean the control plane accepted the prior upload but
	// its response was lost. Always retry the exact signed object unless the
	// heartbeat positively confirms cancellation; duplicate acceptance is the
	// authoritative recovery signal.
	result, publishErr := runner.publish(ctx, parsed, true)
	if publishErr != nil && err != nil {
		return RunResult{}, true, fmt.Errorf("worker: pending lease check and exact upload retry failed: %w", publishErr)
	}
	return result, true, publishErr
}

func (runner *Runner) executeGrant(ctx context.Context, grant LeaseGrant) (RunResult, error) {
	if !grant.Job.Deadline.After(runner.now()) {
		return RunResult{}, errors.New("worker: lease or job deadline has already passed")
	}
	session, err := runner.startLeaseSession(ctx, grant)
	if err != nil {
		if errors.Is(err, ErrJobCancelled) {
			return RunResult{JobID: grant.Job.JobID, FailureDisposition: execution.FailureCancelled}, nil
		}
		return RunResult{}, err
	}
	defer session.stop()
	jobContext := session.context
	var leasedPolicy *execution.LeasedPolicy
	if grant.Job.SchemaVersion == execution.PolicyJobSchemaVersion || grant.Job.SchemaVersion == execution.NPMJobSchemaVersion {
		actualDigest, err := cryptodb.EmbeddedDigestWithAlgorithm(contentdigest.SHA256)
		if err != nil || actualDigest != grant.Job.Ruleset.Digest {
			return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageConstruct, execution.FailureResultInvalid, false, errors.New("worker: job ruleset does not match embedded rules"))
		}
		actualRules, err := cryptodb.Load()
		if err != nil || actualRules.Version != grant.Job.Ruleset.Version {
			return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageConstruct, execution.FailureResultInvalid, false, errors.New("worker: job ruleset version does not match embedded rules"))
		}
		resolved, err := runner.config.Control.ResolvePolicy(jobContext, grant)
		if err != nil || execution.ValidateLeasedPolicy(resolved, grant.Job, grant.Lease, time.Now().UTC()) != nil {
			return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageConstruct, execution.FailureResultInvalid, true, execution.ErrPolicyRead)
		}
		if err := policyeval.PreflightHosted(jobContext, resolved.Profile, resolved.RegistryDigest, runner.config.Version, grant.Job.SchemaVersion, grant.Job.Ruleset.Digest, time.Now().UTC()); err != nil {
			return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageConstruct, execution.FailureResultInvalid, false, err)
		}
		leasedPolicy = &resolved
	}

	target := *grant.Job.Target.Repository
	authority := providerauth.RepositoryAuthority{OrganizationID: grant.Job.OrganizationID, RunnerID: runner.config.RunnerID,
		JobID: grant.Job.JobID, LeaseID: grant.Lease.ID, LeaseAttempt: grant.Lease.Attempt,
		CommitSHA: target.CommitSHA, AcquisitionGrant: grant.AcquisitionGrant}
	acquired, err := runner.config.Acquirer.Acquire(jobContext, RepositoryAcquisitionRequest{Target: target, Authority: authority})
	if err != nil {
		return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageAcquire, execution.FailureTargetAcquisition, true, err)
	}
	if err := validateAcquiredRepository(acquired, *grant.Job.Target.Repository); err != nil {
		if acquired.Cleanup != nil {
			if cleanupErr := acquired.Cleanup(); cleanupErr != nil {
				return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageCleanup, execution.FailureCleanup, true, cleanupErr)
			}
		}
		return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageAcquire, execution.FailureTargetIdentity, false, err)
	}

	startedAt := runner.now()
	reportValue, scanErr := runner.config.Engine.ScanRepository(jobContext, engine.RepositoryRequest{
		Target:                   acquired.Path,
		Asset:                    assetForJob(grant.Job.Asset),
		RequireNPMReconciliation: grant.Job.SchemaVersion == execution.NPMJobSchemaVersion,
	})
	cleanupErr := acquired.Cleanup()
	if cleanupErr != nil {
		return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageCleanup, execution.FailureCleanup, true, cleanupErr)
	}
	if scanErr != nil {
		return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageScan, execution.FailureScan, true, scanErr)
	}
	if err := jobContext.Err(); err != nil {
		return runner.handleContextEnd(ctx, session, grant)
	}

	reportValue.Target = grant.Job.Target.Repository.RepositoryID + "@" + grant.Job.Target.Repository.CommitSHA
	applyEvidencePolicy(&reportValue, grant.Job.Evidence)
	completedAt := runner.now()
	var policyDecision *policyeval.Result
	resultSchema := execution.ResultSchemaVersion
	if leasedPolicy != nil {
		if !completedAt.Before(leasedPolicy.ExpiresAt) {
			return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageConstruct, execution.FailureResultInvalid, false, execution.ErrPolicyRead)
		}
		decision, err := policyeval.EvaluateHosted(jobContext, policyeval.Request{Profile: leasedPolicy.Profile, ExpectedProfileDigest: leasedPolicy.RegistryDigest, Report: reportValue, At: reportValue.GeneratedAt}, grant.Job.SchemaVersion, grant.Job.Ruleset.Digest, grant.Job.Ruleset.Version)
		if err != nil {
			return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageConstruct, execution.FailureResultInvalid, false, err)
		}
		policyDecision = &decision
		resultSchema = execution.PolicyResultSchemaVersion
	}
	outcome := execution.OutcomeCompleted
	if len(reportValue.Errors) > 0 {
		outcome = execution.OutcomePartial
	}
	envelope := execution.ScanResultEnvelope{
		SchemaVersion: resultSchema, JobID: grant.Job.JobID, OrganizationID: grant.Job.OrganizationID,
		AssetID: grant.Job.Asset.ID, Outcome: outcome,
		Runner:    execution.RunnerIdentity{ID: runner.config.RunnerID, Version: runner.config.Version, Mode: runner.config.Mode},
		StartedAt: startedAt, CompletedAt: completedAt,
		Target:  execution.TargetIdentity{Kind: "repository", RepositoryID: acquired.RepositoryID, CommitSHA: acquired.CommitSHA},
		Ruleset: grant.Job.Ruleset, Policy: grant.Job.Policy, PolicyDecision: policyDecision, Evidence: grant.Job.Evidence, Report: reportValue,
	}
	if err := execution.ValidateResultForJob(grant.Job, envelope); err != nil {
		return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageConstruct, execution.FailureResultInvalid, false, err)
	}
	if leasedPolicy != nil {
		encoded, err := json.Marshal(envelope)
		// Leave room for the existing hybrid signature wrapper under the
		// default 2 MiB API body limit; never queue a known-oversized result.
		if err != nil || len(encoded) > (2<<20)-(16<<10) {
			return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageConstruct, execution.FailureResultInvalid, false, errors.New("worker: policy-bound result exceeds transport budget"))
		}
	}
	idempotencyKey, err := runner.config.NewID()
	if err != nil {
		return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageConstruct, execution.FailureResultInvalid, true, err)
	}
	submission, err := runner.config.Signer.Sign(jobContext, grant.Lease.ID, grant.Lease.Attempt, idempotencyKey, completedAt, envelope)
	if err != nil {
		return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageSign, execution.FailureSigning, !errors.Is(err, ErrCustodyProviderResponse), err)
	}
	if err := validateSignedSubmission(submission, grant.Lease, idempotencyKey, completedAt, envelope, runner.signers); err != nil {
		return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageSign, execution.FailureSigning, false, err)
	}
	if err := runner.config.Outbox.Put(jobContext, submission); err != nil {
		return runner.handleExecutionFailure(ctx, session, grant, execution.FailureStageOutbox, execution.FailureOutbox, true, err)
	}
	result, publishErr := runner.publish(jobContext, submission, false)
	if publishErr != nil {
		return RunResult{}, publishErr
	}
	// publish has already validated the receiver's positive receipt and removed
	// the exact outbox item. Closing the accepted lease can race a final heartbeat;
	// its late error cannot undo acknowledged completion. Before this point all
	// heartbeat/publish/receipt/outbox failures still fail closed or retain retry.
	_ = session.stop()
	return result, nil
}

type leaseSession struct {
	context        context.Context
	cancel         context.CancelCauseFunc
	cancelDeadline context.CancelFunc
	stopHeartbeat  context.CancelFunc
	done           chan error
	once           sync.Once
	stopErr        error
}

func (runner *Runner) startLeaseSession(parent context.Context, grant LeaseGrant) (*leaseSession, error) {
	heartbeat, err := runner.heartbeat(parent, HeartbeatRequest{JobID: grant.Job.JobID, LeaseID: grant.Lease.ID,
		LeaseAttempt: grant.Lease.Attempt, TTL: runner.config.LeaseTTL})
	if err != nil {
		return nil, fmt.Errorf("worker: initial lease heartbeat: %w", err)
	}
	if heartbeat.CancelRequested || heartbeat.JobState == execution.JobCancelled {
		return nil, ErrJobCancelled
	}
	if !heartbeat.Active {
		return nil, ErrLeaseLost
	}
	deadline, deadlineCause := grant.Job.Deadline, error(context.DeadlineExceeded)
	if resourceDeadline := time.Now().UTC().Add(runner.config.Resources.MaxJobRuntime); resourceDeadline.Before(deadline) {
		deadline, deadlineCause = resourceDeadline, ErrJobRuntimeExceeded
	}
	deadlineContext, cancelDeadline := context.WithDeadlineCause(parent, deadline, deadlineCause)
	jobContext, cancel := context.WithCancelCause(deadlineContext)
	heartbeatContext, stopHeartbeat := context.WithCancel(parent)
	session := &leaseSession{context: jobContext, cancel: cancel, cancelDeadline: cancelDeadline, stopHeartbeat: stopHeartbeat, done: make(chan error, 1)}
	go func() {
		ticker := time.NewTicker(runner.config.HeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-heartbeatContext.Done():
				session.done <- heartbeatContext.Err()
				return
			case <-ticker.C:
				value, err := runner.heartbeat(heartbeatContext, HeartbeatRequest{JobID: grant.Job.JobID, LeaseID: grant.Lease.ID,
					LeaseAttempt: grant.Lease.Attempt, TTL: runner.config.LeaseTTL})
				if err != nil {
					wrapped := fmt.Errorf("worker: lease heartbeat failed: %w", err)
					cancel(wrapped)
					session.done <- wrapped
					return
				}
				if value.CancelRequested || value.JobState == execution.JobCancelled {
					cancel(ErrJobCancelled)
					session.done <- ErrJobCancelled
					return
				}
				if !value.Active {
					cancel(ErrLeaseLost)
					session.done <- ErrLeaseLost
					return
				}
			}
		}
	}()
	return session, nil
}

func (session *leaseSession) stop() error {
	session.once.Do(func() {
		session.stopHeartbeat()
		session.stopErr = <-session.done
		session.cancel(context.Canceled)
		session.cancelDeadline()
	})
	return session.stopErr
}

func (runner *Runner) heartbeat(ctx context.Context, request HeartbeatRequest) (execution.LeaseHeartbeat, error) {
	heartbeat, err := runner.config.Control.Heartbeat(ctx, request)
	if err != nil {
		return execution.LeaseHeartbeat{}, err
	}
	if heartbeat.JobID != request.JobID || heartbeat.LeaseID != request.LeaseID || heartbeat.LeaseAttempt != request.LeaseAttempt || heartbeat.ExpiresAt.IsZero() {
		return execution.LeaseHeartbeat{}, errors.New("worker: control plane returned a heartbeat for another lease")
	}
	return heartbeat, nil
}

func (runner *Runner) handleContextEnd(parent context.Context, session *leaseSession, grant LeaseGrant) (RunResult, error) {
	cause := context.Cause(session.context)
	if errors.Is(cause, ErrJobRuntimeExceeded) {
		return runner.handleExecutionFailure(parent, session, grant, execution.FailureStageResource, execution.FailureRuntimeExceeded, true, cause)
	}
	_ = session.stop()
	if errors.Is(cause, ErrJobCancelled) {
		return RunResult{JobID: grant.Job.JobID, FailureDisposition: execution.FailureCancelled}, nil
	}
	if cause != nil {
		return RunResult{}, cause
	}
	return RunResult{}, context.Canceled
}

func (runner *Runner) handleExecutionFailure(parent context.Context, session *leaseSession, grant LeaseGrant, stage execution.FailureStage, code execution.FailureCode, retryable bool, _ error) (RunResult, error) {
	cause := context.Cause(session.context)
	stopErr := session.stop()
	if errors.Is(cause, ErrJobCancelled) || errors.Is(stopErr, ErrJobCancelled) {
		return RunResult{JobID: grant.Job.JobID, FailureDisposition: execution.FailureCancelled}, nil
	}
	if errors.Is(cause, ErrJobRuntimeExceeded) {
		stage, code, retryable = execution.FailureStageResource, execution.FailureRuntimeExceeded, true
	} else if cause != nil && !errors.Is(cause, context.Canceled) {
		return RunResult{}, cause
	}
	if stopErr != nil && !errors.Is(stopErr, context.Canceled) {
		return RunResult{}, stopErr
	}
	if err := parent.Err(); err != nil {
		return RunResult{}, err
	}
	reportID, err := runner.config.NewID()
	if err != nil {
		return RunResult{}, errors.New("worker: create failure report id")
	}
	report := execution.JobFailureReport{ReportID: reportID, JobID: grant.Job.JobID, LeaseID: grant.Lease.ID,
		LeaseAttempt: grant.Lease.Attempt, Stage: stage, Code: code, Retryable: retryable}
	decision, err := runner.config.Control.ReportFailure(parent, report)
	if err != nil {
		return RunResult{}, fmt.Errorf("worker: report classified job failure: %w", err)
	}
	if decision.ReportID != report.ReportID || decision.JobID != report.JobID || decision.Attempt != report.LeaseAttempt || decision.RecordedAt.IsZero() {
		return RunResult{}, errors.New("worker: control plane returned a failure decision for another attempt")
	}
	return RunResult{JobID: report.JobID, FailureDisposition: decision.Disposition, FailureCode: code}, nil
}

func validateSignedSubmission(submission execution.HybridResultSubmission, lease execution.ResultLease, idempotencyKey string, signedAt time.Time, envelope execution.ScanResultEnvelope, signers [2]execution.SignatureKeyRef) error {
	encoded, err := json.Marshal(submission)
	if err != nil {
		return fmt.Errorf("worker: encode signer result: %w", err)
	}
	parsed, err := execution.ParseHybridResultSubmission(encoded)
	if err != nil {
		return fmt.Errorf("worker: signer returned an invalid submission: %w", err)
	}
	expectedEnvelope, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("worker: encode authorized result envelope: %w", err)
	}
	returnedEnvelope, err := json.Marshal(parsed.Envelope)
	if err != nil {
		return fmt.Errorf("worker: encode signer result envelope: %w", err)
	}
	returnedSigners := execution.HybridSignatureKeyRefs(parsed.Signatures[0].KeyID, parsed.Signatures[1].KeyID)
	if parsed.LeaseID != lease.ID || parsed.LeaseAttempt != lease.Attempt || parsed.IdempotencyKey != idempotencyKey || !parsed.SignedAt.Equal(signedAt) || parsed.SignatureProfile != execution.HybridSignatureProfile || returnedSigners != signers || !bytes.Equal(returnedEnvelope, expectedEnvelope) {
		return errors.New("worker: signer changed the authorized lease, result, or signer pair")
	}
	return nil
}

func (runner *Runner) publish(ctx context.Context, submission execution.HybridResultSubmission, retried bool) (RunResult, error) {
	decision, err := runner.config.Control.Submit(ctx, submission)
	if err != nil {
		return RunResult{}, fmt.Errorf("worker: submit signed result: %w", err)
	}
	if err := validateReceipt(decision, submission); err != nil {
		return RunResult{}, err
	}
	if err := runner.config.Outbox.Delete(ctx, submission.Envelope.JobID, submission.IdempotencyKey); err != nil {
		return RunResult{}, fmt.Errorf("worker: remove accepted result from outbox: %w", err)
	}
	return RunResult{JobID: submission.Envelope.JobID, Status: decision.Status, Receipt: decision.Receipt, Retried: retried}, nil
}

func (runner *Runner) validateGrant(grant LeaseGrant) error {
	if err := execution.ValidateJob(grant.Job); err != nil {
		return fmt.Errorf("worker: invalid leased job: %w", err)
	}
	lease := grant.Lease
	if grant.Job.SchemaVersion == execution.SourceContextJobSchemaVersion {
		if err := execution.ValidateSourceContextLeaseCapability(grant.Job, lease); err != nil {
			return fmt.Errorf("worker: invalid source-context lease: %w", err)
		}
		return errors.New("worker: report 1.7 issuance is disabled")
	}
	if lease.SourceContextCapability != nil {
		return errors.New("worker: legacy job cannot carry source-context lease authority")
	}
	if grant.Job.ExecutionMode != runner.config.Mode || lease.JobID != grant.Job.JobID || lease.OrganizationID != grant.Job.OrganizationID || lease.RunnerID != runner.config.RunnerID || !lease.Active || lease.Attempt == 0 || lease.SignatureProfile != execution.HybridSignatureProfile || lease.Signers != runner.signers || !lease.ExpiresAt.After(lease.AcquiredAt) {
		return errors.New("worker: leased job authority, mode, signer pair, or lifecycle is invalid")
	}
	if grant.Job.Target.Kind != "repository" || grant.Job.Target.Repository == nil {
		return errors.New("worker: this worker slice supports repository jobs only")
	}
	target := grant.Job.Target.Repository
	authority := providerauth.RepositoryAuthority{OrganizationID: grant.Job.OrganizationID, RunnerID: runner.config.RunnerID,
		JobID: grant.Job.JobID, LeaseID: lease.ID, LeaseAttempt: lease.Attempt, CommitSHA: target.CommitSHA,
		AcquisitionGrant: grant.AcquisitionGrant}
	if providerauth.ValidateAuthority(authority) != nil {
		return errors.New("worker: lease does not contain a valid repository acquisition capability")
	}
	return nil
}

func validateAcquiredRepository(acquired AcquiredRepository, target execution.RepositoryTarget) error {
	if acquired.Cleanup == nil || acquired.RepositoryID != target.RepositoryID || acquired.CommitSHA != target.CommitSHA {
		return errors.New("worker: acquired repository identity does not match the lease")
	}
	if !filepath.IsAbs(acquired.Path) {
		return errors.New("worker: acquired repository path must be absolute")
	}
	clean := filepath.Clean(acquired.Path)
	info, err := os.Lstat(clean)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("worker: acquired repository root must be an existing canonical non-symlink path")
	}
	return nil
}

func validateReceipt(decision execution.AcceptanceDecision, submission execution.HybridResultSubmission) error {
	signers := execution.HybridSignatureKeyRefs(submission.Signatures[0].KeyID, submission.Signatures[1].KeyID)
	receipt := decision.Receipt
	if decision.Status != execution.AcceptanceNew && decision.Status != execution.AcceptanceDuplicate {
		return errors.New("worker: control plane returned an unsupported acceptance status")
	}
	if receipt.JobID != submission.Envelope.JobID || receipt.OrganizationID != submission.Envelope.OrganizationID || receipt.RunnerID != submission.Envelope.Runner.ID || receipt.LeaseID != submission.LeaseID || receipt.LeaseAttempt != submission.LeaseAttempt || receipt.IdempotencyKey != submission.IdempotencyKey || receipt.Outcome != submission.Envelope.Outcome || receipt.SignatureProfile != execution.HybridSignatureProfile || receipt.Signers != signers || receipt.KeyID != "" || receipt.SubmissionDigest == "" || receipt.EnvelopeDigest == "" || receipt.AcceptedAt.IsZero() {
		return errors.New("worker: control-plane receipt does not match the signed submission")
	}
	return nil
}

func assetForJob(asset execution.AssetContext) model.Asset {
	return model.Asset{ID: asset.ID, Name: asset.Name, Type: asset.Type, Platform: asset.Platform,
		Owner: &model.Owner{Name: asset.Owner.Name, Email: asset.Owner.Email, Team: asset.Owner.Team}}
}

func (runner *Runner) now() time.Time {
	return runner.config.Now().UTC()
}
