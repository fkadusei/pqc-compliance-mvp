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
	"time"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
)

var ErrNoWork = errors.New("worker: no work available")

type LeaseRequest struct {
	RunnerVersion    string
	ExecutionMode    execution.ExecutionMode
	SignatureProfile string
	Signers          [2]execution.SignatureKeyRef
	TTL              time.Duration
}

type LeaseGrant struct {
	Job   execution.ScanJob
	Lease execution.ResultLease
}

type ControlPlane interface {
	Lease(context.Context, LeaseRequest) (*LeaseGrant, error)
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
	Acquire(context.Context, execution.RepositoryTarget) (AcquiredRepository, error)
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
	RunnerID string
	Version  string
	Mode     execution.ExecutionMode
	LeaseTTL time.Duration
	Now      func() time.Time
	NewID    func() (string, error)
	Control  ControlPlane
	Acquirer RepositoryAcquirer
	Engine   RepositoryEngine
	Signer   HybridSigner
	Outbox   Outbox
}

type Runner struct {
	config  Config
	signers [2]execution.SignatureKeyRef
}

type RunResult struct {
	JobID   string
	Status  execution.AcceptanceStatus
	Receipt execution.ResultReceipt
	Retried bool
}

func New(config Config) (*Runner, error) {
	if strings.TrimSpace(config.RunnerID) == "" || strings.TrimSpace(config.Version) == "" {
		return nil, errors.New("worker: runner ID and version are required")
	}
	if config.Mode != execution.ExecutionManaged && config.Mode != execution.ExecutionConnector && config.Mode != execution.ExecutionCI {
		return nil, errors.New("worker: supported execution mode is required")
	}
	if config.LeaseTTL < 30*time.Second || config.LeaseTTL > time.Hour {
		return nil, errors.New("worker: lease TTL must be between 30 seconds and 1 hour")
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
	result, err := runner.publish(ctx, parsed, true)
	return result, true, err
}

func (runner *Runner) executeGrant(ctx context.Context, grant LeaseGrant) (RunResult, error) {
	deadline := grant.Lease.ExpiresAt
	if grant.Job.Deadline.Before(deadline) {
		deadline = grant.Job.Deadline
	}
	if !deadline.After(runner.now()) {
		return RunResult{}, errors.New("worker: lease or job deadline has already passed")
	}
	jobContext, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	acquired, err := runner.config.Acquirer.Acquire(jobContext, *grant.Job.Target.Repository)
	if err != nil {
		return RunResult{}, fmt.Errorf("worker: acquire repository: %w", err)
	}
	if err := validateAcquiredRepository(acquired, *grant.Job.Target.Repository); err != nil {
		if acquired.Cleanup != nil {
			_ = acquired.Cleanup()
		}
		return RunResult{}, err
	}

	startedAt := runner.now()
	reportValue, scanErr := runner.config.Engine.ScanRepository(jobContext, engine.RepositoryRequest{
		Target: acquired.Path,
		Asset:  assetForJob(grant.Job.Asset),
	})
	cleanupErr := acquired.Cleanup()
	if cleanupErr != nil {
		return RunResult{}, fmt.Errorf("worker: remove acquired repository: %w", cleanupErr)
	}
	if scanErr != nil {
		return RunResult{}, fmt.Errorf("worker: scan repository: %w", scanErr)
	}
	if err := jobContext.Err(); err != nil {
		return RunResult{}, fmt.Errorf("worker: job deadline or cancellation: %w", err)
	}

	reportValue.Target = grant.Job.Target.Repository.RepositoryID + "@" + grant.Job.Target.Repository.CommitSHA
	applyEvidencePolicy(&reportValue, grant.Job.Evidence)
	completedAt := runner.now()
	outcome := execution.OutcomeCompleted
	if len(reportValue.Errors) > 0 {
		outcome = execution.OutcomePartial
	}
	envelope := execution.ScanResultEnvelope{
		SchemaVersion: execution.ResultSchemaVersion, JobID: grant.Job.JobID, OrganizationID: grant.Job.OrganizationID,
		AssetID: grant.Job.Asset.ID, Outcome: outcome,
		Runner:    execution.RunnerIdentity{ID: runner.config.RunnerID, Version: runner.config.Version, Mode: runner.config.Mode},
		StartedAt: startedAt, CompletedAt: completedAt,
		Target:  execution.TargetIdentity{Kind: "repository", RepositoryID: acquired.RepositoryID, CommitSHA: acquired.CommitSHA},
		Ruleset: grant.Job.Ruleset, Policy: grant.Job.Policy, Evidence: grant.Job.Evidence, Report: reportValue,
	}
	if err := execution.ValidateResultForJob(grant.Job, envelope); err != nil {
		return RunResult{}, fmt.Errorf("worker: construct result envelope: %w", err)
	}
	idempotencyKey, err := runner.config.NewID()
	if err != nil {
		return RunResult{}, fmt.Errorf("worker: create idempotency key: %w", err)
	}
	submission, err := runner.config.Signer.Sign(jobContext, grant.Lease.ID, grant.Lease.Attempt, idempotencyKey, completedAt, envelope)
	if err != nil {
		return RunResult{}, fmt.Errorf("worker: sign result: %w", err)
	}
	if err := validateSignedSubmission(submission, grant.Lease, idempotencyKey, completedAt, envelope, runner.signers); err != nil {
		return RunResult{}, err
	}
	if err := runner.config.Outbox.Put(jobContext, submission); err != nil {
		return RunResult{}, fmt.Errorf("worker: persist signed result before upload: %w", err)
	}
	return runner.publish(jobContext, submission, false)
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
	if grant.Job.ExecutionMode != runner.config.Mode || lease.JobID != grant.Job.JobID || lease.OrganizationID != grant.Job.OrganizationID || lease.RunnerID != runner.config.RunnerID || !lease.Active || lease.Attempt == 0 || lease.SignatureProfile != execution.HybridSignatureProfile || lease.Signers != runner.signers || !lease.ExpiresAt.After(lease.AcquiredAt) {
		return errors.New("worker: leased job authority, mode, signer pair, or lifecycle is invalid")
	}
	if grant.Job.Target.Kind != "repository" || grant.Job.Target.Repository == nil {
		return errors.New("worker: this worker slice supports repository jobs only")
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
