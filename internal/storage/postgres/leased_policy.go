package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/policyprofile"
)

// ResolveLeasedPolicy releases only the job-selected immutable profile while
// exact runner/tenant/lease/cancellation/key authority is current.
func (s *Store) ResolveLeasedPolicy(ctx context.Context, org, runner string, req execution.PolicyReadRequest, now time.Time) (execution.LeasedPolicy, error) {
	if validateOrganizationID(org) != nil || !runnerIDPattern.MatchString(runner) || execution.ValidatePolicyReadRequest(req) != nil || now.IsZero() || !isUTC(now) {
		return execution.LeasedPolicy{}, ErrInvalidInput
	}
	var out execution.LeasedPolicy
	err := s.withTenantTx(ctx, org, sql.LevelSerializable, func(tx *sql.Tx) error {
		var state execution.JobState
		var body []byte
		var cancelled sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT state,job_json,cancel_requested_at FROM scan_jobs WHERE organization_id=$1 AND id=$2 FOR UPDATE`, org, req.JobID).Scan(&state, &body, &cancelled); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		job, err := execution.ParseJob(body)
		if err != nil {
			return execution.ErrPolicyRead
		}
		lease, _, err := loadLease(ctx, tx, org, req.LeaseID)
		if err != nil {
			return execution.ErrPolicyRead
		}
		if state != execution.JobRunning || cancelled.Valid || lease.RunnerID != runner || lease.JobID != job.JobID || lease.Attempt != req.LeaseAttempt || !lease.Active || !now.Before(lease.ExpiresAt) || !now.Before(job.Deadline) || now.Before(lease.AcquiredAt) || lease.SignatureProfile != execution.HybridSignatureProfile {
			return execution.ErrPolicyRead
		}
		authorityExpiry := lease.ExpiresAt
		for _, signer := range lease.Signers {
			key, err := loadRunnerKey(ctx, tx, org, runner, signer.KeyID)
			if err != nil || key.Algorithm != signer.Algorithm || now.Before(key.ValidFrom) || !now.Before(key.ValidUntil) || (!key.RevokedAt.IsZero() && !now.Before(key.RevokedAt)) {
				return execution.ErrPolicyRead
			}
			if key.ValidUntil.Before(authorityExpiry) {
				authorityExpiry = key.ValidUntil
			}
			if !key.RevokedAt.IsZero() && key.RevokedAt.Before(authorityExpiry) {
				authorityExpiry = key.RevokedAt
			}
		}
		var profileBody []byte
		var digest string
		var profileState policyprofile.State
		if err := tx.QueryRowContext(ctx, `SELECT profile_json,digest,state FROM policy_profiles WHERE organization_id=$1 AND id=$2 AND version=$3`, org, job.Policy.Name, job.Policy.Version).Scan(&profileBody, &digest, &profileState); err != nil {
			return execution.ErrPolicyRead
		}
		profile, err := policyprofile.Parse(profileBody)
		if err != nil || policyprofile.VerifyDigest(profile, digest) != nil || profileState != policyprofile.StateRegistered {
			return execution.ErrPolicyRead
		}
		expires := authorityExpiry
		if job.Deadline.Before(expires) {
			expires = job.Deadline
		}
		if profile.ExpiresAt != nil && profile.ExpiresAt.Before(expires) {
			expires = *profile.ExpiresAt
		}
		out = execution.LeasedPolicy{RegistryDigest: digest, SchemaVersion: "1.0.0", OrganizationID: org, RunnerID: runner, JobID: job.JobID, LeaseID: lease.ID, LeaseAttempt: lease.Attempt, Policy: job.Policy, Profile: profile, ResolvedAt: now, ExpiresAt: expires}
		if execution.ValidateLeasedPolicy(out, job, lease, now) != nil {
			return execution.ErrPolicyRead
		}
		var audited bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE organization_id=$1 AND action='runner.policy_resolved' AND object_type='scan_lease' AND object_id=$2 AND details->>'lease_attempt'=$3)`, org, lease.ID, strconv.FormatUint(lease.Attempt, 10)).Scan(&audited); err != nil {
			return err
		}
		if !audited {
			return insertAudit(ctx, tx, org, "runner", runner, "runner.policy_resolved", "scan_lease", lease.ID, map[string]any{"job_id": job.JobID, "lease_attempt": lease.Attempt, "profile_id": profile.ID, "profile_version": profile.Version, "profile_digest": digest})
		}
		return nil
	})
	if err != nil {
		return execution.LeasedPolicy{}, err
	}
	// Bound the response even if persisted metadata was written outside this API.
	b, err := json.Marshal(out)
	if err != nil || len(b) > policyprofile.MaxProfileBytes+4096 {
		return execution.LeasedPolicy{}, execution.ErrPolicyRead
	}
	return out, nil
}
