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

// loadSelectedPolicy re-verifies both the immutable registry identity and the
// job's legacy SHA-256 pin inside the caller's tenant transaction.
func loadSelectedPolicy(ctx context.Context, tx *sql.Tx, org string, ref execution.PolicyRef) (policyprofile.Profile, string, error) {
	var body []byte
	var digest string
	var state policyprofile.State
	if err := tx.QueryRowContext(ctx, `SELECT profile_json,digest,state FROM policy_profiles WHERE organization_id=$1 AND id=$2 AND version=$3`, org, ref.Name, ref.Version).Scan(&body, &digest, &state); err != nil {
		return policyprofile.Profile{}, "", execution.ErrPolicyRead
	}
	p, err := policyprofile.Parse(body)
	if err != nil || state != policyprofile.StateRegistered || p.ID != ref.Name || p.Version != ref.Version || p.Issuer.Type != policyprofile.AuthorityOrganization || p.Issuer.ID != org || policyprofile.VerifyDigest(p, digest) != nil || policyprofile.VerifyDigest(p, ref.Digest) != nil {
		return policyprofile.Profile{}, "", execution.ErrPolicyRead
	}
	return p, digest, nil
}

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
		var storedJobSchema string
		var cancelled sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT state,job_json,job_schema_version,cancel_requested_at FROM scan_jobs WHERE organization_id=$1 AND id=$2 FOR UPDATE`, org, req.JobID).Scan(&state, &body, &storedJobSchema, &cancelled); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		job, err := execution.ParseJob(body)
		if err != nil || job.SchemaVersion != storedJobSchema || job.OrganizationID != org || job.JobID != req.JobID {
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
		profile, digest, err := loadSelectedPolicy(ctx, tx, org, job.Policy)
		if err != nil {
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
