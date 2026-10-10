package postgres

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/report"
)

var ErrAcceptedResultUnavailable = errors.New("accepted result evidence is unavailable or inconsistent")

// CheckAcceptedHybridResult is an uncalled, non-issuing integrity checkpoint.
// It checks one forced-RLS, read-only, repeatable-read snapshot and returns no
// report, actor, scope, approval or action. Neither tenant/compatibility inputs
// nor directly INSERTable stored rows establish authenticated selection.
// Guarded creation and current-actor authorization remain mandatory before
// ANY product action-review use. Legacy signatures are deliberately excluded.
func (s *Store) CheckAcceptedHybridResult(ctx context.Context, org, jobID string, compatibility execution.CompatibilityPolicy) error {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil ||
		validateOrganizationID(org) != nil || !organizationIDPattern.MatchString(jobID) ||
		execution.ValidateCurrentCompatibility(compatibility) != nil {
		return ErrAcceptedResultUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(bounded, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return ErrAcceptedResultUnavailable
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(bounded, `SELECT set_config('app.organization_id',$1,true),set_config('statement_timeout','5000',true)`, org); err != nil {
		return ErrAcceptedResultUnavailable
	}
	var readAt time.Time
	var restricted bool
	if err := tx.QueryRowContext(bounded, `SELECT clock_timestamp(),
		current_user='pqcscan_app' AND current_setting('row_security')='on'
		AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolinherit
		FROM pg_roles WHERE rolname=current_user`).Scan(&readAt, &restricted); err != nil || !restricted {
		return ErrAcceptedResultUnavailable
	}
	readAt = readAt.UTC()
	var jobBody []byte
	var state execution.JobState
	var schema, assetID, requestedBy string
	var mode execution.ExecutionMode
	var requestedAt, deadline time.Time
	var cancelled sql.NullTime
	if err := tx.QueryRowContext(bounded, `SELECT job_json,state,job_schema_version,asset_id,requested_by,cancel_requested_at,execution_mode,requested_at,deadline
		FROM scan_jobs WHERE organization_id=$1 AND id=$2 AND octet_length(job_json::text)<=65536`, org, jobID).
		Scan(&jobBody, &state, &schema, &assetID, &requestedBy, &cancelled, &mode, &requestedAt, &deadline); err != nil {
		return ErrAcceptedResultUnavailable
	}
	job, err := execution.ParseJob(jobBody)
	if err != nil || job.OrganizationID != org || job.JobID != jobID || job.SchemaVersion != schema ||
		job.Asset.ID != assetID || job.RequestedBy != requestedBy || job.ExecutionMode != mode ||
		!job.RequestedAt.Truncate(time.Microsecond).Equal(requestedAt) || !job.Deadline.Truncate(time.Microsecond).Equal(deadline) || cancelled.Valid {
		return ErrAcceptedResultUnavailable
	}
	var submissionBody, envelopeBody, reportBody []byte
	var resultSchema, reportSchema, runner, profile, envelopeDigest string
	var legacyKey, mlKey, edKey sql.NullString
	var outcome execution.ResultOutcome
	var acceptedAt time.Time
	if err := tx.QueryRowContext(bounded, `SELECT submission_json,envelope_json,report_json,result_schema_version,
		report_schema_version,runner_id,signature_profile,key_id,ml_dsa_key_id,ed25519_key_id,envelope_digest,outcome,accepted_at
		FROM scan_results WHERE organization_id=$1 AND job_id=$2
		AND octet_length(submission_json::text)<=16777216
		AND octet_length(envelope_json::text)<=16777216
		AND octet_length(report_json::text)<=16777216`, org, jobID).
		Scan(&submissionBody, &envelopeBody, &reportBody, &resultSchema, &reportSchema, &runner, &profile,
			&legacyKey, &mlKey, &edKey, &envelopeDigest, &outcome, &acceptedAt); err != nil {
		return ErrAcceptedResultUnavailable
	}
	if profile != execution.HybridSignatureProfile || legacyKey.Valid || !mlKey.Valid || !edKey.Valid {
		return ErrAcceptedResultUnavailable
	}
	submission, err := execution.ParseHybridResultSubmission(submissionBody)
	if err != nil {
		return ErrAcceptedResultUnavailable
	}
	envelope := submission.Envelope
	if envelope.OrganizationID != org || envelope.JobID != jobID || envelope.SchemaVersion != resultSchema ||
		envelope.Report.SchemaVersion != reportSchema || envelope.Runner.ID != runner || envelope.Outcome != outcome ||
		submission.Signatures[0].KeyID != mlKey.String || submission.Signatures[1].KeyID != edKey.String {
		return ErrAcceptedResultUnavailable
	}
	storedEnvelope, err := execution.ParseResult(envelopeBody)
	if err != nil || !sameCanonicalJSON(envelope, storedEnvelope) || report.ValidateJSON(reportBody) != nil {
		return ErrAcceptedResultUnavailable
	}
	var storedReport model.Report
	if json.Unmarshal(reportBody, &storedReport) != nil || !sameCanonicalJSON(envelope.Report, storedReport) {
		return ErrAcceptedResultUnavailable
	}
	receipt, err := loadReceipt(bounded, tx, org, jobID, submission.IdempotencyKey)
	if err != nil || receipt == nil || !receipt.AcceptedAt.Equal(acceptedAt) || receipt.EnvelopeDigest != envelopeDigest || receipt.Outcome != outcome {
		return ErrAcceptedResultUnavailable
	}
	lease, err := loadAcceptedHybridLease(bounded, tx, org, submission.LeaseID)
	if err != nil {
		return ErrAcceptedResultUnavailable
	}
	input := execution.HybridAcceptanceInput{Context: bounded, ReceivedAt: readAt, JobState: state,
		Job: job, Lease: lease, Compatibility: compatibility, ExistingReceipt: receipt}
	for i, signer := range lease.Signers {
		key, err := loadRunnerKey(bounded, tx, org, runner, signer.KeyID)
		if err != nil {
			return ErrAcceptedResultUnavailable
		}
		input.Keys[i] = key
	}
	if job.SchemaVersion == execution.PolicyJobSchemaVersion || job.SchemaVersion == execution.NPMJobSchemaVersion {
		var profileBounded bool
		if err := tx.QueryRowContext(bounded, `SELECT octet_length(profile_json::text)<=$4 FROM policy_profiles
			WHERE organization_id=$1 AND id=$2 AND version=$3`, org, job.Policy.Name, job.Policy.Version, policyprofile.MaxProfileBytes).Scan(&profileBounded); err != nil || !profileBounded {
			return ErrAcceptedResultUnavailable
		}
		p, digest, err := loadSelectedPolicy(bounded, tx, org, job.Policy)
		if err != nil {
			return ErrAcceptedResultUnavailable
		}
		input.PolicyProfile, input.PolicyRegistryDigest = &p, digest
	}
	if execution.RevalidateAcceptedHybrid(input, submission, readAt) != nil || bounded.Err() != nil {
		return ErrAcceptedResultUnavailable
	}
	return nil // Deferred ROLLBACK ends the read-only snapshot; nothing is written.
}

func sameCanonicalJSON(left, right any) bool {
	l, le := json.Marshal(left)
	r, re := json.Marshal(right)
	return le == nil && re == nil && bytes.Equal(l, r)
}

// Separate from the acceptance reader: no FOR UPDATE in a read-only snapshot.
func loadAcceptedHybridLease(ctx context.Context, tx *sql.Tx, org, id string) (execution.ResultLease, error) {
	var out execution.ResultLease
	var attempt int64
	var ml, ed sql.NullString
	var reportVersion, contextVersion, resultVersion sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT id,organization_id,job_id,runner_id,attempt,signature_profile,
		ml_dsa_key_id,ed25519_key_id,acquired_at,expires_at,active,
		source_context_report_schema_version,source_context_schema_version,source_context_result_schema_version
		FROM scan_leases WHERE organization_id=$1 AND id=$2`, org, id).
		Scan(&out.ID, &out.OrganizationID, &out.JobID, &out.RunnerID, &attempt, &out.SignatureProfile,
			&ml, &ed, &out.AcquiredAt, &out.ExpiresAt, &out.Active, &reportVersion, &contextVersion, &resultVersion)
	if err != nil || attempt <= 0 || !ml.Valid || !ed.Valid || reportVersion.Valid || contextVersion.Valid || resultVersion.Valid {
		return execution.ResultLease{}, ErrAcceptedResultUnavailable
	}
	out.Attempt = uint64(attempt)
	out.Signers = execution.HybridSignatureKeyRefs(ml.String, ed.String)
	out.AcquiredAt, out.ExpiresAt = out.AcquiredAt.UTC(), out.ExpiresAt.UTC()
	return out, nil
}
