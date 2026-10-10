package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/dispatch"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/policyprofile"
)

var (
	ErrNoScanIntentAvailable  = errors.New("postgres control plane: no pending scan intent available")
	ErrDispatchRetryScheduled = errors.New("postgres control plane: dispatch retry scheduled")
)

var defaultDispatchRecoveryPolicy = dispatch.RecoveryPolicy{MaxAttempts: 5, BaseDelay: 5 * time.Second, MaxDelay: 5 * time.Minute}

type retryableDispatchConflict struct{ cause error }

func (err retryableDispatchConflict) Error() string {
	return "dispatch scan intent: concurrent dispatch commit"
}
func (err retryableDispatchConflict) Unwrap() error    { return err.cause }
func (err retryableDispatchConflict) SQLState() string { return "40001" }

// RegisterDiscoveryDispatchConfig appends one administrator-governed version.
// The greatest version for an asset is authoritative. Exact retries are
// idempotent; versions must be contiguous so an omitted revocation cannot be
// silently hidden by a later record.
func (s *Store) RegisterDiscoveryDispatchConfig(ctx context.Context, organizationID, actorID string, config dispatch.Config) (dispatch.ConfigRecord, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return dispatch.ConfigRecord{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) {
		return dispatch.ConfigRecord{}, invalidInput(errors.New("postgres control plane: invalid actor id"))
	}
	if err := dispatch.ValidateConfig(config); err != nil {
		return dispatch.ConfigRecord{}, invalidInput(err)
	}
	digest, err := dispatch.DigestConfig(config)
	if err != nil {
		return dispatch.ConfigRecord{}, invalidInput(err)
	}
	body, err := json.Marshal(config)
	if err != nil {
		return dispatch.ConfigRecord{}, fmt.Errorf("register discovery dispatch config: encode: %w", err)
	}
	record := dispatch.ConfigRecord{Config: config, Digest: digest, CreatedBy: actorID}
	err = s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var assetType string
		if err := tx.QueryRowContext(ctx, `SELECT type FROM assets WHERE organization_id=$1 AND id=$2 FOR UPDATE`, organizationID, config.AssetID).Scan(&assetType); errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("register discovery dispatch config: governed asset %q: %w", config.AssetID, ErrNotFound)
		} else if err != nil {
			return fmt.Errorf("register discovery dispatch config: load asset: %w", err)
		}
		if assetType != "repository" {
			return invalidInput(errors.New("register discovery dispatch config: only repository assets are supported"))
		}

		var maximum sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT max(version) FROM discovery_dispatch_configs
			WHERE organization_id=$1 AND asset_id=$2`, organizationID, config.AssetID).Scan(&maximum); err != nil {
			return fmt.Errorf("register discovery dispatch config: inspect version: %w", err)
		}
		expected := int64(1)
		if maximum.Valid {
			expected = maximum.Int64 + 1
		}
		if maximum.Valid && config.Version <= maximum.Int64 {
			var existingDigest, existingCreatedBy string
			var existingCreatedAt time.Time
			err := tx.QueryRowContext(ctx, `SELECT config_digest,created_by,created_at FROM discovery_dispatch_configs
				WHERE organization_id=$1 AND asset_id=$2 AND version=$3`, organizationID, config.AssetID, config.Version).
				Scan(&existingDigest, &existingCreatedBy, &existingCreatedAt)
			if errors.Is(err, sql.ErrNoRows) || existingDigest != digest {
				return fmt.Errorf("register discovery dispatch config: immutable version conflicts with governed history: %w", ErrConflict)
			}
			if err != nil {
				return fmt.Errorf("register discovery dispatch config: load immutable version: %w", err)
			}
			record.Digest, record.CreatedBy, record.CreatedAt = existingDigest, existingCreatedBy, existingCreatedAt.UTC()
			return nil
		}
		if config.Version != expected {
			return invalidInput(fmt.Errorf("register discovery dispatch config: version must be %d", expected))
		}

		var policyExists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM policy_profiles
			WHERE organization_id=$1 AND id=$2 AND version=$3)`, organizationID, config.Policy.ProfileID, config.Policy.ProfileVersion).Scan(&policyExists); err != nil {
			return fmt.Errorf("register discovery dispatch config: verify policy profile: %w", err)
		}
		if !policyExists {
			return fmt.Errorf("register discovery dispatch config: policy profile: %w", ErrNotFound)
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO discovery_dispatch_configs(
			organization_id,asset_id,version,schema_version,enabled,integration_id,repository_id,repository_ref,
			policy_profile_id,policy_profile_version,ruleset_digest,execution_mode,config_digest,config_json,created_by
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING created_at`,
			organizationID, config.AssetID, config.Version, config.SchemaVersion, config.Enabled,
			config.Repository.IntegrationID, config.Repository.RepositoryID, config.Repository.Ref,
			config.Policy.ProfileID, config.Policy.ProfileVersion, config.Ruleset.Digest, config.ExecutionMode,
			digest, body, actorID).Scan(&record.CreatedAt); err != nil {
			if hasSQLState(err, "23505") {
				return retryableDispatchConflict{cause: err}
			}
			return fmt.Errorf("register discovery dispatch config: persist: %w", err)
		}
		return insertAudit(ctx, tx, organizationID, "user", actorID, "discovery_dispatch_config.registered", "discovery_dispatch_config",
			fmt.Sprintf("%s:%d", config.AssetID, config.Version), map[string]any{
				"asset_id": config.AssetID, "version": config.Version, "enabled": config.Enabled,
				"config_digest": digest, "policy_profile_id": config.Policy.ProfileID,
				"policy_profile_version": config.Policy.ProfileVersion, "ruleset_digest": config.Ruleset.Digest,
				"execution_mode": config.ExecutionMode,
			})
	})
	if err != nil {
		return dispatch.ConfigRecord{}, err
	}
	record.CreatedAt = record.CreatedAt.UTC()
	return record, nil
}

// DispatchNextScanIntent resolves only server-governed state and atomically
// creates one immutable job plus disposition, or a fixed closed rejection.
// An untrusted provider observation cannot supply any job authority.
func (s *Store) DispatchNextScanIntent(ctx context.Context, organizationID string, now time.Time) (dispatch.Outcome, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return dispatch.Outcome{}, invalidInput(err)
	}
	if now.IsZero() || !isUTC(now) {
		return dispatch.Outcome{}, invalidInput(errors.New("dispatch scan intent: now must be a non-zero UTC timestamp"))
	}
	var outcome dispatch.Outcome
	var selectedIntent discovery.ScanIntent
	err := s.withCreationTenantTx(ctx, organizationID, jobIssuerRole, func(tx *sql.Tx) error {
		outcome = dispatch.Outcome{}
		selectedIntent = discovery.ScanIntent{}
		var intent discovery.ScanIntent
		err := tx.QueryRowContext(ctx, `SELECT i.observation_digest,i.asset_id,i.schema_version,i.state_digest,i.reason,i.state,i.created_at
			FROM discovery_scan_intents AS i
			LEFT JOIN LATERAL (
				SELECT disposition,next_attempt_at FROM discovery_dispatch_attempts AS a
				WHERE a.organization_id=i.organization_id AND a.observation_digest=i.observation_digest
				ORDER BY a.attempt DESC LIMIT 1
			) AS latest_attempt ON true
			WHERE i.organization_id=$1 AND i.state='PENDING'
			AND NOT EXISTS (SELECT 1 FROM discovery_scan_dispatches AS d
				WHERE d.organization_id=i.organization_id AND d.observation_digest=i.observation_digest)
			AND (latest_attempt.disposition IS NULL OR
				(latest_attempt.disposition='RETRY_SCHEDULED' AND latest_attempt.next_attempt_at <= $2))
			ORDER BY i.created_at,i.observation_digest LIMIT 1`, organizationID, now).Scan(
			&intent.ObservationDigest, &intent.AssetID, &intent.SchemaVersion, &intent.StateDigest,
			&intent.Reason, &intent.State, &intent.CreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoScanIntentAvailable
		}
		if err != nil {
			return fmt.Errorf("dispatch scan intent: select pending intent: %w", err)
		}
		intent.OrganizationID = organizationID
		intent.CreatedAt = intent.CreatedAt.UTC()
		selectedIntent = intent
		// Intents are append-only and the runtime role deliberately has no
		// UPDATE privilege, so SELECT FOR UPDATE is not available. Serialize
		// the exact tenant/observation decision with an advisory transaction
		// lock instead. Immutable outcome/job uniqueness converts a stale
		// serializable snapshot into a bounded transaction retry.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`,
			organizationID+"\nintent\n"+intent.ObservationDigest); err != nil {
			return fmt.Errorf("dispatch scan intent: lock intent identity: %w", err)
		}

		observation, found, err := loadObservationByDigest(ctx, tx, organizationID, intent.AssetID, intent.ObservationDigest)
		if err != nil {
			return err
		}
		if !found || observation.StateDigest != intent.StateDigest {
			return errors.New("dispatch scan intent: persisted intent and observation do not match")
		}
		retired, err := assetLifecycleRetired(ctx, tx, organizationID, intent.AssetID)
		if err != nil {
			return err
		}
		if retired {
			outcome = rejectedOutcome(organizationID, intent, dispatch.RejectAssetRetired, nil, "", now)
			return persistDispatchOutcome(ctx, tx, outcome)
		}

		configRecord, found, err := loadCurrentDispatchConfig(ctx, tx, organizationID, intent.AssetID)
		if err != nil {
			return err
		}
		if !found {
			outcome = rejectedOutcome(organizationID, intent, dispatch.RejectConfigNotFound, nil, "", now)
			return persistDispatchOutcome(ctx, tx, outcome)
		}
		config := configRecord.Config
		if !config.Enabled {
			outcome = rejectedOutcome(organizationID, intent, dispatch.RejectConfigDisabled, &configRecord, "", now)
			return persistDispatchOutcome(ctx, tx, outcome)
		}
		if observation.Observation.Source.IntegrationID != config.Repository.IntegrationID ||
			observation.Observation.Target.RepositoryID != config.Repository.RepositoryID ||
			observation.Observation.Target.Ref != config.Repository.Ref {
			outcome = rejectedOutcome(organizationID, intent, dispatch.RejectTargetNotAuthorized, &configRecord, "", now)
			return persistDispatchOutcome(ctx, tx, outcome)
		}

		asset, err := loadDispatchAsset(ctx, tx, organizationID, intent.AssetID)
		if err != nil {
			return err
		}
		profileRecord, found, err := loadDispatchPolicy(ctx, tx, organizationID, config.Policy)
		if err != nil {
			return err
		}
		if !found {
			outcome = rejectedOutcome(organizationID, intent, dispatch.RejectPolicyNotFound, &configRecord, "", now)
			return persistDispatchOutcome(ctx, tx, outcome)
		}
		if !policyprofile.ActiveAt(profileRecord.Profile, now) {
			outcome = rejectedOutcome(organizationID, intent, dispatch.RejectPolicyInactive, &configRecord, "", now)
			return persistDispatchOutcome(ctx, tx, outcome)
		}
		if config.ReportSchemaVersion != "1.5.0" || policyeval.ValidateExecutableProfile(profileRecord.Profile) != nil {
			outcome = rejectedOutcome(organizationID, intent, dispatch.RejectPolicyIncompatible, &configRecord, "", now)
			return persistDispatchOutcome(ctx, tx, outcome)
		}
		if err := policyprofile.CheckCompatibility(profileRecord.Profile, policyprofile.CompatibilityInput{
			EngineVersion: config.EngineVersion, JobSchemaVersion: execution.PolicyJobSchemaVersion,
			ReportSchemaVersion: config.ReportSchemaVersion, RulesetDigest: config.Ruleset.Digest,
		}); err != nil {
			outcome = rejectedOutcome(organizationID, intent, dispatch.RejectPolicyIncompatible, &configRecord, "", now)
			return persistDispatchOutcome(ctx, tx, outcome)
		}
		profileJSON, err := json.Marshal(profileRecord.Profile)
		if err != nil {
			return fmt.Errorf("dispatch scan intent: encode policy profile: %w", err)
		}
		jobPolicyDigest, err := contentdigest.Compute(profileJSON, contentdigest.SHA256)
		if err != nil {
			return fmt.Errorf("dispatch scan intent: derive job policy digest: %w", err)
		}
		target := execution.RepositoryTarget{IntegrationID: config.Repository.IntegrationID,
			RepositoryID: config.Repository.RepositoryID, Ref: config.Repository.Ref,
			CommitSHA: observation.Observation.Target.CommitSHA}
		policyRef := execution.PolicyRef{Name: config.Policy.ProfileID, Version: config.Policy.ProfileVersion, Digest: jobPolicyDigest}
		dispatchKey, err := dispatch.DispatchKey(dispatch.Identity{OrganizationID: organizationID, AssetID: intent.AssetID,
			StateDigest: intent.StateDigest, Target: target, Policy: policyRef, Ruleset: config.Ruleset,
			Evidence: config.Evidence, ExecutionMode: config.ExecutionMode, EngineVersion: config.EngineVersion,
			ReportSchemaVersion: config.ReportSchemaVersion, DeadlineSeconds: config.DeadlineSeconds})
		if err != nil {
			return fmt.Errorf("dispatch scan intent: identity: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, organizationID+"\n"+dispatchKey); err != nil {
			return fmt.Errorf("dispatch scan intent: lock dispatch identity: %w", err)
		}
		var duplicateJobID string
		err = tx.QueryRowContext(ctx, `SELECT job_id FROM discovery_scan_dispatches
			WHERE organization_id=$1 AND dispatch_key=$2 AND state='JOB_CREATED'`, organizationID, dispatchKey).Scan(&duplicateJobID)
		if err == nil {
			outcome = rejectedOutcome(organizationID, intent, dispatch.RejectDuplicateScanJob, &configRecord, dispatchKey, now)
			return persistDispatchOutcome(ctx, tx, outcome)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("dispatch scan intent: inspect duplicate identity: %w", err)
		}

		jobID, err := dispatch.JobID(dispatchKey)
		if err != nil {
			return err
		}
		job := execution.ScanJob{SchemaVersion: execution.PolicyJobSchemaVersion, JobID: jobID, OrganizationID: organizationID,
			RequestedAt: now, RequestedBy: dispatch.SystemActorID, Deadline: now.Add(time.Duration(config.DeadlineSeconds) * time.Second),
			ExecutionMode: config.ExecutionMode, Asset: asset,
			Target: execution.Target{Kind: "repository", Repository: &target}, Ruleset: config.Ruleset,
			Policy: policyRef, Evidence: config.Evidence}
		if err := execution.ValidateJob(job); err != nil {
			return fmt.Errorf("dispatch scan intent: constructed job failed validation: %w", err)
		}
		jobJSON, err := json.Marshal(job)
		if err != nil {
			return fmt.Errorf("dispatch scan intent: encode job: %w", err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO scan_jobs(
			organization_id,id,asset_id,state,execution_mode,requested_at,deadline,requested_by,job_schema_version,job_json
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, organizationID, job.JobID, job.Asset.ID, execution.JobQueued,
			job.ExecutionMode, job.RequestedAt, job.Deadline, job.RequestedBy, job.SchemaVersion, jobJSON)
		if err != nil {
			if hasSQLState(err, "23505") {
				return retryableDispatchConflict{cause: err}
			}
			return fmt.Errorf("dispatch scan intent: persist job: %w", err)
		}
		outcome = dispatch.Outcome{SchemaVersion: dispatch.OutcomeSchemaVersion, OrganizationID: organizationID,
			ObservationDigest: intent.ObservationDigest, AssetID: intent.AssetID, State: dispatch.OutcomeJobCreated,
			JobID: job.JobID, DispatchKey: dispatchKey, ConfigVersion: config.Version,
			ConfigDigest: configRecord.Digest, CreatedAt: now}
		if err := persistDispatchOutcome(ctx, tx, outcome); err != nil {
			if hasSQLState(err, "23505") {
				return retryableDispatchConflict{cause: err}
			}
			return err
		}
		return insertAudit(ctx, tx, organizationID, "system", dispatch.SystemActorID, "scan_job.created", "scan_job", job.JobID,
			map[string]any{"asset_id": job.Asset.ID, "execution_mode": job.ExecutionMode, "deadline": job.Deadline,
				"source": "discovery_dispatch", "observation_digest": intent.ObservationDigest, "dispatch_key": dispatchKey})
	})
	if err != nil {
		if selectedIntent.ObservationDigest != "" && !errors.Is(err, ErrNoScanIntentAvailable) &&
			!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			attempt, deadLetter, recoveryErr := s.RecordDispatchFailure(ctx, organizationID, selectedIntent.ObservationDigest, now, defaultDispatchRecoveryPolicy)
			if recoveryErr == nil {
				if deadLetter != nil {
					return *deadLetter, nil
				}
				_ = attempt
				return dispatch.Outcome{}, ErrDispatchRetryScheduled
			}
		}
		return dispatch.Outcome{}, err
	}
	return outcome, nil
}

// RecordDispatchFailure appends one fixed-code recovery attempt. The final
// bounded attempt atomically creates an immutable dead-letter disposition.
// Raw database errors and provider material are never accepted or persisted.
func (s *Store) RecordDispatchFailure(ctx context.Context, organizationID, observationDigest string, now time.Time,
	policy dispatch.RecoveryPolicy) (dispatch.Attempt, *dispatch.Outcome, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return dispatch.Attempt{}, nil, invalidInput(err)
	}
	if _, _, err := contentdigest.Parse(observationDigest); err != nil || !strings.HasPrefix(observationDigest, "sha3-384:") {
		return dispatch.Attempt{}, nil, invalidInput(errors.New("record dispatch failure: invalid observation digest"))
	}
	if now.IsZero() || !isUTC(now) || dispatch.ValidateRecoveryPolicy(policy) != nil {
		return dispatch.Attempt{}, nil, invalidInput(errors.New("record dispatch failure: invalid recovery policy or timestamp"))
	}
	var attempt dispatch.Attempt
	var deadLetter *dispatch.Outcome
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		attempt, deadLetter = dispatch.Attempt{}, nil
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`,
			organizationID+"\nintent\n"+observationDigest); err != nil {
			return fmt.Errorf("record dispatch failure: lock intent: %w", err)
		}
		var assetID string
		if err := tx.QueryRowContext(ctx, `SELECT asset_id FROM discovery_scan_intents
			WHERE organization_id=$1 AND observation_digest=$2 AND state='PENDING'`, organizationID, observationDigest).Scan(&assetID); errors.Is(err, sql.ErrNoRows) {
			return ErrNoScanIntentAvailable
		} else if err != nil {
			return fmt.Errorf("record dispatch failure: load intent: %w", err)
		}
		var disposed bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM discovery_scan_dispatches
			WHERE organization_id=$1 AND observation_digest=$2)`, organizationID, observationDigest).Scan(&disposed); err != nil {
			return fmt.Errorf("record dispatch failure: inspect disposition: %w", err)
		}
		if disposed {
			return ErrNoScanIntentAvailable
		}
		var prior int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(max(attempt),0) FROM discovery_dispatch_attempts
			WHERE organization_id=$1 AND observation_digest=$2`, organizationID, observationDigest).Scan(&prior); err != nil {
			return fmt.Errorf("record dispatch failure: inspect attempts: %w", err)
		}
		number := prior + 1
		if number > policy.MaxAttempts {
			return errors.New("record dispatch failure: persisted attempts exceed configured bound")
		}
		attempt = dispatch.Attempt{SchemaVersion: dispatch.AttemptSchemaVersion, OrganizationID: organizationID,
			ObservationDigest: observationDigest, Number: number, FailureCode: dispatch.FailureInternal, CreatedAt: now}
		if number == policy.MaxAttempts {
			attempt.Disposition = dispatch.AttemptDeadLettered
		} else {
			delay, err := dispatch.RetryDelay(policy, number)
			if err != nil {
				return err
			}
			next := now.Add(delay)
			attempt.Disposition, attempt.NextAttemptAt = dispatch.AttemptRetryScheduled, &next
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO discovery_dispatch_attempts(
			organization_id,observation_digest,attempt,schema_version,failure_code,disposition,next_attempt_at,created_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, organizationID, observationDigest, attempt.Number,
			attempt.SchemaVersion, attempt.FailureCode, attempt.Disposition, attempt.NextAttemptAt, attempt.CreatedAt)
		if err != nil {
			if hasSQLState(err, "23505") {
				return retryableDispatchConflict{cause: err}
			}
			return fmt.Errorf("record dispatch failure: append attempt: %w", err)
		}
		if attempt.Disposition == dispatch.AttemptDeadLettered {
			value := dispatch.Outcome{SchemaVersion: dispatch.OutcomeSchemaVersion, OrganizationID: organizationID,
				ObservationDigest: observationDigest, AssetID: assetID, State: dispatch.OutcomeDeadLettered,
				RejectionCode: dispatch.RejectDispatchRetryExhausted, CreatedAt: now}
			if err := persistDispatchOutcome(ctx, tx, value); err != nil {
				return err
			}
			deadLetter = &value
			return nil
		}
		return insertAudit(ctx, tx, organizationID, "system", dispatch.SystemActorID,
			"discovery_scan_intent.retry_scheduled", "discovery_scan_intent", observationDigest,
			map[string]any{"asset_id": assetID, "attempt": attempt.Number, "failure_code": attempt.FailureCode,
				"next_attempt_at": attempt.NextAttemptAt})
	})
	if err != nil {
		return dispatch.Attempt{}, nil, err
	}
	return attempt, deadLetter, nil
}

func loadObservationByDigest(ctx context.Context, tx *sql.Tx, organizationID, assetID, digest string) (discovery.Record, bool, error) {
	return scanAssetObservation(tx.QueryRowContext(ctx, `SELECT normalized_json,organization_id,integration_id,delivery_id,
		observation_id,asset_id,schema_version,source_kind,target_kind,repository_id,repository_ref,commit_sha,observed_at,
		observation_digest,state_digest,lifecycle,accepted_at FROM asset_observations
		WHERE organization_id=$1 AND asset_id=$2 AND observation_digest=$3`, organizationID, assetID, digest), organizationID, assetID, "", "")
}

func loadCurrentDispatchConfig(ctx context.Context, tx *sql.Tx, organizationID, assetID string) (dispatch.ConfigRecord, bool, error) {
	var body []byte
	var record dispatch.ConfigRecord
	var schemaVersion, integrationID, repositoryID, repositoryRef, policyID, policyVersion, rulesetDigest string
	var executionMode execution.ExecutionMode
	var enabled bool
	var version int64
	err := tx.QueryRowContext(ctx, `SELECT config_json,config_digest,created_at,created_by,version,schema_version,enabled,
		integration_id,repository_id,repository_ref,policy_profile_id,policy_profile_version,ruleset_digest,execution_mode
		FROM discovery_dispatch_configs WHERE organization_id=$1 AND asset_id=$2 ORDER BY version DESC LIMIT 1`, organizationID, assetID).Scan(
		&body, &record.Digest, &record.CreatedAt, &record.CreatedBy, &version, &schemaVersion, &enabled,
		&integrationID, &repositoryID, &repositoryRef, &policyID, &policyVersion, &rulesetDigest, &executionMode)
	if errors.Is(err, sql.ErrNoRows) {
		return dispatch.ConfigRecord{}, false, nil
	}
	if err != nil {
		return dispatch.ConfigRecord{}, false, fmt.Errorf("dispatch scan intent: load governed config: %w", err)
	}
	if err := json.Unmarshal(body, &record.Config); err != nil || dispatch.ValidateConfig(record.Config) != nil {
		return dispatch.ConfigRecord{}, false, errors.New("dispatch scan intent: persisted governed config failed validation")
	}
	digest, err := dispatch.DigestConfig(record.Config)
	if err != nil || digest != record.Digest || record.Config.AssetID != assetID || record.Config.Version != version || record.Config.SchemaVersion != schemaVersion ||
		record.Config.Enabled != enabled || record.Config.Repository.IntegrationID != integrationID ||
		record.Config.Repository.RepositoryID != repositoryID || record.Config.Repository.Ref != repositoryRef ||
		record.Config.Policy.ProfileID != policyID || record.Config.Policy.ProfileVersion != policyVersion ||
		record.Config.Ruleset.Digest != rulesetDigest || record.Config.ExecutionMode != executionMode {
		return dispatch.ConfigRecord{}, false, errors.New("dispatch scan intent: persisted governed config identity mismatch")
	}
	record.CreatedAt = record.CreatedAt.UTC()
	return record, true, nil
}

func loadDispatchAsset(ctx context.Context, tx *sql.Tx, organizationID, assetID string) (execution.AssetContext, error) {
	var asset execution.AssetContext
	err := tx.QueryRowContext(ctx, `SELECT id,name,type,platform,owner_directory_id,owner_name,owner_email,owner_team
		FROM assets WHERE organization_id=$1 AND id=$2 FOR SHARE`, organizationID, assetID).Scan(
		&asset.ID, &asset.Name, &asset.Type, &asset.Platform, &asset.Owner.DirectoryID,
		&asset.Owner.Name, &asset.Owner.Email, &asset.Owner.Team)
	if errors.Is(err, sql.ErrNoRows) {
		return execution.AssetContext{}, fmt.Errorf("dispatch scan intent: governed asset: %w", ErrNotFound)
	}
	if err != nil {
		return execution.AssetContext{}, fmt.Errorf("dispatch scan intent: load governed asset: %w", err)
	}
	if asset.Type != "repository" {
		return execution.AssetContext{}, errors.New("dispatch scan intent: governed asset is not a repository")
	}
	return asset, nil
}

func loadDispatchPolicy(ctx context.Context, tx *sql.Tx, organizationID string, selection dispatch.PolicySelection) (policyprofile.Record, bool, error) {
	var body []byte
	var record policyprofile.Record
	err := tx.QueryRowContext(ctx, `SELECT profile_json,digest,state,created_at,created_by FROM policy_profiles
		WHERE organization_id=$1 AND id=$2 AND version=$3`, organizationID, selection.ProfileID, selection.ProfileVersion).Scan(
		&body, &record.Digest, &record.State, &record.CreatedAt, &record.CreatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return policyprofile.Record{}, false, nil
	}
	if err != nil {
		return policyprofile.Record{}, false, fmt.Errorf("dispatch scan intent: load policy profile: %w", err)
	}
	profile, err := policyprofile.Parse(body)
	if err != nil || policyprofile.VerifyDigest(profile, record.Digest) != nil || profile.ID != selection.ProfileID || profile.Version != selection.ProfileVersion {
		return policyprofile.Record{}, false, errors.New("dispatch scan intent: persisted policy profile failed validation")
	}
	record.Profile, record.CreatedAt = profile, record.CreatedAt.UTC()
	return record, true, nil
}

func rejectedOutcome(organizationID string, intent discovery.ScanIntent, code dispatch.RejectionCode, config *dispatch.ConfigRecord, dispatchKey string, now time.Time) dispatch.Outcome {
	outcome := dispatch.Outcome{SchemaVersion: dispatch.OutcomeSchemaVersion, OrganizationID: organizationID,
		ObservationDigest: intent.ObservationDigest, AssetID: intent.AssetID, State: dispatch.OutcomeRejected,
		RejectionCode: code, DispatchKey: dispatchKey, CreatedAt: now}
	if config != nil {
		outcome.ConfigVersion, outcome.ConfigDigest = config.Config.Version, config.Digest
	}
	return outcome
}

func persistDispatchOutcome(ctx context.Context, tx *sql.Tx, outcome dispatch.Outcome) error {
	var configVersion any
	if outcome.ConfigVersion > 0 {
		configVersion = outcome.ConfigVersion
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO discovery_scan_dispatches(
		organization_id,observation_digest,asset_id,schema_version,state,rejection_code,job_id,dispatch_key,
		config_version,config_digest,created_at
	) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, outcome.OrganizationID, outcome.ObservationDigest,
		outcome.AssetID, outcome.SchemaVersion, outcome.State, nullableDispatchString(string(outcome.RejectionCode)),
		nullableDispatchString(outcome.JobID), nullableDispatchString(outcome.DispatchKey), configVersion,
		nullableDispatchString(outcome.ConfigDigest), outcome.CreatedAt)
	if err != nil {
		if hasSQLState(err, "23505") {
			return retryableDispatchConflict{cause: err}
		}
		return fmt.Errorf("dispatch scan intent: persist outcome: %w", err)
	}
	action := "discovery_scan_intent.dispatched"
	if outcome.State == dispatch.OutcomeRejected {
		action = "discovery_scan_intent.rejected"
	} else if outcome.State == dispatch.OutcomeDeadLettered {
		action = "discovery_scan_intent.dead_lettered"
	}
	return insertAudit(ctx, tx, outcome.OrganizationID, "system", dispatch.SystemActorID, action,
		"discovery_scan_intent", outcome.ObservationDigest, map[string]any{
			"asset_id": outcome.AssetID, "state": outcome.State, "rejection_code": outcome.RejectionCode,
			"job_id": outcome.JobID, "dispatch_key": outcome.DispatchKey,
			"config_version": outcome.ConfigVersion, "config_digest": outcome.ConfigDigest,
		})
}

func nullableDispatchString(value string) any {
	if value == "" {
		return nil
	}
	return value
}
