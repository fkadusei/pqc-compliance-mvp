package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

func (s *Store) GetCollectorTelemetry(ctx context.Context, organizationID string, now time.Time) (discovery.CollectorTelemetry, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.CollectorTelemetry{}, invalidInput(err)
	}
	if now.IsZero() || !isUTC(now) {
		return discovery.CollectorTelemetry{}, invalidInput(errors.New("collector telemetry: invalid timestamp"))
	}
	result := discovery.CollectorTelemetry{SchemaVersion: discovery.CollectorOperationsSchemaVersion,
		WindowStart: now.Add(-discovery.CollectorTelemetryWindow), WindowEnd: now, FailureCodeCounts: map[string]int64{}}
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT
			count(*),
			count(*) FILTER (WHERE outcome.coverage_state='COMPLETE'),
			count(*) FILTER (WHERE outcome.coverage_state='FAILED'),
			count(*) FILTER (WHERE outcome.run_id IS NULL AND authority.expires_at<=$3)
		FROM discovery_collector_run_authorities AS authority
		LEFT JOIN discovery_collector_run_outcomes AS outcome
			ON outcome.organization_id=authority.organization_id AND outcome.run_id=authority.run_id
		WHERE authority.organization_id=$1 AND authority.authorized_at>=$2 AND authority.authorized_at<$3`,
			organizationID, result.WindowStart, result.WindowEnd).Scan(&result.AuthorizedRuns, &result.CompletedRuns,
			&result.FailedRuns, &result.ExpiredRuns); err != nil {
			return fmt.Errorf("collector telemetry: aggregate runs: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM discovery_collector_run_recoveries
			WHERE organization_id=$1 AND requested_at>=$2 AND requested_at<$3`, organizationID, result.WindowStart, result.WindowEnd).
			Scan(&result.RecoveryRequests); err != nil {
			return fmt.Errorf("collector telemetry: aggregate recoveries: %w", err)
		}
		rows, err := tx.QueryContext(ctx, `SELECT failure_code,count(*) FROM discovery_collector_run_outcomes
			WHERE organization_id=$1 AND completed_at>=$2 AND completed_at<$3 AND coverage_state='FAILED'
			GROUP BY failure_code`, organizationID, result.WindowStart, result.WindowEnd)
		if err != nil {
			return fmt.Errorf("collector telemetry: aggregate failures: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var code string
			var count int64
			if err := rows.Scan(&code, &count); err != nil {
				return fmt.Errorf("collector telemetry: scan failure aggregate: %w", err)
			}
			result.FailureCodeCounts[code] = count
		}
		return rows.Err()
	})
	if err != nil {
		return discovery.CollectorTelemetry{}, err
	}
	if discovery.ValidateCollectorTelemetry(result) != nil {
		return discovery.CollectorTelemetry{}, errors.New("collector telemetry: persisted aggregate rejected")
	}
	return result, nil
}

func (s *Store) GetCollectorRunInspection(ctx context.Context, organizationID, runID string, now time.Time) (discovery.CollectorRunInspection, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.CollectorRunInspection{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(runID) || now.IsZero() || !isUTC(now) {
		return discovery.CollectorRunInspection{}, invalidInput(errors.New("inspect collector run: invalid run or timestamp"))
	}
	result := discovery.CollectorRunInspection{SchemaVersion: discovery.CollectorOperationsSchemaVersion, RunID: runID}
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var coverageState, failureCode sql.NullString
		var completedAt sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT authority.authorized_at,authority.expires_at,
			outcome.coverage_state,outcome.failure_code,outcome.completed_at,
			EXISTS(SELECT 1 FROM discovery_collector_run_recoveries AS recovery
				WHERE recovery.organization_id=authority.organization_id AND recovery.source_run_id=authority.run_id)
		FROM discovery_collector_run_authorities AS authority
		LEFT JOIN discovery_collector_run_outcomes AS outcome
			ON outcome.organization_id=authority.organization_id AND outcome.run_id=authority.run_id
		WHERE authority.organization_id=$1 AND authority.run_id=$2`, organizationID, runID).
			Scan(&result.AuthorizedAt, &result.ExpiresAt, &coverageState, &failureCode, &completedAt, &result.RecoveryRequested); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("inspect collector run: %w", ErrNotFound)
			}
			return fmt.Errorf("inspect collector run: load: %w", err)
		}
		switch {
		case coverageState.String == string(discovery.CoverageComplete):
			result.State = discovery.CollectorRunComplete
		case coverageState.String == string(discovery.CoverageFailed):
			result.State, result.FailureCode = discovery.CollectorRunFailed, failureCode.String
		case !now.Before(result.ExpiresAt):
			result.State = discovery.CollectorRunExpired
		default:
			result.State = discovery.CollectorRunAuthorized
		}
		if completedAt.Valid {
			value := completedAt.Time.UTC()
			result.CompletedAt = &value
		}
		result.AuthorizedAt = result.AuthorizedAt.UTC()
		result.ExpiresAt = result.ExpiresAt.UTC()
		result.RetryEligible = result.State == discovery.CollectorRunFailed && !result.RecoveryRequested
		return nil
	})
	if err != nil {
		return discovery.CollectorRunInspection{}, err
	}
	if discovery.ValidateCollectorRunInspection(result) != nil {
		return discovery.CollectorRunInspection{}, errors.New("inspect collector run: persisted projection rejected")
	}
	return result, nil
}

func (s *Store) RequestCollectorRunRecovery(ctx context.Context, organizationID, actorID, sourceRunID string,
	request discovery.CollectorRecoveryRequest, now time.Time) (discovery.CollectorRecoveryRecord, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.CollectorRecoveryRecord{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) || !actorIDPattern.MatchString(sourceRunID) || now.IsZero() || !isUTC(now) ||
		discovery.ValidateCollectorRecoveryRequest(request) != nil {
		return discovery.CollectorRecoveryRecord{}, invalidInput(errors.New("recover collector run: invalid authority, request, or timestamp"))
	}
	var record discovery.CollectorRecoveryRecord
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var existingSource, replacement, reason, state string
		var requestedAt time.Time
		err := tx.QueryRowContext(ctx, `SELECT source_run_id,replacement_run_id,reason_code,state,requested_at
			FROM discovery_collector_run_recoveries WHERE organization_id=$1 AND request_id=$2`, organizationID, request.RequestID).
			Scan(&existingSource, &replacement, &reason, &state, &requestedAt)
		if err == nil {
			record = discovery.CollectorRecoveryRecord{SchemaVersion: discovery.CollectorOperationsSchemaVersion,
				RequestID: request.RequestID, SourceRunID: existingSource, ReplacementRunID: replacement,
				ReasonCode: reason, State: state, RequestedAt: requestedAt.UTC()}
			if existingSource != sourceRunID || reason != request.ReasonCode || discovery.ValidateCollectorRecoveryRecord(record) != nil {
				return fmt.Errorf("recover collector run: changed replay: %w", ErrConflict)
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("recover collector run: inspect replay: %w", err)
		}

		var authorityBody []byte
		var coverageState string
		var sourceLifecycleVersion int64
		var sourceCompletedAt time.Time
		if err := tx.QueryRowContext(ctx, `SELECT authority.authority_json,authority.lifecycle_config_version,
			outcome.coverage_state,outcome.completed_at
			FROM discovery_collector_run_authorities AS authority
			JOIN discovery_collector_run_outcomes AS outcome
				ON outcome.organization_id=authority.organization_id AND outcome.run_id=authority.run_id
			WHERE authority.organization_id=$1 AND authority.run_id=$2`, organizationID, sourceRunID).
			Scan(&authorityBody, &sourceLifecycleVersion, &coverageState, &sourceCompletedAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("recover collector run: source: %w", ErrNotFound)
			}
			return fmt.Errorf("recover collector run: load source: %w", err)
		}
		if coverageState != string(discovery.CoverageFailed) || now.Before(sourceCompletedAt) {
			return fmt.Errorf("recover collector run: source is not failed: %w", ErrConflict)
		}
		var source discovery.CollectorAuthority
		if json.Unmarshal(authorityBody, &source) != nil || source.OrganizationID != organizationID || source.RunID != sourceRunID {
			return errors.New("recover collector run: persisted authority unavailable")
		}
		var already bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM discovery_collector_run_recoveries
			WHERE organization_id=$1 AND source_run_id=$2)`, organizationID, sourceRunID).Scan(&already); err != nil {
			return fmt.Errorf("recover collector run: inspect prior recovery: %w", err)
		}
		if already {
			return fmt.Errorf("recover collector run: source already recovered: %w", ErrConflict)
		}

		var lifecycleVersion, cadenceSeconds int64
		var integrationID, scopeID, repositoryID, repositoryRef string
		var enabled bool
		err = tx.QueryRowContext(ctx, `WITH lifecycle AS (
			SELECT version,integration_id,scope_id,cadence_seconds FROM discovery_lifecycle_configs
			WHERE organization_id=$1 AND asset_id=$2 AND source_kind='repository-collector' ORDER BY version DESC LIMIT 1
		), dispatch AS (
			SELECT enabled,integration_id,repository_id,repository_ref FROM discovery_dispatch_configs
			WHERE organization_id=$1 AND asset_id=$2 ORDER BY version DESC LIMIT 1
		)
		SELECT lifecycle.version,lifecycle.integration_id,lifecycle.scope_id,lifecycle.cadence_seconds,dispatch.enabled,dispatch.repository_id,dispatch.repository_ref
		FROM lifecycle,dispatch WHERE dispatch.integration_id=lifecycle.integration_id`, organizationID, source.AssetID).
			Scan(&lifecycleVersion, &integrationID, &scopeID, &cadenceSeconds, &enabled, &repositoryID, &repositoryRef)
		if err != nil {
			return fmt.Errorf("recover collector run: current governance unavailable: %w", ErrConflict)
		}
		var retired bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM discovery_lifecycle_events
			WHERE organization_id=$1 AND asset_id=$2 AND state='RETIRED')`, organizationID, source.AssetID).Scan(&retired); err != nil {
			return fmt.Errorf("recover collector run: inspect retirement: %w", err)
		}
		if retired || !enabled || lifecycleVersion != sourceLifecycleVersion ||
			now.Before(source.AuthorizedAt.Add(time.Duration(cadenceSeconds)*time.Second)) ||
			integrationID != source.IntegrationID || scopeID != source.ScopeID ||
			repositoryID != source.RepositoryID || repositoryRef != source.Ref {
			return fmt.Errorf("recover collector run: governance changed or retired: %w", ErrConflict)
		}
		var active bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM discovery_collector_run_authorities AS active
			WHERE active.organization_id=$1 AND active.asset_id=$2 AND active.expires_at>$3
				AND NOT EXISTS(SELECT 1 FROM discovery_collector_run_outcomes AS outcome
					WHERE outcome.organization_id=active.organization_id AND outcome.run_id=active.run_id))`,
			organizationID, source.AssetID, now).Scan(&active); err != nil {
			return fmt.Errorf("recover collector run: inspect active authority: %w", err)
		}
		if active {
			return fmt.Errorf("recover collector run: active authority exists: %w", ErrConflict)
		}
		replacementRunID, err := newCollectorRunID()
		if err != nil {
			return err
		}
		replacementAuthority := source
		replacementAuthority.RunID, replacementAuthority.AuthorizedAt = replacementRunID, now
		replacementAuthority.ExpiresAt = now.Add(collectorRunTTL)
		if discovery.ValidateCollectorAuthority(replacementAuthority, now) != nil {
			return errors.New("recover collector run: replacement authority rejected")
		}
		replacementBody, err := json.Marshal(replacementAuthority)
		if err != nil {
			return fmt.Errorf("recover collector run: encode replacement: %w", err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO discovery_collector_run_authorities(
			organization_id,run_id,collector_id,asset_id,lifecycle_config_version,integration_id,scope_id,
			repository_id,repository_ref,authorized_at,expires_at,authority_json
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, organizationID, replacementRunID, source.CollectorID,
			source.AssetID, lifecycleVersion, integrationID, scopeID, repositoryID, repositoryRef, now,
			replacementAuthority.ExpiresAt, replacementBody)
		if err != nil {
			return fmt.Errorf("recover collector run: persist replacement: %w", err)
		}
		record = discovery.CollectorRecoveryRecord{SchemaVersion: discovery.CollectorOperationsSchemaVersion,
			RequestID: request.RequestID, SourceRunID: sourceRunID, ReplacementRunID: replacementRunID,
			ReasonCode: request.ReasonCode, State: "DISPATCHED", RequestedAt: now}
		_, err = tx.ExecContext(ctx, `INSERT INTO discovery_collector_run_recoveries(
			organization_id,request_id,source_run_id,replacement_run_id,requested_by,schema_version,reason_code,state,requested_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, organizationID, request.RequestID, sourceRunID, replacementRunID,
			actorID, record.SchemaVersion, record.ReasonCode, record.State, now)
		if err != nil {
			return fmt.Errorf("recover collector run: persist request: %w", err)
		}
		if err := insertAudit(ctx, tx, organizationID, "user", actorID, "collector_run.recovery_requested",
			"collector_run", sourceRunID, map[string]any{"request_id": request.RequestID, "reason_code": request.ReasonCode,
				"replacement_run_id": replacementRunID}); err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "system", "pqcscan-control-plane", "collector_run.recovery_dispatched",
			"collector_run", replacementRunID, map[string]any{"request_id": request.RequestID, "source_run_id": sourceRunID})
	})
	if err != nil {
		return discovery.CollectorRecoveryRecord{}, err
	}
	return record, nil
}
