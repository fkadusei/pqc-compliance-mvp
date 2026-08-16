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

var ErrNoLifecycleTransitionAvailable = errors.New("postgres control plane: no discovery lifecycle transition available")

type retryableLifecycleConflict struct{ cause error }

func (err retryableLifecycleConflict) Error() string {
	return "discovery lifecycle: concurrent immutable transition"
}
func (err retryableLifecycleConflict) Unwrap() error    { return err.cause }
func (err retryableLifecycleConflict) SQLState() string { return "40001" }

// RegisterDiscoveryLifecycleConfig appends one administrator-governed
// schedule. The exact integration must already be authorized by the current
// discovery dispatch configuration for the repository asset.
func (s *Store) RegisterDiscoveryLifecycleConfig(ctx context.Context, organizationID, actorID string,
	config discovery.LifecycleConfig) (discovery.LifecycleConfigRecord, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.LifecycleConfigRecord{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) || discovery.ValidateLifecycleConfig(config) != nil {
		return discovery.LifecycleConfigRecord{}, invalidInput(errors.New("register discovery lifecycle config: invalid actor or config"))
	}
	digest, err := discovery.DigestLifecycleConfig(config)
	if err != nil {
		return discovery.LifecycleConfigRecord{}, invalidInput(err)
	}
	body, err := json.Marshal(config)
	if err != nil {
		return discovery.LifecycleConfigRecord{}, fmt.Errorf("register discovery lifecycle config: encode: %w", err)
	}
	record := discovery.LifecycleConfigRecord{Config: config, Digest: digest, CreatedBy: actorID}
	err = s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var assetType string
		if err := tx.QueryRowContext(ctx, `SELECT type FROM assets WHERE organization_id=$1 AND id=$2 FOR UPDATE`,
			organizationID, config.AssetID).Scan(&assetType); errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("register discovery lifecycle config: governed asset: %w", ErrNotFound)
		} else if err != nil {
			return fmt.Errorf("register discovery lifecycle config: load asset: %w", err)
		}
		if assetType != "repository" {
			return invalidInput(errors.New("register discovery lifecycle config: only repository assets are supported"))
		}
		retired, err := assetLifecycleRetired(ctx, tx, organizationID, config.AssetID)
		if err != nil {
			return err
		}
		if retired {
			return fmt.Errorf("register discovery lifecycle config: %w", discovery.ErrAssetRetired)
		}
		var governedIntegration string
		err = tx.QueryRowContext(ctx, `SELECT integration_id FROM discovery_dispatch_configs
			WHERE organization_id=$1 AND asset_id=$2 ORDER BY version DESC LIMIT 1`, organizationID, config.AssetID).Scan(&governedIntegration)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("register discovery lifecycle config: dispatch authority: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("register discovery lifecycle config: load dispatch authority: %w", err)
		}
		if governedIntegration != config.IntegrationID {
			return invalidInput(errors.New("register discovery lifecycle config: integration does not match governed dispatch authority"))
		}
		var greatest sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT max(version) FROM discovery_lifecycle_configs
			WHERE organization_id=$1 AND asset_id=$2`, organizationID, config.AssetID).Scan(&greatest); err != nil {
			return fmt.Errorf("register discovery lifecycle config: inspect version: %w", err)
		}
		expected := int64(1)
		if greatest.Valid {
			expected = greatest.Int64 + 1
		}
		if greatest.Valid && config.Version <= greatest.Int64 {
			var existingDigest, createdBy string
			var createdAt time.Time
			err := tx.QueryRowContext(ctx, `SELECT config_digest,created_by,created_at FROM discovery_lifecycle_configs
				WHERE organization_id=$1 AND asset_id=$2 AND version=$3`, organizationID, config.AssetID, config.Version).
				Scan(&existingDigest, &createdBy, &createdAt)
			if errors.Is(err, sql.ErrNoRows) || existingDigest != digest {
				return fmt.Errorf("register discovery lifecycle config: immutable version conflicts with history: %w", ErrConflict)
			}
			if err != nil {
				return fmt.Errorf("register discovery lifecycle config: load immutable version: %w", err)
			}
			record.CreatedBy, record.CreatedAt = createdBy, createdAt.UTC()
			return nil
		}
		if config.Version != expected {
			return invalidInput(fmt.Errorf("register discovery lifecycle config: version must be %d", expected))
		}
		err = tx.QueryRowContext(ctx, `INSERT INTO discovery_lifecycle_configs(
			organization_id,asset_id,version,schema_version,source_kind,integration_id,scope_id,
			cadence_seconds,stale_after_seconds,missing_after_seconds,config_digest,config_json,created_by
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING created_at`, organizationID,
			config.AssetID, config.Version, config.SchemaVersion, config.SourceKind, config.IntegrationID, config.ScopeID,
			config.CadenceSeconds, config.StaleAfterSeconds, config.MissingAfterSeconds, digest, body, actorID).Scan(&record.CreatedAt)
		if err != nil {
			return fmt.Errorf("register discovery lifecycle config: persist: %w", err)
		}
		return insertAudit(ctx, tx, organizationID, "user", actorID, "discovery_lifecycle_config.registered",
			"discovery_lifecycle_config", config.AssetID, map[string]any{"version": config.Version, "scope_id": config.ScopeID,
				"integration_id": config.IntegrationID, "config_digest": digest})
	})
	if err != nil {
		return discovery.LifecycleConfigRecord{}, err
	}
	record.CreatedAt = record.CreatedAt.UTC()
	return record, nil
}

// ReconcileNextDiscoveryLifecycle appends at most one due deterministic
// visibility transition. It does not create a scan job or alter posture.
func (s *Store) ReconcileNextDiscoveryLifecycle(ctx context.Context, organizationID string, now time.Time) (discovery.LifecycleEventRecord, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.LifecycleEventRecord{}, invalidInput(err)
	}
	if now.IsZero() || !isUTC(now) {
		return discovery.LifecycleEventRecord{}, invalidInput(errors.New("reconcile discovery lifecycle: now must be a non-zero UTC timestamp"))
	}
	var result discovery.LifecycleEventRecord
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		result = discovery.LifecycleEventRecord{}
		var assetID string
		err := tx.QueryRowContext(ctx, `WITH current_configs AS (
			SELECT DISTINCT ON (asset_id) asset_id,version,created_at,stale_after_seconds,missing_after_seconds
			FROM discovery_lifecycle_configs WHERE organization_id=$1 ORDER BY asset_id,version DESC
		)
		SELECT c.asset_id FROM current_configs AS c
		LEFT JOIN LATERAL (
			SELECT observed_at FROM asset_observations AS o
			WHERE o.organization_id=$1 AND o.asset_id=c.asset_id
			ORDER BY observed_at DESC,accepted_at DESC,observation_digest DESC LIMIT 1
		) AS o ON true
		LEFT JOIN LATERAL (
			SELECT state,config_version FROM discovery_lifecycle_events AS e
			WHERE e.organization_id=$1 AND e.asset_id=c.asset_id
			ORDER BY (state='RETIRED') DESC,recorded_at DESC,effective_at DESC,event_digest DESC LIMIT 1
		) AS e ON true
		WHERE COALESCE(e.state,'') <> 'RETIRED' AND (
			e.state IS NULL OR e.config_version <> c.version OR e.state <> CASE
				WHEN o.observed_at IS NULL AND $2 >= c.created_at + c.missing_after_seconds * interval '1 second' THEN 'MISSING'
				WHEN o.observed_at IS NULL THEN 'AWAITING'
				WHEN $2 >= o.observed_at + c.missing_after_seconds * interval '1 second' THEN 'MISSING'
				WHEN $2 >= o.observed_at + c.stale_after_seconds * interval '1 second' THEN 'STALE'
				ELSE 'CURRENT' END
		) ORDER BY c.asset_id LIMIT 1`, organizationID, now).Scan(&assetID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoLifecycleTransitionAvailable
		}
		if err != nil {
			return fmt.Errorf("reconcile discovery lifecycle: select candidate: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT id FROM assets WHERE organization_id=$1 AND id=$2 FOR UPDATE`,
			organizationID, assetID).Scan(&assetID); err != nil {
			return fmt.Errorf("reconcile discovery lifecycle: lock asset: %w", err)
		}
		config, found, err := loadCurrentLifecycleConfig(ctx, tx, organizationID, assetID)
		if err != nil || !found {
			if err == nil {
				err = ErrNotFound
			}
			return fmt.Errorf("reconcile discovery lifecycle: load config: %w", err)
		}
		latestObservation, observationFound, err := loadLatestAssetObservation(ctx, tx, organizationID, assetID)
		if err != nil {
			return err
		}
		var observation *discovery.Record
		if observationFound {
			observation = &latestObservation
		}
		previousEvent, eventFound, err := loadLatestLifecycleEvent(ctx, tx, organizationID, assetID)
		if err != nil {
			return err
		}
		var previous *discovery.LifecycleEventRecord
		if eventFound {
			previous = &previousEvent
		}
		decision, err := discovery.EvaluateLifecycle(organizationID, config, observation, previous, now)
		if err != nil {
			return err
		}
		if !decision.Changed {
			return ErrNoLifecycleTransitionAvailable
		}
		result = discovery.LifecycleEventRecord{Event: decision.Event, Digest: decision.Digest,
			RecordedAt: now, RecordedBy: discovery.LifecycleSystemActorID}
		if err := persistLifecycleEvent(ctx, tx, result); err != nil {
			if hasSQLState(err, "23505") {
				return retryableLifecycleConflict{cause: err}
			}
			return err
		}
		return insertAudit(ctx, tx, organizationID, "system", discovery.LifecycleSystemActorID,
			"asset_visibility.changed", "asset", assetID, map[string]any{"state": decision.Event.State,
				"reason": decision.Event.Reason, "config_version": decision.Event.ConfigVersion,
				"event_digest": decision.Digest, "effective_at": decision.Event.EffectiveAt})
	})
	if err != nil {
		return discovery.LifecycleEventRecord{}, err
	}
	return result, nil
}

// RetireDiscoveryAsset records an explicit, authenticated administrator
// decision. Retirement is never inferred from elapsed time or provider input.
func (s *Store) RetireDiscoveryAsset(ctx context.Context, organizationID, actorID string,
	request discovery.RetirementRequest, now time.Time) (discovery.LifecycleEventRecord, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.LifecycleEventRecord{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) || discovery.ValidateRetirementRequest(request) != nil ||
		now.IsZero() || !isUTC(now) {
		return discovery.LifecycleEventRecord{}, invalidInput(errors.New("retire discovery asset: invalid actor, request, or time"))
	}
	var result discovery.LifecycleEventRecord
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		result = discovery.LifecycleEventRecord{}
		var assetID string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM assets WHERE organization_id=$1 AND id=$2 FOR UPDATE`,
			organizationID, request.AssetID).Scan(&assetID); errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("retire discovery asset: %w", ErrNotFound)
		} else if err != nil {
			return fmt.Errorf("retire discovery asset: lock asset: %w", err)
		}
		existing, found, err := loadLifecycleEventByRequest(ctx, tx, organizationID, request.RequestID)
		if err != nil {
			return err
		}
		if found {
			if existing.Event.AssetID != request.AssetID || existing.Event.RetirementCode != request.ReasonCode ||
				!existing.Event.EffectiveAt.Equal(request.EffectiveAt) {
				return fmt.Errorf("retire discovery asset: request replay conflicts with accepted content: %w", ErrConflict)
			}
			result = existing
			return nil
		}
		config, found, err := loadCurrentLifecycleConfig(ctx, tx, organizationID, request.AssetID)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("retire discovery asset: lifecycle config: %w", ErrNotFound)
		}
		previous, found, err := loadLatestLifecycleEvent(ctx, tx, organizationID, request.AssetID)
		if err != nil {
			return err
		}
		if found && previous.Event.State == discovery.VisibilityRetired {
			return fmt.Errorf("retire discovery asset: asset already retired by another request: %w", ErrConflict)
		}
		decision, err := discovery.BuildRetirementEvent(organizationID, config, request, now)
		if err != nil {
			return invalidInput(err)
		}
		result = discovery.LifecycleEventRecord{Event: decision.Event, Digest: decision.Digest, RecordedAt: now, RecordedBy: actorID}
		if err := persistLifecycleEvent(ctx, tx, result); err != nil {
			if hasSQLState(err, "23505") {
				return retryableLifecycleConflict{cause: err}
			}
			return err
		}
		return insertAudit(ctx, tx, organizationID, "user", actorID, "asset_visibility.retired", "asset", request.AssetID,
			map[string]any{"request_id": request.RequestID, "reason_code": request.ReasonCode,
				"event_digest": decision.Digest, "effective_at": request.EffectiveAt})
	})
	if err != nil {
		return discovery.LifecycleEventRecord{}, err
	}
	return result, nil
}

func loadCurrentLifecycleConfig(ctx context.Context, tx *sql.Tx, organizationID, assetID string) (discovery.LifecycleConfigRecord, bool, error) {
	var body []byte
	var record discovery.LifecycleConfigRecord
	var relational discovery.LifecycleConfig
	err := tx.QueryRowContext(ctx, `SELECT config_json,config_digest,created_at,created_by,version,schema_version,source_kind,
		integration_id,scope_id,cadence_seconds,stale_after_seconds,missing_after_seconds
		FROM discovery_lifecycle_configs WHERE organization_id=$1 AND asset_id=$2 ORDER BY version DESC LIMIT 1`,
		organizationID, assetID).Scan(&body, &record.Digest, &record.CreatedAt, &record.CreatedBy, &relational.Version,
		&relational.SchemaVersion, &relational.SourceKind, &relational.IntegrationID, &relational.ScopeID,
		&relational.CadenceSeconds, &relational.StaleAfterSeconds, &relational.MissingAfterSeconds)
	if errors.Is(err, sql.ErrNoRows) {
		return discovery.LifecycleConfigRecord{}, false, nil
	}
	if err != nil {
		return discovery.LifecycleConfigRecord{}, false, fmt.Errorf("load discovery lifecycle config: %w", err)
	}
	relational.AssetID = assetID
	if err := json.Unmarshal(body, &record.Config); err != nil || discovery.ValidateLifecycleConfig(record.Config) != nil || record.Config != relational {
		return discovery.LifecycleConfigRecord{}, false, errors.New("load discovery lifecycle config: persisted config failed validation")
	}
	digest, err := discovery.DigestLifecycleConfig(record.Config)
	if err != nil || digest != record.Digest {
		return discovery.LifecycleConfigRecord{}, false, errors.New("load discovery lifecycle config: persisted digest mismatch")
	}
	record.CreatedAt = record.CreatedAt.UTC()
	return record, true, nil
}

func loadLatestLifecycleEvent(ctx context.Context, tx *sql.Tx, organizationID, assetID string) (discovery.LifecycleEventRecord, bool, error) {
	return scanLifecycleEvent(tx.QueryRowContext(ctx, `SELECT event_json,event_digest,recorded_at,recorded_by,asset_id,
		config_version,state,reason,basis_at,effective_at,request_id,retirement_reason_code
		FROM discovery_lifecycle_events WHERE organization_id=$1 AND asset_id=$2
		ORDER BY (state='RETIRED') DESC,recorded_at DESC,effective_at DESC,event_digest DESC LIMIT 1`, organizationID, assetID), organizationID, assetID, "")
}

func loadLifecycleEventByRequest(ctx context.Context, tx *sql.Tx, organizationID, requestID string) (discovery.LifecycleEventRecord, bool, error) {
	return scanLifecycleEvent(tx.QueryRowContext(ctx, `SELECT event_json,event_digest,recorded_at,recorded_by,asset_id,
		config_version,state,reason,basis_at,effective_at,request_id,retirement_reason_code
		FROM discovery_lifecycle_events WHERE organization_id=$1 AND request_id=$2`, organizationID, requestID), organizationID, "", requestID)
}

func scanLifecycleEvent(row rowScanner, organizationID, assetID, requestID string) (discovery.LifecycleEventRecord, bool, error) {
	var body []byte
	var record discovery.LifecycleEventRecord
	var relationalAssetID, relationalRequestID string
	var state discovery.VisibilityState
	var reason discovery.VisibilityReason
	var retirementCode discovery.RetirementReason
	var configVersion int64
	var basisAt, effectiveAt time.Time
	var nullableRequest, nullableRetirement sql.NullString
	if err := row.Scan(&body, &record.Digest, &record.RecordedAt, &record.RecordedBy, &relationalAssetID,
		&configVersion, &state, &reason, &basisAt, &effectiveAt, &nullableRequest, &nullableRetirement); errors.Is(err, sql.ErrNoRows) {
		return discovery.LifecycleEventRecord{}, false, nil
	} else if err != nil {
		return discovery.LifecycleEventRecord{}, false, fmt.Errorf("load discovery lifecycle event: %w", err)
	}
	if nullableRequest.Valid {
		relationalRequestID = nullableRequest.String
	}
	if nullableRetirement.Valid {
		retirementCode = discovery.RetirementReason(nullableRetirement.String)
	}
	if err := json.Unmarshal(body, &record.Event); err != nil || discovery.ValidateLifecycleEvent(record.Event) != nil ||
		record.Event.OrganizationID != organizationID || record.Event.AssetID != relationalAssetID ||
		record.Event.ConfigVersion != configVersion || record.Event.State != state || record.Event.Reason != reason ||
		!record.Event.BasisAt.Equal(basisAt) || !record.Event.EffectiveAt.Equal(effectiveAt) ||
		record.Event.RequestID != relationalRequestID || record.Event.RetirementCode != retirementCode ||
		(assetID != "" && assetID != relationalAssetID) || (requestID != "" && requestID != relationalRequestID) {
		return discovery.LifecycleEventRecord{}, false, errors.New("load discovery lifecycle event: persisted event failed validation")
	}
	digest, err := discovery.DigestLifecycleEvent(record.Event)
	if err != nil || digest != record.Digest {
		return discovery.LifecycleEventRecord{}, false, errors.New("load discovery lifecycle event: persisted digest mismatch")
	}
	record.RecordedAt = record.RecordedAt.UTC()
	return record, true, nil
}

func persistLifecycleEvent(ctx context.Context, tx *sql.Tx, record discovery.LifecycleEventRecord) error {
	if err := discovery.ValidateLifecycleEvent(record.Event); err != nil || record.RecordedAt.IsZero() || !isUTC(record.RecordedAt) ||
		!actorIDPattern.MatchString(record.RecordedBy) {
		return invalidInput(errors.New("persist discovery lifecycle event: invalid event, actor, or time"))
	}
	digest, err := discovery.DigestLifecycleEvent(record.Event)
	if err != nil || digest != record.Digest {
		return invalidInput(errors.New("persist discovery lifecycle event: digest verification failed"))
	}
	body, err := json.Marshal(record.Event)
	if err != nil {
		return fmt.Errorf("persist discovery lifecycle event: encode: %w", err)
	}
	var requestID, retirementCode any
	if record.Event.RequestID != "" {
		requestID = record.Event.RequestID
	}
	if record.Event.RetirementCode != "" {
		retirementCode = record.Event.RetirementCode
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO discovery_lifecycle_events(
		organization_id,asset_id,event_digest,schema_version,config_version,state,reason,basis_at,effective_at,
		request_id,retirement_reason_code,event_json,recorded_by,recorded_at
	) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, record.Event.OrganizationID,
		record.Event.AssetID, record.Digest, record.Event.SchemaVersion, record.Event.ConfigVersion, record.Event.State,
		record.Event.Reason, record.Event.BasisAt, record.Event.EffectiveAt, requestID, retirementCode, body,
		record.RecordedBy, record.RecordedAt)
	if err != nil {
		return fmt.Errorf("persist discovery lifecycle event: %w", err)
	}
	return nil
}

func assetLifecycleRetired(ctx context.Context, tx *sql.Tx, organizationID, assetID string) (bool, error) {
	record, found, err := loadLatestLifecycleEvent(ctx, tx, organizationID, assetID)
	if err != nil {
		return false, err
	}
	return found && record.Event.State == discovery.VisibilityRetired, nil
}
