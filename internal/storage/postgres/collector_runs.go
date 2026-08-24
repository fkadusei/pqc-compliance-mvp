package postgres

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

const collectorRunTTL = 5 * time.Minute

// LeaseNextCollectorRun creates one immutable, short-lived authority from the
// latest administrator lifecycle and dispatch decisions. The authenticated
// collector supplies only its identity; it cannot choose the target or scope.
func (s *Store) LeaseNextCollectorRun(ctx context.Context, organizationID, collectorID string, now time.Time) (discovery.CollectorAuthority, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.CollectorAuthority{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(collectorID) || now.IsZero() || !isUTC(now) {
		return discovery.CollectorAuthority{}, invalidInput(errors.New("lease collector run: invalid collector or timestamp"))
	}
	var authority discovery.CollectorAuthority
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		// Return an already-issued active authority to its exact collector. This
		// makes lease response loss recoverable and lets an administrator-created
		// replacement authority be picked up without mutating either run.
		var activeBody []byte
		err := tx.QueryRowContext(ctx, `SELECT authority_json FROM discovery_collector_run_authorities AS run
			WHERE organization_id=$1 AND collector_id=$2 AND expires_at>$3
				AND NOT EXISTS (SELECT 1 FROM discovery_collector_run_outcomes AS outcome
					WHERE outcome.organization_id=run.organization_id AND outcome.run_id=run.run_id)
			ORDER BY authorized_at,run_id LIMIT 1`, organizationID, collectorID, now).Scan(&activeBody)
		if err == nil {
			if json.Unmarshal(activeBody, &authority) != nil || discovery.ValidateCollectorAuthority(authority, now) != nil ||
				authority.OrganizationID != organizationID || authority.CollectorID != collectorID {
				return errors.New("lease collector run: active authority unavailable")
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("lease collector run: inspect active authority: %w", err)
		}
		var assetID string
		err = tx.QueryRowContext(ctx, `WITH current_lifecycle AS (
			SELECT DISTINCT ON (asset_id) asset_id,version,integration_id,scope_id,cadence_seconds
			FROM discovery_lifecycle_configs
			WHERE organization_id=$1 AND source_kind='repository-collector'
			ORDER BY asset_id,version DESC
		), current_dispatch AS (
			SELECT DISTINCT ON (asset_id) asset_id,enabled,integration_id,repository_id,repository_ref
			FROM discovery_dispatch_configs WHERE organization_id=$1 ORDER BY asset_id,version DESC
		)
		SELECT lifecycle.asset_id FROM current_lifecycle AS lifecycle
		JOIN current_dispatch AS dispatch USING (asset_id)
		LEFT JOIN LATERAL (
			SELECT state FROM discovery_lifecycle_events AS event
			WHERE event.organization_id=$1 AND event.asset_id=lifecycle.asset_id
			ORDER BY (state='RETIRED') DESC,recorded_at DESC,effective_at DESC,event_digest DESC LIMIT 1
		) AS event ON true
		LEFT JOIN LATERAL (
			SELECT authorized_at,expires_at FROM discovery_collector_run_authorities AS run
			WHERE run.organization_id=$1 AND run.asset_id=lifecycle.asset_id
			ORDER BY authorized_at DESC,run_id DESC LIMIT 1
		) AS latest_run ON true
		WHERE dispatch.enabled AND dispatch.integration_id=lifecycle.integration_id
			AND COALESCE(event.state,'') <> 'RETIRED'
			AND (latest_run.authorized_at IS NULL OR $2 >= latest_run.authorized_at + lifecycle.cadence_seconds * interval '1 second')
			AND NOT EXISTS (
				SELECT 1 FROM discovery_collector_run_authorities AS active
				LEFT JOIN discovery_collector_run_outcomes AS outcome
				ON outcome.organization_id=active.organization_id AND outcome.run_id=active.run_id
				WHERE active.organization_id=$1 AND active.asset_id=lifecycle.asset_id
					AND active.expires_at > $2 AND outcome.run_id IS NULL
			)
		ORDER BY lifecycle.asset_id LIMIT 1`, organizationID, now).Scan(&assetID)
		if errors.Is(err, sql.ErrNoRows) {
			return discovery.ErrNoCollectorRunAvailable
		}
		if err != nil {
			return fmt.Errorf("lease collector run: select candidate: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT id FROM assets WHERE organization_id=$1 AND id=$2 FOR UPDATE`,
			organizationID, assetID).Scan(&assetID); err != nil {
			return fmt.Errorf("lease collector run: lock asset: %w", err)
		}
		var configVersion int64
		var integrationID, scopeID, repositoryID, repositoryRef string
		err = tx.QueryRowContext(ctx, `WITH lifecycle AS (
			SELECT version,integration_id,scope_id FROM discovery_lifecycle_configs
			WHERE organization_id=$1 AND asset_id=$2 AND source_kind='repository-collector' ORDER BY version DESC LIMIT 1
		), dispatch AS (
			SELECT enabled,integration_id,repository_id,repository_ref FROM discovery_dispatch_configs
			WHERE organization_id=$1 AND asset_id=$2 ORDER BY version DESC LIMIT 1
		)
		SELECT lifecycle.version,lifecycle.integration_id,lifecycle.scope_id,dispatch.repository_id,dispatch.repository_ref
		FROM lifecycle,dispatch WHERE dispatch.enabled AND dispatch.integration_id=lifecycle.integration_id`, organizationID, assetID).
			Scan(&configVersion, &integrationID, &scopeID, &repositoryID, &repositoryRef)
		if errors.Is(err, sql.ErrNoRows) {
			return discovery.ErrNoCollectorRunAvailable
		}
		if err != nil {
			return fmt.Errorf("lease collector run: reload governance: %w", err)
		}
		runID, err := newCollectorRunID()
		if err != nil {
			return err
		}
		authority = discovery.CollectorAuthority{SchemaVersion: discovery.CollectorAuthoritySchemaVersion,
			OrganizationID: organizationID, CollectorID: collectorID, IntegrationID: integrationID, ScopeID: scopeID,
			RunID: runID, AssetID: assetID, RepositoryID: repositoryID, Ref: repositoryRef,
			AuthorizedAt: now, ExpiresAt: now.Add(collectorRunTTL)}
		if err := discovery.ValidateCollectorAuthority(authority, now); err != nil {
			return errors.New("lease collector run: governed authority failed validation")
		}
		body, err := json.Marshal(authority)
		if err != nil {
			return fmt.Errorf("lease collector run: encode authority: %w", err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO discovery_collector_run_authorities(
			organization_id,run_id,collector_id,asset_id,lifecycle_config_version,integration_id,scope_id,
			repository_id,repository_ref,authorized_at,expires_at,authority_json
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, organizationID, runID, collectorID, assetID,
			configVersion, integrationID, scopeID, repositoryID, repositoryRef, now, authority.ExpiresAt, body)
		if err != nil {
			return fmt.Errorf("lease collector run: persist authority: %w", err)
		}
		return insertAudit(ctx, tx, organizationID, "repository_collector", collectorID, "collector_run.authorized",
			"collector_run", runID, map[string]any{"asset_id": assetID, "scope_id": scopeID,
				"integration_id": integrationID, "expires_at": authority.ExpiresAt})
	})
	if err != nil {
		return discovery.CollectorAuthority{}, err
	}
	return authority, nil
}

func (s *Store) CompleteCollectorRun(ctx context.Context, organizationID, collectorID string,
	outcome discovery.CollectorRunOutcome, now time.Time) error {
	if err := validateOrganizationID(organizationID); err != nil {
		return invalidInput(err)
	}
	if !actorIDPattern.MatchString(collectorID) || now.IsZero() || !isUTC(now) ||
		discovery.ValidateCollectorRunOutcome(outcome) != nil || !outcome.CompletedAt.Equal(now) {
		return invalidInput(errors.New("complete collector run: invalid collector, outcome, or timestamp"))
	}
	body, err := json.Marshal(outcome)
	if err != nil {
		return fmt.Errorf("complete collector run: encode outcome: %w", err)
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var authorityBody []byte
		var storedCollector, scopeID string
		var expiresAt time.Time
		err := tx.QueryRowContext(ctx, `SELECT authority_json,collector_id,scope_id,expires_at
			FROM discovery_collector_run_authorities WHERE organization_id=$1 AND run_id=$2`, organizationID, outcome.RunID).
			Scan(&authorityBody, &storedCollector, &scopeID, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("complete collector run: authority: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("complete collector run: load authority: %w", err)
		}
		if storedCollector != collectorID || scopeID != outcome.Coverage.ScopeID || now.After(expiresAt.Add(5*time.Minute)) {
			return fmt.Errorf("complete collector run: authority mismatch or reporting window expired: %w", ErrCredentialNotAuthorized)
		}
		var authority discovery.CollectorAuthority
		if json.Unmarshal(authorityBody, &authority) != nil || authority.OrganizationID != organizationID ||
			authority.RunID != outcome.RunID || authority.CollectorID != collectorID {
			return fmt.Errorf("complete collector run: persisted authority mismatch: %w", ErrCredentialNotAuthorized)
		}
		var observationExists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
			SELECT 1 FROM asset_observations WHERE organization_id=$1 AND integration_id=$2 AND delivery_id=$3
				AND asset_id=$4 AND source_kind='repository-collector'
		)`, organizationID, authority.IntegrationID, authority.RunID, authority.AssetID).Scan(&observationExists); err != nil {
			return fmt.Errorf("complete collector run: verify durable observation: %w", err)
		}
		// COMPLETE is a server-verifiable claim. FAILED may coexist with an
		// observation when the collector lost the successful intake response;
		// retaining that closed failure is safer than orphaning the run.
		if outcome.Coverage.State == discovery.CoverageComplete && !observationExists {
			return fmt.Errorf("complete collector run: complete coverage has no durable observation: %w", ErrConflict)
		}
		var existing []byte
		err = tx.QueryRowContext(ctx, `SELECT outcome_json FROM discovery_collector_run_outcomes
			WHERE organization_id=$1 AND run_id=$2`, organizationID, outcome.RunID).Scan(&existing)
		if err == nil {
			var stored discovery.CollectorRunOutcome
			if json.Unmarshal(existing, &stored) != nil || stored != outcome {
				return fmt.Errorf("complete collector run: changed replay: %w", ErrConflict)
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("complete collector run: load replay: %w", err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO discovery_collector_run_outcomes(
			organization_id,run_id,collector_id,schema_version,coverage_state,expected_targets,observed_targets,
			failure_code,completed_at,outcome_json
		) VALUES($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''),$9,$10)`, organizationID, outcome.RunID, collectorID,
			outcome.SchemaVersion, outcome.Coverage.State, outcome.Coverage.ExpectedTargets,
			outcome.Coverage.ObservedTargets, outcome.Coverage.FailureCode, now, body)
		if err != nil {
			return fmt.Errorf("complete collector run: persist: %w", err)
		}
		return insertAudit(ctx, tx, organizationID, "repository_collector", collectorID, "collector_run.completed",
			"collector_run", outcome.RunID, map[string]any{"coverage_state": outcome.Coverage.State,
				"failure_code": outcome.Coverage.FailureCode, "expected_targets": 1,
				"observed_targets": outcome.Coverage.ObservedTargets})
	})
}

func (s *Store) AcceptCollectorObservation(ctx context.Context, organizationID, collectorID, runID string,
	observation discovery.Observation, receivedAt time.Time) (discovery.DurableAcceptance, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.DurableAcceptance{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(collectorID) || !actorIDPattern.MatchString(runID) || receivedAt.IsZero() || !isUTC(receivedAt) ||
		discovery.ValidateObservation(observation) != nil || observation.OrganizationID != organizationID ||
		observation.Source.Kind != discovery.SourceRepositoryCollector || observation.Source.DeliveryID != runID {
		return discovery.DurableAcceptance{}, invalidInput(errors.New("accept collector observation: invalid identity, observation, or timestamp"))
	}
	var authority discovery.CollectorAuthority
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var body []byte
		err := tx.QueryRowContext(ctx, `SELECT authority_json FROM discovery_collector_run_authorities
			WHERE organization_id=$1 AND run_id=$2 AND collector_id=$3`, organizationID, runID, collectorID).Scan(&body)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("accept collector observation: authority: %w", ErrNotFound)
		}
		if err != nil || json.Unmarshal(body, &authority) != nil {
			return errors.New("accept collector observation: persisted authority unavailable")
		}
		var completed bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM discovery_collector_run_outcomes
			WHERE organization_id=$1 AND run_id=$2)`, organizationID, runID).Scan(&completed); err != nil {
			return fmt.Errorf("accept collector observation: inspect outcome: %w", err)
		}
		if completed || !receivedAt.Before(authority.ExpiresAt) || authority.OrganizationID != organizationID ||
			authority.CollectorID != collectorID || observation.AssetID != authority.AssetID ||
			observation.Source.IntegrationID != authority.IntegrationID || observation.Target.RepositoryID != authority.RepositoryID ||
			observation.Target.Ref != authority.Ref {
			return fmt.Errorf("accept collector observation: authority mismatch: %w", ErrCredentialNotAuthorized)
		}
		return nil
	})
	if err != nil {
		return discovery.DurableAcceptance{}, err
	}
	return s.AcceptAssetObservation(ctx, organizationID, observation, receivedAt)
}

func (s *Store) AuthorizeCollectorCredential(ctx context.Context, organizationID, brokerID string,
	request discovery.CollectorCredentialAuthorization, now time.Time) (discovery.CollectorCredentialAuthorizationGrant, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.CollectorCredentialAuthorizationGrant{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(brokerID) || request.SchemaVersion != discovery.CollectorAuthoritySchemaVersion ||
		now.IsZero() || !isUTC(now) || discovery.ValidateCollectorAuthority(request.Authority, now) != nil ||
		request.Authority.OrganizationID != organizationID {
		return discovery.CollectorCredentialAuthorizationGrant{}, invalidInput(errors.New("authorize collector credential: invalid broker, authority, or timestamp"))
	}
	var authorization discovery.CollectorCredentialAuthorizationGrant
	var decisionErr error
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		decisionErr = nil
		if err := lockCollectorCredentialScope(ctx, tx, request.Authority); err != nil {
			return err
		}
		var body []byte
		var collectorID string
		var expiresAt time.Time
		err := tx.QueryRowContext(ctx, `SELECT authority_json,collector_id,expires_at
			FROM discovery_collector_run_authorities WHERE organization_id=$1 AND run_id=$2`, organizationID, request.Authority.RunID).
			Scan(&body, &collectorID, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			decisionErr = ErrCredentialNotAuthorized
			return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "collector_credential.denied",
				"collector_run", request.Authority.RunID, map[string]any{"decision": "AUTHORITY_NOT_FOUND"})
		}
		if err != nil {
			return fmt.Errorf("authorize collector credential: load authority: %w", err)
		}
		stored := discovery.CollectorAuthority{}
		if json.Unmarshal(body, &stored) != nil || stored != request.Authority || collectorID != request.Authority.CollectorID ||
			!now.Before(expiresAt) {
			decisionErr = ErrCredentialNotAuthorized
			return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "collector_credential.denied",
				"collector_run", request.Authority.RunID, map[string]any{"decision": "AUTHORITY_MISMATCH"})
		}
		var completed bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM discovery_collector_run_outcomes
			WHERE organization_id=$1 AND run_id=$2)`, organizationID, request.Authority.RunID).Scan(&completed); err != nil {
			return fmt.Errorf("authorize collector credential: inspect outcome: %w", err)
		}
		if completed {
			decisionErr = ErrCredentialNotAuthorized
			return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "collector_credential.denied",
				"collector_run", request.Authority.RunID, map[string]any{"decision": "RUN_COMPLETED"})
		}
		if err := enforceCollectorCredentialQuarantine(ctx, tx, request.Authority, now); errors.Is(err, ErrCredentialNotAuthorized) {
			decisionErr = ErrCredentialNotAuthorized
			return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "collector_credential.denied",
				"collector_run", request.Authority.RunID, map[string]any{"decision": "REVOCATION_UNCERTAIN"})
		} else if err != nil {
			return err
		}
		authorization, err = insertCollectorCredentialAuthorization(ctx, tx, brokerID, request.Authority, expiresAt.UTC(), now)
		if err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "collector_credential.authorized",
			"collector_run", request.Authority.RunID, map[string]any{"decision": "AUTHORIZED", "authorized_until": authorization.AuthorizedUntil,
				"credential_id": authorization.CredentialID})
	})
	if err != nil {
		return discovery.CollectorCredentialAuthorizationGrant{}, err
	}
	if decisionErr != nil {
		return discovery.CollectorCredentialAuthorizationGrant{}, decisionErr
	}
	return authorization, nil
}

func newCollectorRunID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", errors.New("lease collector run: generate opaque run identity")
	}
	return "run-" + hex.EncodeToString(value[:]), nil
}
