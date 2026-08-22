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

type storedWebhookSecretGovernance struct {
	Record        discovery.WebhookSecretGovernanceRecord
	RequestDigest string
}

// RegisterWebhookSecretActivation appends one exact organization-admin
// decision. PostgreSQL stores only opaque references and bounded lifecycle
// metadata; secret values, hashes, signatures, payloads and provider paths are
// never accepted by this contract.
func (s *Store) RegisterWebhookSecretActivation(ctx context.Context, organizationID, actorID string,
	request discovery.WebhookSecretActivationRequest, now time.Time) (discovery.WebhookSecretGovernanceRecord, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.WebhookSecretGovernanceRecord{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) || discovery.ValidateWebhookSecretActivationRequest(request) != nil ||
		now.IsZero() || !isUTC(now) || !request.ValidUntil.After(now) ||
		request.ValidUntil.After(now.Add(discovery.MaxWebhookSecretValidity)) {
		return discovery.WebhookSecretGovernanceRecord{}, invalidInput(errors.New("activate webhook secret: invalid authority, request, or time"))
	}
	requestDigest, err := discovery.DigestWebhookSecretActivationRequest(request)
	if err != nil {
		return discovery.WebhookSecretGovernanceRecord{}, invalidInput(err)
	}
	var result discovery.WebhookSecretGovernanceRecord
	err = s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if err := lockWebhookSecretGovernance(ctx, tx, organizationID, request.RequestID, request.IntegrationID); err != nil {
			return err
		}
		existing, found, err := loadWebhookSecretGovernanceByRequest(ctx, tx, organizationID, request.RequestID)
		if err != nil {
			return err
		}
		if found {
			if existing.RequestDigest != requestDigest || existing.Record.Event.IntegrationID != request.IntegrationID ||
				existing.Record.Event.State != discovery.WebhookSecretActive {
				return fmt.Errorf("activate webhook secret: request replay conflicts with accepted content: %w", ErrConflict)
			}
			result = existing.Record
			return nil
		}
		governed, err := currentEnabledDiscoveryIntegration(ctx, tx, organizationID, request.IntegrationID)
		if err != nil {
			return err
		}
		if !governed {
			return fmt.Errorf("activate webhook secret: integration has no enabled governed target: %w", ErrNotFound)
		}
		var reused bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM webhook_secret_governance_events
			WHERE organization_id=$1 AND integration_id=$2 AND (
				active_reference=$3 OR previous_reference=$3 OR active_secret_version=$4 OR previous_secret_version=$4
			))`, organizationID, request.IntegrationID, request.Reference, request.SecretVersion).Scan(&reused); err != nil {
			return fmt.Errorf("activate webhook secret: inspect immutable reference history: %w", err)
		}
		if reused {
			return fmt.Errorf("activate webhook secret: secret reference or version reuse: %w", ErrConflict)
		}
		current, currentFound, err := loadCurrentWebhookSecretGovernance(ctx, tx, organizationID, request.IntegrationID)
		if err != nil {
			return err
		}
		version := int64(1)
		currentVersion := int64(0)
		if currentFound {
			currentVersion = current.Record.Event.GovernanceVersion
		}
		if request.ExpectedCurrentVersion != currentVersion {
			return fmt.Errorf("activate webhook secret: expected current version does not match: %w", ErrConflict)
		}
		var previous *discovery.WebhookSecretReference
		if currentFound {
			version = current.Record.Event.GovernanceVersion + 1
			if current.Record.Event.State == discovery.WebhookSecretActive && current.Record.Event.Active != nil {
				active := current.Record.Event.Active
				if request.Reference == active.Reference || request.SecretVersion == active.Version ||
					(current.Record.Event.Previous != nil && (request.Reference == current.Record.Event.Previous.Reference ||
						request.SecretVersion == current.Record.Event.Previous.Version)) {
					return fmt.Errorf("activate webhook secret: secret reference or version reuse: %w", ErrConflict)
				}
				if now.Before(active.NotAfter) {
					if request.PreviousOverlapSeconds < 1 {
						return invalidInput(errors.New("activate webhook secret: rotating a valid secret requires bounded previous overlap"))
					}
					cutoff := now.Add(time.Duration(request.PreviousOverlapSeconds) * time.Second)
					if active.NotAfter.Before(cutoff) {
						cutoff = active.NotAfter
					}
					if !cutoff.After(now) || !request.ValidUntil.After(cutoff) {
						return invalidInput(errors.New("activate webhook secret: invalid overlap chronology"))
					}
					copyValue := *active
					copyValue.NotAfter = cutoff
					previous = &copyValue
				} else if request.PreviousOverlapSeconds != 0 {
					return invalidInput(errors.New("activate webhook secret: expired authority cannot receive overlap"))
				}
			} else if request.PreviousOverlapSeconds != 0 {
				return invalidInput(errors.New("activate webhook secret: revoked authority cannot receive overlap"))
			}
		} else if request.PreviousOverlapSeconds != 0 {
			return invalidInput(errors.New("activate webhook secret: initial activation cannot receive overlap"))
		}
		active := &discovery.WebhookSecretReference{Reference: request.Reference, Version: request.SecretVersion,
			NotBefore: now, NotAfter: request.ValidUntil}
		event := discovery.WebhookSecretGovernanceEvent{SchemaVersion: discovery.WebhookSecretGovernanceSchemaVersion,
			OrganizationID: organizationID, IntegrationID: request.IntegrationID, GovernanceVersion: version,
			RequestID: request.RequestID, State: discovery.WebhookSecretActive, Active: active,
			Previous: previous, EffectiveAt: now}
		eventDigest, err := discovery.DigestWebhookSecretGovernanceEvent(event)
		if err != nil {
			return invalidInput(err)
		}
		result = discovery.WebhookSecretGovernanceRecord{Event: event, Digest: eventDigest, RecordedAt: now, RecordedBy: actorID}
		if err := persistWebhookSecretGovernance(ctx, tx, result, requestDigest); err != nil {
			return err
		}
		details := map[string]any{"request_id": request.RequestID, "governance_version": version,
			"expected_current_version": request.ExpectedCurrentVersion, "event_digest": eventDigest,
			"secret_version": request.SecretVersion, "valid_until": request.ValidUntil}
		if previous != nil {
			details["previous_secret_version"] = previous.Version
			details["previous_valid_until"] = previous.NotAfter
		}
		return insertAudit(ctx, tx, organizationID, "user", actorID, "webhook_secret.activated",
			"webhook_secret_governance", request.IntegrationID, details)
	})
	if err != nil {
		return discovery.WebhookSecretGovernanceRecord{}, err
	}
	return result, nil
}

func (s *Store) RevokeWebhookSecret(ctx context.Context, organizationID, actorID string,
	request discovery.WebhookSecretRevocationRequest, now time.Time) (discovery.WebhookSecretGovernanceRecord, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.WebhookSecretGovernanceRecord{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) || discovery.ValidateWebhookSecretRevocationRequest(request) != nil ||
		now.IsZero() || !isUTC(now) {
		return discovery.WebhookSecretGovernanceRecord{}, invalidInput(errors.New("revoke webhook secret: invalid authority, request, or time"))
	}
	requestDigest, err := discovery.DigestWebhookSecretRevocationRequest(request)
	if err != nil {
		return discovery.WebhookSecretGovernanceRecord{}, invalidInput(err)
	}
	var result discovery.WebhookSecretGovernanceRecord
	err = s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if err := lockWebhookSecretGovernance(ctx, tx, organizationID, request.RequestID, request.IntegrationID); err != nil {
			return err
		}
		existing, found, err := loadWebhookSecretGovernanceByRequest(ctx, tx, organizationID, request.RequestID)
		if err != nil {
			return err
		}
		if found {
			if existing.RequestDigest != requestDigest || existing.Record.Event.IntegrationID != request.IntegrationID ||
				existing.Record.Event.State != discovery.WebhookSecretRevoked {
				return fmt.Errorf("revoke webhook secret: request replay conflicts with accepted content: %w", ErrConflict)
			}
			result = existing.Record
			return nil
		}
		current, found, err := loadCurrentWebhookSecretGovernance(ctx, tx, organizationID, request.IntegrationID)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("revoke webhook secret: integration governance: %w", ErrNotFound)
		}
		if request.ExpectedCurrentVersion != current.Record.Event.GovernanceVersion {
			return fmt.Errorf("revoke webhook secret: expected current version does not match: %w", ErrConflict)
		}
		if current.Record.Event.State == discovery.WebhookSecretRevoked {
			return fmt.Errorf("revoke webhook secret: integration already revoked: %w", ErrConflict)
		}
		event := discovery.WebhookSecretGovernanceEvent{SchemaVersion: discovery.WebhookSecretGovernanceSchemaVersion,
			OrganizationID: organizationID, IntegrationID: request.IntegrationID,
			GovernanceVersion: current.Record.Event.GovernanceVersion + 1, RequestID: request.RequestID,
			State: discovery.WebhookSecretRevoked, RevocationReason: request.ReasonCode, EffectiveAt: now}
		eventDigest, err := discovery.DigestWebhookSecretGovernanceEvent(event)
		if err != nil {
			return invalidInput(err)
		}
		result = discovery.WebhookSecretGovernanceRecord{Event: event, Digest: eventDigest, RecordedAt: now, RecordedBy: actorID}
		if err := persistWebhookSecretGovernance(ctx, tx, result, requestDigest); err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "user", actorID, "webhook_secret.revoked",
			"webhook_secret_governance", request.IntegrationID, map[string]any{"request_id": request.RequestID,
				"expected_current_version": request.ExpectedCurrentVersion,
				"governance_version":       event.GovernanceVersion, "event_digest": eventDigest,
				"reason_code": request.ReasonCode})
	})
	if err != nil {
		return discovery.WebhookSecretGovernanceRecord{}, err
	}
	return result, nil
}

// CurrentWebhookSecretReferences is the hosted runtime authority consumed by
// every API replica. It returns only the latest currently valid ACTIVE event;
// missing, revoked, expired, malformed or unavailable state closes uniformly.
func (s *Store) CurrentWebhookSecretReferences(ctx context.Context, identity discovery.SourceIdentity,
	now time.Time) ([]discovery.WebhookSecretReference, error) {
	if err := validateOrganizationID(identity.OrganizationID); err != nil ||
		!organizationIDPattern.MatchString(identity.IntegrationID) || now.IsZero() || !isUTC(now) {
		return nil, discovery.ErrWebhookSecretUnavailable
	}
	var references []discovery.WebhookSecretReference
	err := s.withTenantTx(ctx, identity.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		current, found, err := loadCurrentWebhookSecretGovernance(ctx, tx, identity.OrganizationID, identity.IntegrationID)
		if err != nil || !found || current.Record.Event.State != discovery.WebhookSecretActive ||
			current.Record.Event.Active == nil {
			return discovery.ErrWebhookSecretUnavailable
		}
		active := *current.Record.Event.Active
		if now.Before(active.NotBefore) || !now.Before(active.NotAfter) {
			return discovery.ErrWebhookSecretUnavailable
		}
		references = append(references, active)
		if current.Record.Event.Previous != nil {
			previous := *current.Record.Event.Previous
			if !now.Before(previous.NotBefore) && now.Before(previous.NotAfter) {
				references = append(references, previous)
			}
		}
		return nil
	})
	if err != nil || validateWebhookSecretReferenceProjection(references) != nil {
		return nil, discovery.ErrWebhookSecretUnavailable
	}
	return append([]discovery.WebhookSecretReference(nil), references...), nil
}

func (s *Store) GetWebhookSecretGovernanceStatus(ctx context.Context, organizationID, integrationID string,
	now time.Time) (discovery.WebhookSecretGovernanceStatus, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.WebhookSecretGovernanceStatus{}, invalidInput(err)
	}
	if !organizationIDPattern.MatchString(integrationID) || now.IsZero() || !isUTC(now) {
		return discovery.WebhookSecretGovernanceStatus{}, invalidInput(errors.New("webhook secret status: invalid integration or time"))
	}
	status := discovery.WebhookSecretGovernanceStatus{SchemaVersion: discovery.WebhookSecretGovernanceSchemaVersion,
		IntegrationID: integrationID, WindowStart: now.Add(-discovery.WebhookSecretTelemetryWindow), WindowEnd: now}
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		current, found, err := loadCurrentWebhookSecretGovernance(ctx, tx, organizationID, integrationID)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("webhook secret status: %w", ErrNotFound)
		}
		status.State, status.GovernanceVersion = current.Record.Event.State, current.Record.Event.GovernanceVersion
		status.LastChangedAt = current.Record.RecordedAt
		if current.Record.Event.Active != nil {
			status.ActiveSecretVersion = current.Record.Event.Active.Version
			value := current.Record.Event.Active.NotAfter
			status.ActiveNotAfter = &value
			status.RuntimeAvailable = !now.Before(current.Record.Event.Active.NotBefore) && now.Before(current.Record.Event.Active.NotAfter)
		}
		if current.Record.Event.Previous != nil {
			status.PreviousVersion = current.Record.Event.Previous.Version
			value := current.Record.Event.Previous.NotAfter
			status.PreviousNotAfter = &value
		}
		return tx.QueryRowContext(ctx, `SELECT
			count(*) FILTER (WHERE state='ACTIVE'),count(*) FILTER (WHERE state='REVOKED')
			FROM webhook_secret_governance_events WHERE organization_id=$1 AND integration_id=$2
			AND recorded_at >= $3 AND recorded_at < $4`, organizationID, integrationID, status.WindowStart, status.WindowEnd).
			Scan(&status.ActivationEvents, &status.RevocationEvents)
	})
	if err != nil {
		return discovery.WebhookSecretGovernanceStatus{}, err
	}
	if discovery.ValidateWebhookSecretGovernanceStatus(status) != nil {
		return discovery.WebhookSecretGovernanceStatus{}, errors.New("webhook secret status: persisted projection rejected")
	}
	return status, nil
}

func lockWebhookSecretGovernance(ctx context.Context, tx *sql.Tx, organizationID, requestID, integrationID string) error {
	for _, key := range []string{organizationID + "\nwebhook-request\n" + requestID,
		organizationID + "\nwebhook-integration\n" + integrationID} {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key); err != nil {
			return fmt.Errorf("webhook secret governance: acquire authority lock: %w", err)
		}
	}
	return nil
}

func currentEnabledDiscoveryIntegration(ctx context.Context, tx *sql.Tx, organizationID, integrationID string) (bool, error) {
	var found bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM discovery_dispatch_configs AS candidate
		WHERE candidate.organization_id=$1 AND candidate.integration_id=$2 AND candidate.enabled
		AND candidate.version=(SELECT max(current.version) FROM discovery_dispatch_configs AS current
			WHERE current.organization_id=candidate.organization_id AND current.asset_id=candidate.asset_id)
	)`, organizationID, integrationID).Scan(&found)
	if err != nil {
		return false, fmt.Errorf("webhook secret governance: inspect governed integration: %w", err)
	}
	return found, nil
}

func persistWebhookSecretGovernance(ctx context.Context, tx *sql.Tx, record discovery.WebhookSecretGovernanceRecord,
	requestDigest string) error {
	body, err := json.Marshal(record.Event)
	if err != nil {
		return fmt.Errorf("webhook secret governance: encode event: %w", err)
	}
	var activeReference, activeVersion, previousReference, previousVersion, revocationReason any
	var activeNotBefore, activeNotAfter, previousNotBefore, previousNotAfter any
	if record.Event.Active != nil {
		activeReference, activeVersion = record.Event.Active.Reference, record.Event.Active.Version
		activeNotBefore, activeNotAfter = record.Event.Active.NotBefore, record.Event.Active.NotAfter
	}
	if record.Event.Previous != nil {
		previousReference, previousVersion = record.Event.Previous.Reference, record.Event.Previous.Version
		previousNotBefore, previousNotAfter = record.Event.Previous.NotBefore, record.Event.Previous.NotAfter
	}
	if record.Event.RevocationReason != "" {
		revocationReason = record.Event.RevocationReason
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO webhook_secret_governance_events(
		organization_id,integration_id,governance_version,schema_version,request_id,state,request_digest,event_digest,event_json,
		active_reference,active_secret_version,active_not_before,active_not_after,
		previous_reference,previous_secret_version,previous_not_before,previous_not_after,
		revocation_reason_code,effective_at,recorded_at,recorded_by
	) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
		record.Event.OrganizationID, record.Event.IntegrationID, record.Event.GovernanceVersion, record.Event.SchemaVersion,
		record.Event.RequestID, record.Event.State, requestDigest, record.Digest, body, activeReference, activeVersion,
		activeNotBefore, activeNotAfter, previousReference, previousVersion, previousNotBefore, previousNotAfter,
		revocationReason, record.Event.EffectiveAt, record.RecordedAt, record.RecordedBy)
	if err != nil {
		if hasSQLState(err, "23505") {
			return retryableWebhookSecretConflict{cause: err}
		}
		return fmt.Errorf("webhook secret governance: persist event: %w", err)
	}
	return nil
}

type retryableWebhookSecretConflict struct{ cause error }

func (err retryableWebhookSecretConflict) Error() string {
	return "webhook secret governance: concurrent append"
}
func (err retryableWebhookSecretConflict) Unwrap() error    { return err.cause }
func (err retryableWebhookSecretConflict) SQLState() string { return "40001" }

func loadCurrentWebhookSecretGovernance(ctx context.Context, tx *sql.Tx, organizationID,
	integrationID string) (storedWebhookSecretGovernance, bool, error) {
	return scanWebhookSecretGovernance(tx.QueryRowContext(ctx, webhookSecretGovernanceSelect+`
		WHERE organization_id=$1 AND integration_id=$2 ORDER BY governance_version DESC LIMIT 1`,
		organizationID, integrationID), organizationID, integrationID, "")
}

func loadWebhookSecretGovernanceByRequest(ctx context.Context, tx *sql.Tx, organizationID,
	requestID string) (storedWebhookSecretGovernance, bool, error) {
	return scanWebhookSecretGovernance(tx.QueryRowContext(ctx, webhookSecretGovernanceSelect+`
		WHERE organization_id=$1 AND request_id=$2`, organizationID, requestID), organizationID, "", requestID)
}

const webhookSecretGovernanceSelect = `SELECT event_json,event_digest,request_digest,recorded_at,recorded_by,
	integration_id,governance_version,schema_version,request_id,state,
	active_reference,active_secret_version,active_not_before,active_not_after,
	previous_reference,previous_secret_version,previous_not_before,previous_not_after,
	revocation_reason_code,effective_at FROM webhook_secret_governance_events `

func scanWebhookSecretGovernance(row rowScanner, organizationID, integrationID,
	requestID string) (storedWebhookSecretGovernance, bool, error) {
	var body []byte
	var stored storedWebhookSecretGovernance
	var relationalIntegration, relationalSchema, relationalRequest, relationalState string
	var governanceVersion int64
	var activeReference, activeVersion, previousReference, previousVersion, revocationReason sql.NullString
	var activeNotBefore, activeNotAfter, previousNotBefore, previousNotAfter sql.NullTime
	var effectiveAt time.Time
	err := row.Scan(&body, &stored.Record.Digest, &stored.RequestDigest, &stored.Record.RecordedAt, &stored.Record.RecordedBy,
		&relationalIntegration, &governanceVersion, &relationalSchema, &relationalRequest, &relationalState,
		&activeReference, &activeVersion, &activeNotBefore, &activeNotAfter, &previousReference, &previousVersion,
		&previousNotBefore, &previousNotAfter, &revocationReason, &effectiveAt)
	if errors.Is(err, sql.ErrNoRows) {
		return storedWebhookSecretGovernance{}, false, nil
	}
	if err != nil {
		return storedWebhookSecretGovernance{}, false, fmt.Errorf("webhook secret governance: load event: %w", err)
	}
	if err := json.Unmarshal(body, &stored.Record.Event); err != nil {
		return storedWebhookSecretGovernance{}, false, errors.New("webhook secret governance: persisted JSON rejected")
	}
	stored.Record.RecordedAt = stored.Record.RecordedAt.UTC()
	effectiveAt = effectiveAt.UTC()
	if activeNotBefore.Valid {
		activeNotBefore.Time = activeNotBefore.Time.UTC()
	}
	if activeNotAfter.Valid {
		activeNotAfter.Time = activeNotAfter.Time.UTC()
	}
	if previousNotBefore.Valid {
		previousNotBefore.Time = previousNotBefore.Time.UTC()
	}
	if previousNotAfter.Valid {
		previousNotAfter.Time = previousNotAfter.Time.UTC()
	}
	if discovery.ValidateWebhookSecretGovernanceEvent(stored.Record.Event) != nil ||
		stored.Record.Event.OrganizationID != organizationID || stored.Record.Event.IntegrationID != relationalIntegration ||
		stored.Record.Event.GovernanceVersion != governanceVersion || stored.Record.Event.SchemaVersion != relationalSchema ||
		stored.Record.Event.RequestID != relationalRequest || string(stored.Record.Event.State) != relationalState ||
		!stored.Record.Event.EffectiveAt.Equal(effectiveAt) ||
		(integrationID != "" && relationalIntegration != integrationID) || (requestID != "" && relationalRequest != requestID) ||
		!webhookSecretRelationalShapeMatches(stored.Record.Event, activeReference, activeVersion, activeNotBefore, activeNotAfter,
			previousReference, previousVersion, previousNotBefore, previousNotAfter, revocationReason) {
		return storedWebhookSecretGovernance{}, false, errors.New("webhook secret governance: persisted event failed relational validation")
	}
	digest, err := discovery.DigestWebhookSecretGovernanceEvent(stored.Record.Event)
	if err != nil || digest != stored.Record.Digest {
		return storedWebhookSecretGovernance{}, false, errors.New("webhook secret governance: persisted digest mismatch")
	}
	return stored, true, nil
}

func webhookSecretRelationalShapeMatches(event discovery.WebhookSecretGovernanceEvent,
	activeReference, activeVersion sql.NullString, activeNotBefore, activeNotAfter sql.NullTime,
	previousReference, previousVersion sql.NullString, previousNotBefore, previousNotAfter sql.NullTime,
	revocationReason sql.NullString) bool {
	if event.Active == nil {
		if activeReference.Valid || activeVersion.Valid || activeNotBefore.Valid || activeNotAfter.Valid {
			return false
		}
	} else if !activeReference.Valid || !activeVersion.Valid || !activeNotBefore.Valid || !activeNotAfter.Valid ||
		event.Active.Reference != activeReference.String || event.Active.Version != activeVersion.String ||
		!event.Active.NotBefore.Equal(activeNotBefore.Time) || !event.Active.NotAfter.Equal(activeNotAfter.Time) {
		return false
	}
	if event.Previous == nil {
		if previousReference.Valid || previousVersion.Valid || previousNotBefore.Valid || previousNotAfter.Valid {
			return false
		}
	} else if !previousReference.Valid || !previousVersion.Valid || !previousNotBefore.Valid || !previousNotAfter.Valid ||
		event.Previous.Reference != previousReference.String || event.Previous.Version != previousVersion.String ||
		!event.Previous.NotBefore.Equal(previousNotBefore.Time) || !event.Previous.NotAfter.Equal(previousNotAfter.Time) {
		return false
	}
	return string(event.RevocationReason) == revocationReason.String && (event.RevocationReason != "") == revocationReason.Valid
}

func validateWebhookSecretReferenceProjection(values []discovery.WebhookSecretReference) error {
	if len(values) < 1 || len(values) > 2 {
		return errors.New("webhook secret governance: invalid runtime reference count")
	}
	active := values[0]
	if active.Reference == "" || active.Version == "" || active.NotBefore.IsZero() || active.NotAfter.IsZero() {
		return errors.New("webhook secret governance: invalid active reference")
	}
	if len(values) == 2 {
		previous := values[1]
		if previous.Reference == active.Reference || previous.Version == active.Version || !previous.NotAfter.Before(active.NotAfter) {
			return errors.New("webhook secret governance: invalid previous reference")
		}
	}
	return nil
}
