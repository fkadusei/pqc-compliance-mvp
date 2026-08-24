package postgres

import (
	"context"
	"crypto/sha3"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/providerauth"
)

const maximumUnresolvedCollectorCredentialsPerRun = 4

type collectorCredentialLifecycleRow struct {
	CredentialID      string
	Sequence          int
	EventType         string
	BrokerID          string
	Provider          string
	CollectorID       string
	RunID             string
	IntegrationID     string
	ScopeID           string
	AssetID           string
	RepositoryID      string
	RepositoryRef     string
	Fingerprint       sql.NullString
	AuthorizedUntil   time.Time
	ProviderExpiresAt sql.NullTime
	QuarantineUntil   time.Time
	EventAt           time.Time
}

func lockCollectorCredentialScope(ctx context.Context, tx *sql.Tx, authority discovery.CollectorAuthority) error {
	key := authority.OrganizationID + "|github|" + authority.IntegrationID + "|" + authority.RepositoryID
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 25025))`, key); err != nil {
		return fmt.Errorf("authorize collector credential: lock revocation scope: %w", err)
	}
	return nil
}

func enforceCollectorCredentialQuarantine(ctx context.Context, tx *sql.Tx, authority discovery.CollectorAuthority, now time.Time) error {
	var conflicting, sameRun int
	err := tx.QueryRowContext(ctx, `WITH latest AS (
		SELECT DISTINCT ON (credential_id) credential_id,event_type,quarantine_until,run_id
		FROM collector_credential_revocation_events
		WHERE organization_id=$1 AND provider='github' AND integration_id=$2 AND repository_id=$3
		ORDER BY credential_id,event_sequence DESC
	)
	SELECT
		count(*) FILTER (WHERE event_type IN ('AUTHORIZED','ISSUED') AND quarantine_until > $4 AND run_id <> $5),
		count(*) FILTER (WHERE event_type IN ('AUTHORIZED','ISSUED') AND quarantine_until > $4 AND run_id=$5)
	FROM latest`, authority.OrganizationID, authority.IntegrationID, authority.RepositoryID, now, authority.RunID).
		Scan(&conflicting, &sameRun)
	if err != nil {
		return fmt.Errorf("authorize collector credential: inspect revocation quarantine: %w", err)
	}
	if conflicting > 0 || sameRun >= maximumUnresolvedCollectorCredentialsPerRun {
		return ErrCredentialNotAuthorized
	}
	return nil
}

func insertCollectorCredentialAuthorization(ctx context.Context, tx *sql.Tx, brokerID string,
	authority discovery.CollectorAuthority, authorizedUntil, now time.Time) (discovery.CollectorCredentialAuthorizationGrant, error) {
	var authorizationNumber int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM collector_credential_revocation_events
		WHERE organization_id=$1 AND run_id=$2 AND event_type='AUTHORIZED' AND event_sequence=1`,
		authority.OrganizationID, authority.RunID).Scan(&authorizationNumber); err != nil {
		return discovery.CollectorCredentialAuthorizationGrant{}, fmt.Errorf("authorize collector credential: count lifecycle records: %w", err)
	}
	identityInput := strings.Join([]string{authority.OrganizationID, "github", authority.IntegrationID, authority.RepositoryID,
		authority.CollectorID, authority.RunID, fmt.Sprintf("%d", authorizationNumber+1)}, "\x00")
	digest := sha3.Sum384([]byte(identityInput))
	credentialID := "credential-" + hex.EncodeToString(digest[:])
	quarantineUntil := now.Add(65 * time.Minute).UTC()
	_, err := tx.ExecContext(ctx, `INSERT INTO collector_credential_revocation_events(
		organization_id,credential_id,event_sequence,schema_version,event_type,broker_id,provider,collector_id,run_id,
		integration_id,scope_id,asset_id,repository_id,repository_ref,authorized_until,quarantine_until,event_at)
		VALUES($1,$2,1,$3,'AUTHORIZED',$4,'github',$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		authority.OrganizationID, credentialID, discovery.CollectorCredentialLifecycleSchemaVersion, brokerID,
		authority.CollectorID, authority.RunID, authority.IntegrationID, authority.ScopeID, authority.AssetID,
		authority.RepositoryID, authority.Ref, authorizedUntil, quarantineUntil, now)
	if err != nil {
		return discovery.CollectorCredentialAuthorizationGrant{}, fmt.Errorf("authorize collector credential: create revocation ledger entry: %w", err)
	}
	return discovery.CollectorCredentialAuthorizationGrant{SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion,
		CredentialID: credentialID, AuthorizedUntil: authorizedUntil, QuarantineUntil: quarantineUntil}, nil
}

func (s *Store) RecordCollectorCredentialIssued(ctx context.Context, organizationID, brokerID string,
	value discovery.CollectorCredentialIssuance, now time.Time) error {
	if validateOrganizationID(organizationID) != nil || !actorIDPattern.MatchString(brokerID) || !isUTC(now) ||
		discovery.ValidateCollectorCredentialIssuance(value, now) != nil {
		return invalidInput(errors.New("record collector credential issuance: invalid authority or event"))
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		row, err := lockCollectorCredentialLifecycle(ctx, tx, organizationID, value.CredentialID)
		if err != nil {
			return err
		}
		if row.BrokerID != brokerID || row.CollectorID != value.CollectorID || value.ProviderExpiresAt.After(row.QuarantineUntil) {
			return ErrCredentialNotAuthorized
		}
		if row.EventType == "ISSUED" && row.Fingerprint.Valid && row.ProviderExpiresAt.Valid &&
			providerauth.EqualCredentialFingerprint(row.Fingerprint.String, value.TokenFingerprint) &&
			row.ProviderExpiresAt.Time.Equal(value.ProviderExpiresAt) {
			return nil
		}
		if row.EventType != "AUTHORIZED" || row.Sequence != 1 {
			return ErrConflict
		}
		if err := insertCollectorCredentialLifecycleEvent(ctx, tx, row, 2, "ISSUED", value.TokenFingerprint,
			value.ProviderExpiresAt, value.ProviderExpiresAt, now); err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "collector_credential.issued",
			"collector_run", row.RunID, collectorCredentialLifecycleAudit(row, value.CredentialID, "ISSUED", value.ProviderExpiresAt))
	})
}

func (s *Store) RecordCollectorCredentialNotIssued(ctx context.Context, organizationID, brokerID string,
	value discovery.CollectorCredentialNonIssuance, now time.Time) error {
	if validateOrganizationID(organizationID) != nil || !actorIDPattern.MatchString(brokerID) || !isUTC(now) ||
		discovery.ValidateCollectorCredentialNonIssuance(value) != nil {
		return invalidInput(errors.New("record collector credential non-issuance: invalid authority or event"))
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		row, err := lockCollectorCredentialLifecycle(ctx, tx, organizationID, value.CredentialID)
		if err != nil {
			return err
		}
		if row.BrokerID != brokerID || row.CollectorID != value.CollectorID {
			return ErrCredentialNotAuthorized
		}
		if row.EventType == "NOT_ISSUED" {
			return nil
		}
		if row.EventType != "AUTHORIZED" || row.Sequence != 1 {
			return ErrConflict
		}
		if err := insertCollectorCredentialLifecycleEvent(ctx, tx, row, 2, "NOT_ISSUED", "", time.Time{}, now, now); err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "collector_credential.not_issued",
			"collector_run", row.RunID, collectorCredentialLifecycleAudit(row, value.CredentialID, "NOT_ISSUED", time.Time{}))
	})
}

func (s *Store) AuthorizeCollectorCredentialCleanup(ctx context.Context, organizationID, brokerID string,
	value discovery.CollectorCredentialCleanup, now time.Time) error {
	if validateOrganizationID(organizationID) != nil || !actorIDPattern.MatchString(brokerID) || !isUTC(now) ||
		discovery.ValidateCollectorCredentialCleanup(value) != nil {
		return invalidInput(errors.New("authorize collector credential cleanup: invalid authority or event"))
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		row, err := lockCollectorCredentialLifecycle(ctx, tx, organizationID, value.CredentialID)
		if err != nil {
			return err
		}
		validState := (row.EventType == "ISSUED" && row.Sequence == 2) ||
			(row.EventType == "CLEANUP_CONFIRMED" && row.Sequence == 3)
		if row.BrokerID != brokerID || row.CollectorID != value.CollectorID || !validState || !row.Fingerprint.Valid ||
			!providerauth.EqualCredentialFingerprint(row.Fingerprint.String, value.TokenFingerprint) {
			return ErrCredentialNotAuthorized
		}
		return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "collector_credential.cleanup_authorized",
			"collector_run", row.RunID, collectorCredentialLifecycleAudit(row, value.CredentialID, "CLEANUP_AUTHORIZED", now))
	})
}

func (s *Store) ConfirmCollectorCredentialCleanup(ctx context.Context, organizationID, brokerID string,
	value discovery.CollectorCredentialCleanup, now time.Time) error {
	if validateOrganizationID(organizationID) != nil || !actorIDPattern.MatchString(brokerID) || !isUTC(now) ||
		discovery.ValidateCollectorCredentialCleanup(value) != nil {
		return invalidInput(errors.New("confirm collector credential cleanup: invalid authority or event"))
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		row, err := lockCollectorCredentialLifecycle(ctx, tx, organizationID, value.CredentialID)
		if err != nil {
			return err
		}
		if row.BrokerID != brokerID || row.CollectorID != value.CollectorID || !row.Fingerprint.Valid ||
			!providerauth.EqualCredentialFingerprint(row.Fingerprint.String, value.TokenFingerprint) {
			return ErrCredentialNotAuthorized
		}
		if row.EventType == "CLEANUP_CONFIRMED" {
			return nil
		}
		if row.EventType != "ISSUED" || row.Sequence != 2 || !row.ProviderExpiresAt.Valid {
			return ErrConflict
		}
		if err := insertCollectorCredentialLifecycleEvent(ctx, tx, row, 3, "CLEANUP_CONFIRMED", row.Fingerprint.String,
			row.ProviderExpiresAt.Time, now, now); err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "collector_credential.cleanup_confirmed",
			"collector_run", row.RunID, collectorCredentialLifecycleAudit(row, value.CredentialID, "CLEANUP_CONFIRMED", now))
	})
}

func lockCollectorCredentialLifecycle(ctx context.Context, tx *sql.Tx, organizationID, credentialID string) (collectorCredentialLifecycleRow, error) {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 25026))`, organizationID+"|"+credentialID); err != nil {
		return collectorCredentialLifecycleRow{}, fmt.Errorf("collector credential lifecycle: lock record: %w", err)
	}
	var row collectorCredentialLifecycleRow
	err := tx.QueryRowContext(ctx, `SELECT credential_id,event_sequence,event_type,broker_id,provider,collector_id,run_id,
		integration_id,scope_id,asset_id,repository_id,repository_ref,credential_fingerprint,authorized_until,
		provider_expires_at,quarantine_until,event_at
		FROM collector_credential_revocation_events WHERE organization_id=$1 AND credential_id=$2
		ORDER BY event_sequence DESC LIMIT 1`, organizationID, credentialID).Scan(&row.CredentialID, &row.Sequence,
		&row.EventType, &row.BrokerID, &row.Provider, &row.CollectorID, &row.RunID, &row.IntegrationID, &row.ScopeID,
		&row.AssetID, &row.RepositoryID, &row.RepositoryRef, &row.Fingerprint, &row.AuthorizedUntil,
		&row.ProviderExpiresAt, &row.QuarantineUntil, &row.EventAt)
	if errors.Is(err, sql.ErrNoRows) {
		return collectorCredentialLifecycleRow{}, ErrCredentialNotAuthorized
	}
	if err != nil {
		return collectorCredentialLifecycleRow{}, fmt.Errorf("collector credential lifecycle: load record: %w", err)
	}
	return row, nil
}

func insertCollectorCredentialLifecycleEvent(ctx context.Context, tx *sql.Tx, row collectorCredentialLifecycleRow,
	sequence int, eventType, fingerprint string, providerExpiresAt, quarantineUntil, now time.Time) error {
	var fingerprintValue any
	if fingerprint != "" {
		fingerprintValue = fingerprint
	}
	var providerExpiryValue any
	if !providerExpiresAt.IsZero() {
		providerExpiryValue = providerExpiresAt
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO collector_credential_revocation_events(
		organization_id,credential_id,event_sequence,schema_version,event_type,broker_id,provider,collector_id,run_id,
		integration_id,scope_id,asset_id,repository_id,repository_ref,credential_fingerprint,authorized_until,
		provider_expires_at,quarantine_until,event_at)
		VALUES(current_setting('app.organization_id'),$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		row.CredentialID, sequence, discovery.CollectorCredentialLifecycleSchemaVersion, eventType, row.BrokerID,
		row.Provider, row.CollectorID, row.RunID, row.IntegrationID, row.ScopeID, row.AssetID, row.RepositoryID,
		row.RepositoryRef, fingerprintValue, row.AuthorizedUntil, providerExpiryValue, quarantineUntil, now)
	if err != nil {
		return fmt.Errorf("collector credential lifecycle: append event: %w", err)
	}
	return nil
}

func collectorCredentialLifecycleAudit(row collectorCredentialLifecycleRow, credentialID, state string, effectiveAt time.Time) map[string]any {
	metadata := map[string]any{"credential_id": credentialID, "state": state, "provider": row.Provider,
		"integration_id": row.IntegrationID, "repository_id": row.RepositoryID, "collector_id": row.CollectorID,
		"run_id": row.RunID}
	if !effectiveAt.IsZero() {
		metadata["effective_at"] = effectiveAt
	}
	return metadata
}
