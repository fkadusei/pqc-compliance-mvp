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

	"github.com/example/pqcscan/internal/providerauth"
)

const maximumUnresolvedCredentialsPerAuthority = 4

type repositoryCredentialLifecycleRow struct {
	CredentialID      string
	Sequence          int
	EventType         string
	BrokerID          string
	Provider          string
	IntegrationID     string
	RepositoryID      string
	RunnerID          string
	JobID             string
	LeaseID           string
	LeaseAttempt      uint64
	CommitSHA         string
	Fingerprint       sql.NullString
	AuthorizedUntil   time.Time
	ProviderExpiresAt sql.NullTime
	QuarantineUntil   time.Time
	EventAt           time.Time
}

func lockRepositoryCredentialScope(ctx context.Context, tx *sql.Tx, request providerauth.RepositoryCredentialRequest) error {
	key := request.Authority.OrganizationID + "|" + request.Provider + "|" + request.IntegrationID + "|" + request.RepositoryID
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 24024))`, key); err != nil {
		return fmt.Errorf("authorize repository credential: lock revocation scope: %w", err)
	}
	return nil
}

func enforceRepositoryCredentialQuarantine(ctx context.Context, tx *sql.Tx, request providerauth.RepositoryCredentialRequest, now time.Time) error {
	var conflicting, sameAuthority int
	err := tx.QueryRowContext(ctx, `WITH latest AS (
		SELECT DISTINCT ON (credential_id) credential_id,event_type,quarantine_until,job_id,lease_id,lease_attempt
		FROM repository_credential_revocation_events
		WHERE organization_id=$1 AND provider=$2 AND integration_id=$3 AND repository_id=$4
		ORDER BY credential_id,event_sequence DESC
	)
	SELECT
		count(*) FILTER (WHERE event_type IN ('AUTHORIZED','ISSUED') AND quarantine_until > $5
			AND (job_id <> $6 OR lease_id <> $7 OR lease_attempt <> $8)),
		count(*) FILTER (WHERE event_type IN ('AUTHORIZED','ISSUED') AND quarantine_until > $5
			AND job_id=$6 AND lease_id=$7 AND lease_attempt=$8)
	FROM latest`, request.Authority.OrganizationID, request.Provider, request.IntegrationID, request.RepositoryID, now,
		request.Authority.JobID, request.Authority.LeaseID, request.Authority.LeaseAttempt).Scan(&conflicting, &sameAuthority)
	if err != nil {
		return fmt.Errorf("authorize repository credential: inspect revocation quarantine: %w", err)
	}
	if conflicting > 0 || sameAuthority >= maximumUnresolvedCredentialsPerAuthority {
		return ErrCredentialNotAuthorized
	}
	return nil
}

func insertRepositoryCredentialAuthorization(ctx context.Context, tx *sql.Tx, organizationID, brokerID string,
	request providerauth.RepositoryCredentialRequest, authorizationNumber int, authorizedUntil, now time.Time) (providerauth.RepositoryCredentialAuthorization, error) {
	identityInput := strings.Join([]string{organizationID, request.Provider, request.IntegrationID, request.RepositoryID,
		request.Authority.RunnerID, request.Authority.JobID, request.Authority.LeaseID,
		fmt.Sprintf("%d", request.Authority.LeaseAttempt), fmt.Sprintf("%d", authorizationNumber)}, "\x00")
	digest := sha3.Sum384([]byte(identityInput))
	credentialID := "credential-" + hex.EncodeToString(digest[:])
	quarantineUntil := now.Add(65 * time.Minute).UTC()
	_, err := tx.ExecContext(ctx, `INSERT INTO repository_credential_revocation_events(
		organization_id,credential_id,event_sequence,schema_version,event_type,broker_id,provider,integration_id,repository_id,
		runner_id,job_id,lease_id,lease_attempt,commit_sha,authorized_until,quarantine_until,event_at)
		VALUES($1,$2,1,$3,'AUTHORIZED',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		organizationID, credentialID, providerauth.RepositoryCredentialLifecycleSchemaVersion, brokerID, request.Provider,
		request.IntegrationID, request.RepositoryID, request.Authority.RunnerID, request.Authority.JobID,
		request.Authority.LeaseID, request.Authority.LeaseAttempt, strings.ToLower(request.Authority.CommitSHA),
		authorizedUntil, quarantineUntil, now)
	if err != nil {
		return providerauth.RepositoryCredentialAuthorization{}, fmt.Errorf("authorize repository credential: create revocation ledger entry: %w", err)
	}
	return providerauth.RepositoryCredentialAuthorization{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: credentialID, AuthorizedUntil: authorizedUntil, QuarantineUntil: quarantineUntil}, nil
}

func (s *Store) RecordRepositoryCredentialIssued(ctx context.Context, organizationID, brokerID string,
	value providerauth.RepositoryCredentialIssuance, now time.Time) error {
	if validateOrganizationID(organizationID) != nil || !actorIDPattern.MatchString(brokerID) || !isUTC(now) ||
		providerauth.ValidateIssuance(value, now) != nil {
		return invalidInput(errors.New("record repository credential issuance: invalid authority or event"))
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		row, err := lockRepositoryCredentialLifecycle(ctx, tx, organizationID, value.CredentialID)
		if err != nil {
			return err
		}
		if row.BrokerID != brokerID || value.ProviderExpiresAt.After(row.QuarantineUntil) {
			return ErrCredentialNotAuthorized
		}
		if row.EventType == "ISSUED" && row.Fingerprint.Valid && row.ProviderExpiresAt.Valid &&
			providerauth.EqualCredentialFingerprint(row.Fingerprint.String, value.TokenFingerprint) && row.ProviderExpiresAt.Time.Equal(value.ProviderExpiresAt) {
			return nil
		}
		if row.EventType != "AUTHORIZED" || row.Sequence != 1 {
			return ErrConflict
		}
		if err := insertRepositoryCredentialLifecycleEvent(ctx, tx, row, 2, "ISSUED", value.TokenFingerprint,
			value.ProviderExpiresAt, value.ProviderExpiresAt, now); err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "repository_credential.issued",
			"scan_job", row.JobID, repositoryCredentialLifecycleAudit(row, value.CredentialID, "ISSUED", value.ProviderExpiresAt))
	})
}

func (s *Store) RecordRepositoryCredentialNotIssued(ctx context.Context, organizationID, brokerID string,
	value providerauth.RepositoryCredentialNonIssuance, now time.Time) error {
	if validateOrganizationID(organizationID) != nil || !actorIDPattern.MatchString(brokerID) || !isUTC(now) ||
		providerauth.ValidateNonIssuance(value) != nil {
		return invalidInput(errors.New("record repository credential non-issuance: invalid authority or event"))
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		row, err := lockRepositoryCredentialLifecycle(ctx, tx, organizationID, value.CredentialID)
		if err != nil {
			return err
		}
		if row.BrokerID != brokerID {
			return ErrCredentialNotAuthorized
		}
		if row.EventType == "NOT_ISSUED" {
			return nil
		}
		if row.EventType != "AUTHORIZED" || row.Sequence != 1 {
			return ErrConflict
		}
		if err := insertRepositoryCredentialLifecycleEvent(ctx, tx, row, 2, "NOT_ISSUED", "", time.Time{}, now, now); err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "repository_credential.not_issued",
			"scan_job", row.JobID, repositoryCredentialLifecycleAudit(row, value.CredentialID, "NOT_ISSUED", time.Time{}))
	})
}

func (s *Store) ConfirmRepositoryCredentialCleanup(ctx context.Context, organizationID, brokerID string,
	value providerauth.RepositoryCredentialCleanup, now time.Time) error {
	if validateOrganizationID(organizationID) != nil || !actorIDPattern.MatchString(brokerID) || !isUTC(now) ||
		providerauth.ValidateCleanup(value) != nil {
		return invalidInput(errors.New("confirm repository credential cleanup: invalid authority or event"))
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		row, err := lockRepositoryCredentialLifecycle(ctx, tx, organizationID, value.CredentialID)
		if err != nil {
			return err
		}
		if row.BrokerID != brokerID || !row.Fingerprint.Valid ||
			!providerauth.EqualCredentialFingerprint(row.Fingerprint.String, value.TokenFingerprint) {
			return ErrCredentialNotAuthorized
		}
		if row.EventType == "CLEANUP_CONFIRMED" {
			return nil
		}
		if row.EventType != "ISSUED" || row.Sequence != 2 || !row.ProviderExpiresAt.Valid {
			return ErrConflict
		}
		if err := insertRepositoryCredentialLifecycleEvent(ctx, tx, row, 3, "CLEANUP_CONFIRMED", row.Fingerprint.String,
			row.ProviderExpiresAt.Time, now, now); err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "repository_credential.cleanup_confirmed",
			"scan_job", row.JobID, repositoryCredentialLifecycleAudit(row, value.CredentialID, "CLEANUP_CONFIRMED", now))
	})
}

func (s *Store) AuthorizeRepositoryCredentialCleanup(ctx context.Context, organizationID, brokerID string,
	value providerauth.RepositoryCredentialCleanup, now time.Time) error {
	if validateOrganizationID(organizationID) != nil || !actorIDPattern.MatchString(brokerID) || !isUTC(now) ||
		providerauth.ValidateCleanup(value) != nil {
		return invalidInput(errors.New("authorize repository credential cleanup: invalid authority or event"))
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		row, err := lockRepositoryCredentialLifecycle(ctx, tx, organizationID, value.CredentialID)
		if err != nil {
			return err
		}
		validState := (row.EventType == "ISSUED" && row.Sequence == 2) ||
			(row.EventType == "CLEANUP_CONFIRMED" && row.Sequence == 3)
		if row.BrokerID != brokerID || !validState || !row.Fingerprint.Valid ||
			!providerauth.EqualCredentialFingerprint(row.Fingerprint.String, value.TokenFingerprint) {
			return ErrCredentialNotAuthorized
		}
		return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "repository_credential.cleanup_authorized",
			"scan_job", row.JobID, repositoryCredentialLifecycleAudit(row, value.CredentialID, "CLEANUP_AUTHORIZED", now))
	})
}

func lockRepositoryCredentialLifecycle(ctx context.Context, tx *sql.Tx, organizationID, credentialID string) (repositoryCredentialLifecycleRow, error) {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 24025))`, organizationID+"|"+credentialID); err != nil {
		return repositoryCredentialLifecycleRow{}, fmt.Errorf("repository credential lifecycle: lock record: %w", err)
	}
	var row repositoryCredentialLifecycleRow
	err := tx.QueryRowContext(ctx, `SELECT credential_id,event_sequence,event_type,broker_id,provider,integration_id,repository_id,
		runner_id,job_id,lease_id,lease_attempt,commit_sha,credential_fingerprint,authorized_until,provider_expires_at,
		quarantine_until,event_at
		FROM repository_credential_revocation_events WHERE organization_id=$1 AND credential_id=$2
		ORDER BY event_sequence DESC LIMIT 1`, organizationID, credentialID).Scan(&row.CredentialID, &row.Sequence, &row.EventType,
		&row.BrokerID, &row.Provider, &row.IntegrationID, &row.RepositoryID, &row.RunnerID, &row.JobID, &row.LeaseID,
		&row.LeaseAttempt, &row.CommitSHA, &row.Fingerprint, &row.AuthorizedUntil, &row.ProviderExpiresAt,
		&row.QuarantineUntil, &row.EventAt)
	if errors.Is(err, sql.ErrNoRows) {
		return repositoryCredentialLifecycleRow{}, ErrCredentialNotAuthorized
	}
	if err != nil {
		return repositoryCredentialLifecycleRow{}, fmt.Errorf("repository credential lifecycle: load record: %w", err)
	}
	return row, nil
}

func insertRepositoryCredentialLifecycleEvent(ctx context.Context, tx *sql.Tx, row repositoryCredentialLifecycleRow,
	sequence int, eventType, fingerprint string, providerExpiresAt, quarantineUntil, now time.Time) error {
	var fingerprintValue any
	if fingerprint != "" {
		fingerprintValue = fingerprint
	}
	var providerExpiryValue any
	if !providerExpiresAt.IsZero() {
		providerExpiryValue = providerExpiresAt
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO repository_credential_revocation_events(
		organization_id,credential_id,event_sequence,schema_version,event_type,broker_id,provider,integration_id,repository_id,
		runner_id,job_id,lease_id,lease_attempt,commit_sha,credential_fingerprint,authorized_until,provider_expires_at,
		quarantine_until,event_at)
		VALUES(current_setting('app.organization_id'),$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		row.CredentialID, sequence, providerauth.RepositoryCredentialLifecycleSchemaVersion, eventType, row.BrokerID,
		row.Provider, row.IntegrationID, row.RepositoryID, row.RunnerID, row.JobID, row.LeaseID, row.LeaseAttempt,
		row.CommitSHA, fingerprintValue, row.AuthorizedUntil, providerExpiryValue, quarantineUntil, now)
	if err != nil {
		return fmt.Errorf("repository credential lifecycle: append event: %w", err)
	}
	return nil
}

func repositoryCredentialLifecycleAudit(row repositoryCredentialLifecycleRow, credentialID, state string, effectiveAt time.Time) map[string]any {
	metadata := map[string]any{"credential_id": credentialID, "state": state, "provider": row.Provider,
		"integration_id": row.IntegrationID, "repository_id": row.RepositoryID, "runner_id": row.RunnerID,
		"lease_id": row.LeaseID, "lease_attempt": row.LeaseAttempt}
	if !effectiveAt.IsZero() {
		metadata["effective_at"] = effectiveAt
	}
	return metadata
}
