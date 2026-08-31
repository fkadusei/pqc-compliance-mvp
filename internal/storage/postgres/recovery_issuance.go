package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/recoveryissuance"
)

func (s *Store) CreateRecoveryIssuance(ctx context.Context, record recoveryissuance.Record, expiresAt, at time.Time) error {
	if recoveryissuance.ValidateRecord(record) != nil || record.State != recoveryissuance.Authorized || record.Version != 1 ||
		!expiresAt.After(at) || at.Location() != time.UTC || expiresAt.Location() != time.UTC {
		return ErrInvalidInput
	}
	return s.withTenantTx(ctx, record.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO recovery_issuances(organization_id,request_id,account_id,schema_version,state,version,capability_digest,expires_at,updated_at)
			VALUES($1,$2,$3,$4,$5,1,$6,$7,$8) ON CONFLICT DO NOTHING`, record.OrganizationID, record.RequestID, record.AccountID, record.SchemaVersion, record.State, record.CapabilityDigest, expiresAt, at)
		if err != nil {
			return err
		}
		rows, _ := result.RowsAffected()
		if rows == 0 {
			var existing recoveryissuance.Record
			var outcome sql.NullString
			err := tx.QueryRowContext(ctx, `SELECT schema_version,organization_id,request_id,account_id,state,version,outcome,capability_digest FROM recovery_issuances WHERE organization_id=$1 AND request_id=$2`, record.OrganizationID, record.RequestID).Scan(&existing.SchemaVersion, &existing.OrganizationID, &existing.RequestID, &existing.AccountID, &existing.State, &existing.Version, &outcome, &existing.CapabilityDigest)
			if err != nil || existing != record {
				return ErrConflict
			}
			return nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_issuance_events(organization_id,request_id,version,to_state,occurred_at) VALUES($1,$2,1,$3,$4)`, record.OrganizationID, record.RequestID, record.State, at)
		return err
	})
}

func (s *Store) TransitionRecoveryIssuance(ctx context.Context, current, next recoveryissuance.Record, at time.Time) error {
	if recoveryissuance.ValidateTransition(current, next) != nil || at.Location() != time.UTC {
		return ErrInvalidInput
	}
	return s.withTenantTx(ctx, current.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var stored recoveryissuance.Record
		var outcome sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT schema_version,organization_id,request_id,account_id,state,version,outcome,capability_digest FROM recovery_issuances WHERE organization_id=$1 AND request_id=$2 FOR UPDATE`, current.OrganizationID, current.RequestID).Scan(&stored.SchemaVersion, &stored.OrganizationID, &stored.RequestID, &stored.AccountID, &stored.State, &stored.Version, &outcome, &stored.CapabilityDigest)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if outcome.Valid {
			stored.Outcome = recoveryissuance.Outcome(outcome.String)
		}
		if stored == next {
			return nil
		}
		if stored != current {
			return ErrConflict
		}
		var out any
		if next.Outcome != recoveryissuance.OutcomeNone {
			out = next.Outcome
		}
		res, err := tx.ExecContext(ctx, `UPDATE recovery_issuances SET state=$3,version=$4,outcome=$5,updated_at=$6 WHERE organization_id=$1 AND request_id=$2 AND version=$7`, current.OrganizationID, current.RequestID, next.State, next.Version, out, at, current.Version)
		if err != nil {
			return err
		}
		if err = requireOneRow(res, "transition recovery issuance"); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_issuance_events(organization_id,request_id,version,from_state,to_state,outcome,occurred_at) VALUES($1,$2,$3,$4,$5,$6,$7)`, current.OrganizationID, current.RequestID, next.Version, current.State, next.State, out, at)
		if err != nil {
			return fmt.Errorf("transition recovery issuance event: %w", err)
		}
		return nil
	})
}

func (s *Store) ListOpenRecoveryIssuances(ctx context.Context, organizationID string, now time.Time, limit int) ([]recoveryissuance.OpenRecord, error) {
	if validateOrganizationID(organizationID) != nil || now.Location() != time.UTC || limit < 1 || limit > 1000 {
		return nil, ErrInvalidInput
	}
	var values []recoveryissuance.OpenRecord
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT schema_version,organization_id,request_id,account_id,state,version,outcome,
			capability_digest,expires_at FROM recovery_issuances WHERE organization_id=$1 AND state<>'CLOSED'
			ORDER BY updated_at,request_id LIMIT $2`, organizationID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var record recoveryissuance.Record
			var outcome sql.NullString
			var expires time.Time
			if err := rows.Scan(&record.SchemaVersion, &record.OrganizationID, &record.RequestID, &record.AccountID, &record.State,
				&record.Version, &outcome, &record.CapabilityDigest, &expires); err != nil {
				return err
			}
			if outcome.Valid {
				record.Outcome = recoveryissuance.Outcome(outcome.String)
			}
			if recoveryissuance.ValidateRecord(record) != nil {
				return ErrConflict
			}
			values = append(values, recoveryissuance.OpenRecord{Record: record, Expired: !now.Before(expires)})
		}
		return rows.Err()
	})
	return values, err
}

func (s *Store) GetRecoveryIssuance(ctx context.Context, organizationID, requestID string) (recoveryissuance.Record, error) {
	if validateOrganizationID(organizationID) != nil || localRecoveryRequestID(requestID) != nil {
		return recoveryissuance.Record{}, ErrInvalidInput
	}
	var record recoveryissuance.Record
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var outcome sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT schema_version,organization_id,request_id,account_id,state,version,outcome,capability_digest
			FROM recovery_issuances WHERE organization_id=$1 AND request_id=$2`, organizationID, requestID).
			Scan(&record.SchemaVersion, &record.OrganizationID, &record.RequestID, &record.AccountID, &record.State,
				&record.Version, &outcome, &record.CapabilityDigest)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if outcome.Valid {
			record.Outcome = recoveryissuance.Outcome(outcome.String)
		}
		if recoveryissuance.ValidateRecord(record) != nil {
			return ErrConflict
		}
		return nil
	})
	return record, err
}

type RecoveryIssuanceLedger struct{ Store *Store }

func (ledger RecoveryIssuanceLedger) Create(ctx context.Context, record recoveryissuance.Record, expires, at time.Time) error {
	return ledger.Store.CreateRecoveryIssuance(ctx, record, expires, at)
}
func (ledger RecoveryIssuanceLedger) Transition(ctx context.Context, current, next recoveryissuance.Record, at time.Time) error {
	return ledger.Store.TransitionRecoveryIssuance(ctx, current, next, at)
}
