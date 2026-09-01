package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/manageduserform"
	"github.com/example/pqcscan/internal/webaccess"
)

const ManagedUserFormAdapterName = "postgres-managed-user-forms"

type ManagedUserFormStore struct {
	Store          *Store
	OrganizationID string
	MaximumPending int
}

func (store *ManagedUserFormStore) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: ManagedUserFormAdapterName, Class: webaccess.ClassProduction}
}

func (store *ManagedUserFormStore) Put(ctx context.Context, record manageduserform.Record) error {
	if !store.valid() || manageduserform.ValidateRecord(record) != nil || record.Intent.OrganizationID != store.OrganizationID {
		return webaccess.ErrInvalidContract
	}
	return store.Store.withTenantTx(ctx, store.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		loaded, consumed, err := loadManagedUserForm(ctx, tx, store.OrganizationID, record.FormToken, false)
		if err == nil {
			if loaded != record || consumed.Valid {
				return webaccess.ErrConflict
			}
			return nil
		}
		if !errors.Is(err, webaccess.ErrNotFound) {
			return err
		}
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM web_production_local_user_forms
			WHERE organization_id=$1 AND consumed_at IS NULL AND expires_at>$2`, store.OrganizationID,
			record.Intent.RequestedAt).Scan(&pending); err != nil {
			return err
		}
		if pending >= store.MaximumPending {
			return webaccess.ErrUnavailable
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO web_production_local_user_forms(
			organization_id,form_profile,form_purpose,form_digest,binding_profile,binding_purpose,binding_digest,
			schema_version,kind,request_id,requested_at,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, store.OrganizationID,
			record.FormToken.ProfileVersion, record.FormToken.Purpose, record.FormToken.Value,
			record.FormBinding.ProfileVersion, record.FormBinding.Purpose, record.FormBinding.Value,
			record.Intent.SchemaVersion, record.Intent.Kind, record.Intent.RequestID,
			record.Intent.RequestedAt, record.Intent.ExpiresAt)
		if hasSQLState(err, "23505") {
			return webaccess.ErrConflict
		}
		return err
	})
}

func (store *ManagedUserFormStore) Consume(ctx context.Context, token, binding webaccess.OpaqueValue,
	kind manageduserform.Kind, now time.Time) (manageduserform.Intent, error) {
	if !store.valid() || (kind != manageduserform.KindLogin && kind != manageduserform.KindActivation) ||
		now.IsZero() || now.Location() != time.UTC || now.Nanosecond()%1000 != 0 {
		return manageduserform.Intent{}, webaccess.ErrUnauthenticated
	}
	digest, err := webaccess.DigestOpaque(token, webaccess.PurposeLocalForm)
	if err != nil {
		return manageduserform.Intent{}, webaccess.ErrUnauthenticated
	}
	bindingDigest, err := webaccess.DigestOpaque(binding, webaccess.PurposeLoginBinding)
	if err != nil {
		return manageduserform.Intent{}, webaccess.ErrUnauthenticated
	}
	var output manageduserform.Intent
	err = store.Store.withTenantTx(ctx, store.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		record, consumed, err := loadManagedUserForm(ctx, tx, store.OrganizationID, digest, true)
		if err != nil || consumed.Valid || record.FormBinding != bindingDigest || record.Intent.Kind != kind ||
			now.Before(record.Intent.RequestedAt) || !now.Before(record.Intent.ExpiresAt) {
			return webaccess.ErrUnauthenticated
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_production_local_user_forms SET consumed_at=$5
			WHERE organization_id=$1 AND form_profile=$2 AND form_purpose=$3 AND form_digest=$4 AND consumed_at IS NULL`,
			store.OrganizationID, digest.ProfileVersion, digest.Purpose, digest.Value, now)
		if err != nil {
			return err
		}
		if rows, _ := result.RowsAffected(); rows != 1 {
			return webaccess.ErrUnauthenticated
		}
		output = record.Intent
		return nil
	})
	return output, err
}

func (store *ManagedUserFormStore) valid() bool {
	return store != nil && store.Store != nil && webaccess.ValidateOrganizationID(store.OrganizationID) == nil &&
		store.MaximumPending >= 1 && store.MaximumPending <= 1000
}

func loadManagedUserForm(ctx context.Context, tx *sql.Tx, organizationID string, digest webaccess.CorrelationDigest,
	lock bool) (manageduserform.Record, sql.NullTime, error) {
	query := `SELECT binding_profile,binding_purpose,binding_digest,schema_version,kind,request_id,
		requested_at,expires_at,consumed_at FROM web_production_local_user_forms
		WHERE organization_id=$1 AND form_profile=$2 AND form_purpose=$3 AND form_digest=$4`
	if lock {
		query += ` FOR UPDATE`
	}
	record := manageduserform.Record{FormToken: digest, Intent: manageduserform.Intent{OrganizationID: organizationID}}
	var consumed sql.NullTime
	err := tx.QueryRowContext(ctx, query, organizationID, digest.ProfileVersion, digest.Purpose, digest.Value).Scan(
		&record.FormBinding.ProfileVersion, &record.FormBinding.Purpose, &record.FormBinding.Value,
		&record.Intent.SchemaVersion, &record.Intent.Kind, &record.Intent.RequestID,
		&record.Intent.RequestedAt, &record.Intent.ExpiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return manageduserform.Record{}, sql.NullTime{}, webaccess.ErrNotFound
	}
	record.Intent.RequestedAt, record.Intent.ExpiresAt = record.Intent.RequestedAt.UTC(), record.Intent.ExpiresAt.UTC()
	if consumed.Valid {
		consumed.Time = consumed.Time.UTC()
	}
	if err != nil || manageduserform.ValidateRecord(record) != nil {
		return manageduserform.Record{}, sql.NullTime{}, webaccess.ErrConflict
	}
	return record, consumed, nil
}

var _ manageduserform.Store = (*ManagedUserFormStore)(nil)
