package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/recoveryform"
	"github.com/example/pqcscan/internal/recoveryissuance"
	"github.com/example/pqcscan/internal/webaccess"
)

const ProductionRecoveryFormAdapterName = "postgres-production-recovery-forms"

type ProductionRecoveryStore struct {
	Store          *Store
	OrganizationID string
	MaximumPending int
}

func NewProductionRecoveryStore(store *Store, organizationID string, maximumPending int) (*ProductionRecoveryStore, error) {
	if store == nil || validateOrganizationID(organizationID) != nil || maximumPending < 1 || maximumPending > 4096 {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProductionRecoveryStore{Store: store, OrganizationID: organizationID, MaximumPending: maximumPending}, nil
}

func (*ProductionRecoveryStore) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: ProductionRecoveryFormAdapterName, Class: webaccess.ClassProduction}
}

func (store *ProductionRecoveryStore) PutRecoveryAuthority(ctx context.Context, request recoveryissuance.BeginRequest) error {
	if store == nil || recoveryissuance.ValidateBeginRequest(request) != nil || request.OrganizationID != store.OrganizationID {
		return webaccess.ErrInvalidContract
	}
	return store.Store.withTenantTx(ctx, store.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO web_production_recovery_authorities(
			organization_id,request_id,schema_version,actor_account_id,actor_subject,
			expected_actor_credential_version,expected_actor_lifecycle_version,expected_actor_revocation_version,
			target_account_id,expected_target_lifecycle_version,requested_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING`, request.OrganizationID,
			request.RequestID, request.SchemaVersion, request.ActorAccountID, request.ActorSubject,
			request.ExpectedActorCredentialVersion, request.ExpectedActorLifecycleVersion, request.ExpectedActorRevocationVersion,
			request.TargetAccountID, request.ExpectedTargetLifecycleVersion, request.RequestedAt)
		if err != nil {
			return err
		}
		rows, _ := result.RowsAffected()
		if rows == 1 {
			return nil
		}
		existing, err := loadRecoveryAuthority(ctx, tx, store.OrganizationID, request.RequestID)
		if err != nil || existing != request {
			return webaccess.ErrConflict
		}
		return nil
	})
}

func (store *ProductionRecoveryStore) ResolveRecoveryAuthority(ctx context.Context, requestID string) (recoveryissuance.BeginRequest, error) {
	if store == nil || localRecoveryRequestID(requestID) != nil {
		return recoveryissuance.BeginRequest{}, webaccess.ErrInvalidContract
	}
	var request recoveryissuance.BeginRequest
	err := store.Store.withTenantTx(ctx, store.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var err error
		request, err = loadRecoveryAuthority(ctx, tx, store.OrganizationID, requestID)
		return err
	})
	return request, err
}

func loadRecoveryAuthority(ctx context.Context, tx *sql.Tx, organizationID, requestID string) (recoveryissuance.BeginRequest, error) {
	request := recoveryissuance.BeginRequest{OrganizationID: organizationID, RequestID: requestID}
	err := tx.QueryRowContext(ctx, `SELECT schema_version,actor_account_id,actor_subject,
		expected_actor_credential_version,expected_actor_lifecycle_version,expected_actor_revocation_version,
		target_account_id,expected_target_lifecycle_version,requested_at
		FROM web_production_recovery_authorities WHERE organization_id=$1 AND request_id=$2`, organizationID, requestID).
		Scan(&request.SchemaVersion, &request.ActorAccountID, &request.ActorSubject, &request.ExpectedActorCredentialVersion,
			&request.ExpectedActorLifecycleVersion, &request.ExpectedActorRevocationVersion, &request.TargetAccountID,
			&request.ExpectedTargetLifecycleVersion, &request.RequestedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return recoveryissuance.BeginRequest{}, webaccess.ErrNotFound
	}
	request.RequestedAt = request.RequestedAt.UTC()
	if err != nil || recoveryissuance.ValidateBeginRequest(request) != nil {
		return recoveryissuance.BeginRequest{}, webaccess.ErrConflict
	}
	return request, nil
}

func (store *ProductionRecoveryStore) PutRecoveryBegin(ctx context.Context, record recoveryform.BeginRecord) error {
	if store == nil || recoveryform.ValidateBeginRecord(record) != nil || record.Intent.OrganizationID != store.OrganizationID {
		return webaccess.ErrInvalidContract
	}
	return store.putForm(ctx, record.Intent.RequestedAt, func(tx *sql.Tx) (bool, error) {
		intent, binding, _, err := loadRecoveryBeginForm(ctx, tx, store.OrganizationID, record.FormToken, false)
		if errors.Is(err, webaccess.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if intent != record.Intent || binding != record.FormBinding {
			return false, webaccess.ErrConflict
		}
		return true, nil
	}, func(tx *sql.Tx) error {
		intent := record.Intent
		_, err := tx.ExecContext(ctx, `INSERT INTO web_production_recovery_forms(
			organization_id,form_profile,form_purpose,form_digest,binding_profile,binding_purpose,binding_digest,
			schema_version,kind,request_id,session_profile,session_purpose,session_digest,
			expected_actor_credential_version,expected_actor_lifecycle_version,expected_actor_revocation_version,
			target_account_id,expected_target_lifecycle_version,requested_at,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,'RECOVERY_BEGIN',$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
			store.OrganizationID, record.FormToken.ProfileVersion, record.FormToken.Purpose, record.FormToken.Value,
			record.FormBinding.ProfileVersion, record.FormBinding.Purpose, record.FormBinding.Value, intent.SchemaVersion,
			intent.RequestID, intent.SessionKey.ProfileVersion, intent.SessionKey.Purpose, intent.SessionKey.Value,
			intent.ExpectedActorCredentialVersion, intent.ExpectedActorLifecycleVersion, intent.ExpectedActorRevocationVersion,
			intent.TargetAccountID, intent.ExpectedTargetLifecycleVersion, intent.RequestedAt, intent.ExpiresAt)
		return err
	})
}

func (store *ProductionRecoveryStore) PutRecoveryComplete(ctx context.Context, record recoveryform.CompleteRecord) error {
	if store == nil || recoveryform.ValidateCompleteRecord(record) != nil || record.Intent.OrganizationID != store.OrganizationID {
		return webaccess.ErrInvalidContract
	}
	return store.putForm(ctx, record.Intent.RequestedAt, func(tx *sql.Tx) (bool, error) {
		intent, binding, _, err := loadRecoveryCompleteForm(ctx, tx, store.OrganizationID, record.FormToken, false)
		if errors.Is(err, webaccess.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if intent != record.Intent || binding != record.FormBinding {
			return false, webaccess.ErrConflict
		}
		return true, nil
	}, func(tx *sql.Tx) error {
		intent := record.Intent
		_, err := tx.ExecContext(ctx, `INSERT INTO web_production_recovery_forms(
			organization_id,form_profile,form_purpose,form_digest,binding_profile,binding_purpose,binding_digest,
			schema_version,kind,recovery_request_id,completion_request_id,account_id,username,
			expected_credential_version,expected_lifecycle_version,expected_revocation_version,requested_at,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,'RECOVERY_COMPLETE',$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
			store.OrganizationID, record.FormToken.ProfileVersion, record.FormToken.Purpose, record.FormToken.Value,
			record.FormBinding.ProfileVersion, record.FormBinding.Purpose, record.FormBinding.Value, intent.SchemaVersion,
			intent.RecoveryRequestID, intent.CompletionRequestID, intent.AccountID, intent.Username,
			intent.ExpectedCredentialVersion, intent.ExpectedLifecycleVersion, intent.ExpectedRevocationVersion,
			intent.RequestedAt, intent.ExpiresAt)
		return err
	})
}

func (store *ProductionRecoveryStore) putForm(ctx context.Context, cutoff time.Time, exact func(*sql.Tx) (bool, error), insert func(*sql.Tx) error) error {
	return store.Store.withTenantTx(ctx, store.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if replay, err := exact(tx); err != nil || replay {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM web_production_recovery_forms
			WHERE organization_id=$1 AND consumed_at IS NULL AND expires_at>$2`, store.OrganizationID, cutoff).Scan(&count); err != nil {
			return err
		}
		if count >= store.MaximumPending {
			return webaccess.ErrUnavailable
		}
		if err := insert(tx); err != nil {
			if hasSQLState(err, "23505") {
				return webaccess.ErrConflict
			}
			return err
		}
		return nil
	})
}

func (store *ProductionRecoveryStore) ConsumeRecoveryBegin(ctx context.Context, token, binding webaccess.OpaqueValue, now time.Time) (recoveryform.BeginIntent, error) {
	digest, bindingDigest, err := recoveryFormDigests(token, binding, now)
	if err != nil || store == nil {
		return recoveryform.BeginIntent{}, webaccess.ErrUnauthenticated
	}
	var intent recoveryform.BeginIntent
	err = store.Store.withTenantTx(ctx, store.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		loaded, expectedBinding, consumed, err := loadRecoveryBeginForm(ctx, tx, store.OrganizationID, digest, true)
		if err != nil || consumed.Valid || now.Before(loaded.RequestedAt) || !now.Before(loaded.ExpiresAt) || expectedBinding != bindingDigest {
			return webaccess.ErrUnauthenticated
		}
		if err = consumeRecoveryForm(ctx, tx, store.OrganizationID, digest, now); err != nil {
			return err
		}
		intent = loaded
		return nil
	})
	return intent, err
}

func (store *ProductionRecoveryStore) ConsumeRecoveryComplete(ctx context.Context, token, binding webaccess.OpaqueValue, now time.Time) (recoveryform.CompleteIntent, error) {
	digest, bindingDigest, err := recoveryFormDigests(token, binding, now)
	if err != nil || store == nil {
		return recoveryform.CompleteIntent{}, webaccess.ErrUnauthenticated
	}
	var intent recoveryform.CompleteIntent
	err = store.Store.withTenantTx(ctx, store.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		loaded, expectedBinding, consumed, err := loadRecoveryCompleteForm(ctx, tx, store.OrganizationID, digest, true)
		if err != nil || consumed.Valid || now.Before(loaded.RequestedAt) || !now.Before(loaded.ExpiresAt) || expectedBinding != bindingDigest {
			return webaccess.ErrUnauthenticated
		}
		if err = consumeRecoveryForm(ctx, tx, store.OrganizationID, digest, now); err != nil {
			return err
		}
		intent = loaded
		return nil
	})
	return intent, err
}

func recoveryFormDigests(token, binding webaccess.OpaqueValue, now time.Time) (webaccess.CorrelationDigest, webaccess.CorrelationDigest, error) {
	if now.IsZero() || now.Location() != time.UTC || now.Nanosecond()%1000 != 0 {
		return webaccess.CorrelationDigest{}, webaccess.CorrelationDigest{}, webaccess.ErrInvalidContract
	}
	digest, err := webaccess.DigestOpaque(token, webaccess.PurposeLocalForm)
	if err != nil {
		return webaccess.CorrelationDigest{}, webaccess.CorrelationDigest{}, err
	}
	bindingDigest, err := webaccess.DigestOpaque(binding, webaccess.PurposeLoginBinding)
	return digest, bindingDigest, err
}

func loadRecoveryBeginForm(ctx context.Context, tx *sql.Tx, organizationID string, digest webaccess.CorrelationDigest, lock bool) (recoveryform.BeginIntent, webaccess.CorrelationDigest, sql.NullTime, error) {
	query := `SELECT schema_version,request_id,session_profile,session_purpose,session_digest,
		expected_actor_credential_version,expected_actor_lifecycle_version,expected_actor_revocation_version,
		target_account_id,expected_target_lifecycle_version,requested_at,expires_at,
		binding_profile,binding_purpose,binding_digest,consumed_at FROM web_production_recovery_forms
		WHERE organization_id=$1 AND form_profile=$2 AND form_purpose=$3 AND form_digest=$4 AND kind='RECOVERY_BEGIN'`
	if lock {
		query += ` FOR UPDATE`
	}
	intent := recoveryform.BeginIntent{OrganizationID: organizationID}
	var binding webaccess.CorrelationDigest
	var consumed sql.NullTime
	err := tx.QueryRowContext(ctx, query, organizationID, digest.ProfileVersion, digest.Purpose, digest.Value).Scan(
		&intent.SchemaVersion, &intent.RequestID, &intent.SessionKey.ProfileVersion, &intent.SessionKey.Purpose, &intent.SessionKey.Value,
		&intent.ExpectedActorCredentialVersion, &intent.ExpectedActorLifecycleVersion, &intent.ExpectedActorRevocationVersion,
		&intent.TargetAccountID, &intent.ExpectedTargetLifecycleVersion, &intent.RequestedAt, &intent.ExpiresAt,
		&binding.ProfileVersion, &binding.Purpose, &binding.Value, &consumed)
	intent.RequestedAt, intent.ExpiresAt = intent.RequestedAt.UTC(), intent.ExpiresAt.UTC()
	if errors.Is(err, sql.ErrNoRows) {
		return recoveryform.BeginIntent{}, webaccess.CorrelationDigest{}, sql.NullTime{}, webaccess.ErrNotFound
	}
	if err != nil || recoveryform.ValidateBeginRecord(recoveryform.BeginRecord{FormToken: digest, FormBinding: binding, Intent: intent}) != nil {
		return recoveryform.BeginIntent{}, webaccess.CorrelationDigest{}, sql.NullTime{}, webaccess.ErrConflict
	}
	return intent, binding, consumed, nil
}

func loadRecoveryCompleteForm(ctx context.Context, tx *sql.Tx, organizationID string, digest webaccess.CorrelationDigest, lock bool) (recoveryform.CompleteIntent, webaccess.CorrelationDigest, sql.NullTime, error) {
	query := `SELECT schema_version,recovery_request_id,completion_request_id,account_id,username,
		expected_credential_version,expected_lifecycle_version,expected_revocation_version,requested_at,expires_at,
		binding_profile,binding_purpose,binding_digest,consumed_at FROM web_production_recovery_forms
		WHERE organization_id=$1 AND form_profile=$2 AND form_purpose=$3 AND form_digest=$4 AND kind='RECOVERY_COMPLETE'`
	if lock {
		query += ` FOR UPDATE`
	}
	intent := recoveryform.CompleteIntent{OrganizationID: organizationID}
	var binding webaccess.CorrelationDigest
	var consumed sql.NullTime
	err := tx.QueryRowContext(ctx, query, organizationID, digest.ProfileVersion, digest.Purpose, digest.Value).Scan(
		&intent.SchemaVersion, &intent.RecoveryRequestID, &intent.CompletionRequestID, &intent.AccountID, &intent.Username,
		&intent.ExpectedCredentialVersion, &intent.ExpectedLifecycleVersion, &intent.ExpectedRevocationVersion,
		&intent.RequestedAt, &intent.ExpiresAt, &binding.ProfileVersion, &binding.Purpose, &binding.Value, &consumed)
	intent.RequestedAt, intent.ExpiresAt = intent.RequestedAt.UTC(), intent.ExpiresAt.UTC()
	if errors.Is(err, sql.ErrNoRows) {
		return recoveryform.CompleteIntent{}, webaccess.CorrelationDigest{}, sql.NullTime{}, webaccess.ErrNotFound
	}
	if err != nil || recoveryform.ValidateCompleteRecord(recoveryform.CompleteRecord{FormToken: digest, FormBinding: binding, Intent: intent}) != nil {
		return recoveryform.CompleteIntent{}, webaccess.CorrelationDigest{}, sql.NullTime{}, webaccess.ErrConflict
	}
	return intent, binding, consumed, nil
}

func consumeRecoveryForm(ctx context.Context, tx *sql.Tx, organizationID string, digest webaccess.CorrelationDigest, now time.Time) error {
	result, err := tx.ExecContext(ctx, `UPDATE web_production_recovery_forms SET consumed_at=$5
		WHERE organization_id=$1 AND form_profile=$2 AND form_purpose=$3 AND form_digest=$4 AND consumed_at IS NULL`,
		organizationID, digest.ProfileVersion, digest.Purpose, digest.Value, now)
	if err != nil {
		return err
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return webaccess.ErrUnauthenticated
	}
	return nil
}

func localRecoveryRequestID(value string) error {
	if len(value) == 0 || len(value) > 96 {
		return webaccess.ErrInvalidContract
	}
	_, err := recoveryissuance.CompletionRequestID(value)
	return err
}

var _ recoveryform.Authority = (*ProductionRecoveryStore)(nil)
var _ recoveryform.Writer = (*ProductionRecoveryStore)(nil)
var _ recoveryissuance.AuthorityStore = (*ProductionRecoveryStore)(nil)
