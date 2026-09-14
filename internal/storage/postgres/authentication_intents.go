package postgres

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"time"

	authintent "github.com/example/pqcscan/internal/authintent/production"
	"github.com/example/pqcscan/internal/webaccess"
)

const ProductionAuthenticationIntentLedgerName = "production-postgres-authentication-intent-ledger"

type ProductionAuthenticationIntentLedger struct {
	store *Store
	scope webaccess.AuthenticationIntentScope
}

func NewProductionAuthenticationIntentLedger(store *Store,
	scope webaccess.AuthenticationIntentScope) (*ProductionAuthenticationIntentLedger, error) {
	if store == nil || store.db == nil || webaccess.ValidateAuthenticationIntentScope(scope) != nil {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProductionAuthenticationIntentLedger{store: store, scope: scope}, nil
}

func (*ProductionAuthenticationIntentLedger) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: ProductionAuthenticationIntentLedgerName, Class: webaccess.ClassProduction}
}
func (ledger *ProductionAuthenticationIntentLedger) Scope() webaccess.AuthenticationIntentScope {
	return ledger.scope
}

func (ledger *ProductionAuthenticationIntentLedger) Authorize(ctx context.Context, record authintent.Record) error {
	if ledger == nil || ctx == nil || ctx.Err() != nil || authintent.ValidateRecord(record) != nil ||
		record.State != authintent.StateAuthorized || record.Authority.Scope != ledger.scope {
		return webaccess.ErrInvalidContract
	}
	err := ledger.store.withTenantTx(ctx, ledger.scope.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		serverNow, err := authenticationIntentDatabaseTime(ctx, tx)
		if err != nil || record.AuthorizedAt.Before(serverNow.Add(-30*time.Second)) || record.AuthorizedAt.After(serverNow.Add(30*time.Second)) {
			return webaccess.ErrUnavailable
		}
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`,
			"web-authentication-intents:"+ledger.scope.OrganizationID); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM web_authentication_intents
			WHERE organization_id=$1 AND ((state_profile=$2 AND state_purpose=$3 AND state_digest=$4)
			OR (access_plane=$5 AND request_id=$6)))`, ledger.scope.OrganizationID,
			record.Authority.StateDigest.ProfileVersion, record.Authority.StateDigest.Purpose,
			record.Authority.StateDigest.Value, ledger.scope.AccessPlane, record.Authority.RequestID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return webaccess.ErrConflict
		}
		var active int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM web_authentication_intents
			WHERE organization_id=$1 AND access_plane=$2 AND state<>'CLOSED' AND expires_at>$3`,
			ledger.scope.OrganizationID, ledger.scope.AccessPlane, serverNow).Scan(&active); err != nil {
			return err
		}
		if active >= authintent.MaximumPendingIntents {
			return webaccess.ErrUnavailable
		}
		authority, reference := record.Authority, record.Reference
		_, err = tx.ExecContext(ctx, `INSERT INTO web_authentication_intents(
			organization_id,access_plane,browser_origin,state_profile,state_purpose,state_digest,schema_version,
			provider_id,request_id,callback_id,return_route_id,nonce_profile,nonce_purpose,nonce_digest,
			login_binding_profile,login_binding_purpose,login_binding_digest,pkce_profile,pkce_method,pkce_challenge,
			custody_adapter,custody_reference,custody_version,state,requested_at,expires_at,authorized_at,updated_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$27)`,
			ledger.scope.OrganizationID, ledger.scope.AccessPlane, ledger.scope.BrowserOrigin,
			authority.StateDigest.ProfileVersion, authority.StateDigest.Purpose, authority.StateDigest.Value,
			webaccess.SchemaVersion, ledger.scope.ProviderID, authority.RequestID, authority.CallbackID,
			authority.ReturnRouteID, authority.NonceDigest.ProfileVersion, authority.NonceDigest.Purpose,
			authority.NonceDigest.Value, authority.LoginBinding.ProfileVersion, authority.LoginBinding.Purpose,
			authority.LoginBinding.Value, authority.CodeChallenge.ProfileVersion, authority.CodeChallenge.Method,
			authority.CodeChallenge.Value, reference.Adapter, reference.Value, reference.Version,
			record.State, authority.RequestedAt, authority.ExpiresAt, record.AuthorizedAt)
		if err != nil {
			return err
		}
		return insertAuthenticationIntentAudit(ctx, tx, record)
	})
	return authenticationIntentError(err)
}

func (ledger *ProductionAuthenticationIntentLedger) MarkReady(ctx context.Context, digest webaccess.CorrelationDigest,
	at time.Time) (authintent.Record, error) {
	return ledger.transition(ctx, digest, at, func(ctx context.Context, tx *sql.Tx,
		record authintent.Record) (authintent.Record, error) {
		if record.State != authintent.StateAuthorized || !at.Before(record.Authority.ExpiresAt) {
			return authintent.Record{}, webaccess.ErrConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_authentication_intents SET state='READY',ready_at=$1,updated_at=$1
			WHERE organization_id=$2 AND state_profile=$3 AND state_purpose=$4 AND state_digest=$5 AND state='AUTHORIZED'`,
			at, ledger.scope.OrganizationID, digest.ProfileVersion, digest.Purpose, digest.Value)
		if err != nil {
			return authintent.Record{}, err
		}
		if err := requireOneRow(result, "mark authentication intent ready"); err != nil {
			return authintent.Record{}, webaccess.ErrConflict
		}
		record.State, record.ReadyAt = authintent.StateReady, intentTimePointer(at)
		if err := insertAuthenticationIntentAudit(ctx, tx, record); err != nil {
			return authintent.Record{}, err
		}
		return record, nil
	})
}

func (ledger *ProductionAuthenticationIntentLedger) Claim(ctx context.Context, digest,
	binding webaccess.CorrelationDigest, at time.Time) (authintent.Record, error) {
	if webaccess.ValidateCorrelationDigest(binding) != nil || binding.Purpose != webaccess.PurposeLoginBinding {
		return authintent.Record{}, webaccess.ErrInvalidContract
	}
	return ledger.transition(ctx, digest, at, func(ctx context.Context, tx *sql.Tx,
		record authintent.Record) (authintent.Record, error) {
		if record.State != authintent.StateReady || at.Before(record.Authority.RequestedAt) || !at.Before(record.Authority.ExpiresAt) ||
			subtle.ConstantTimeCompare([]byte(record.Authority.LoginBinding.Value), []byte(binding.Value)) != 1 {
			return authintent.Record{}, webaccess.ErrUnauthenticated
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_authentication_intents SET state='CLAIMED',claimed_at=$1,updated_at=$1
			WHERE organization_id=$2 AND state_profile=$3 AND state_purpose=$4 AND state_digest=$5 AND state='READY'`,
			at, ledger.scope.OrganizationID, digest.ProfileVersion, digest.Purpose, digest.Value)
		if err != nil {
			return authintent.Record{}, err
		}
		if err := requireOneRow(result, "claim authentication intent"); err != nil {
			return authintent.Record{}, webaccess.ErrUnauthenticated
		}
		record.State, record.ClaimedAt = authintent.StateClaimed, intentTimePointer(at)
		if err := insertAuthenticationIntentAudit(ctx, tx, record); err != nil {
			return authintent.Record{}, err
		}
		return record, nil
	})
}

func (ledger *ProductionAuthenticationIntentLedger) RequireCleanup(ctx context.Context,
	digest webaccess.CorrelationDigest, code authintent.ClosureCode, at time.Time) (authintent.Record, error) {
	if authintent.ValidateCleanupCode(code) != nil {
		return authintent.Record{}, webaccess.ErrInvalidContract
	}
	return ledger.transition(ctx, digest, at, func(ctx context.Context, tx *sql.Tx,
		record authintent.Record) (authintent.Record, error) {
		if record.State == authintent.StateCleanupRequired {
			if record.ClosureCode != code {
				return authintent.Record{}, webaccess.ErrConflict
			}
			return record, nil
		}
		if record.State == authintent.StateClosed {
			if record.ClosureCode == code {
				return record, nil
			}
			return authintent.Record{}, webaccess.ErrConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_authentication_intents
			SET state='CLEANUP_REQUIRED',cleanup_required_at=$1,closure_code=$2,updated_at=$1
			WHERE organization_id=$3 AND state_profile=$4 AND state_purpose=$5 AND state_digest=$6
			AND state IN ('AUTHORIZED','READY','CLAIMED')`, at, code, ledger.scope.OrganizationID,
			digest.ProfileVersion, digest.Purpose, digest.Value)
		if err != nil {
			return authintent.Record{}, err
		}
		if err := requireOneRow(result, "require authentication intent cleanup"); err != nil {
			return authintent.Record{}, webaccess.ErrConflict
		}
		record.State, record.CleanupRequiredAt, record.ClosureCode = authintent.StateCleanupRequired, intentTimePointer(at), code
		if err := insertAuthenticationIntentAudit(ctx, tx, record); err != nil {
			return authintent.Record{}, err
		}
		return record, nil
	})
}

func (ledger *ProductionAuthenticationIntentLedger) Close(ctx context.Context, digest webaccess.CorrelationDigest,
	code authintent.ClosureCode, at time.Time) error {
	_, err := ledger.transition(ctx, digest, at, func(ctx context.Context, tx *sql.Tx,
		record authintent.Record) (authintent.Record, error) {
		if record.State == authintent.StateClosed && record.ClosureCode == code {
			return record, nil
		}
		allowed := code == authintent.ClosureConsumed && record.State == authintent.StateClaimed
		if authintent.ValidateCleanupCode(code) == nil && record.State == authintent.StateCleanupRequired && record.ClosureCode == code {
			allowed = true
		}
		if !allowed {
			return authintent.Record{}, webaccess.ErrConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_authentication_intents SET state='CLOSED',closed_at=$1,
			closure_code=$2,updated_at=$1 WHERE organization_id=$3 AND state_profile=$4 AND state_purpose=$5
			AND state_digest=$6 AND state=$7`, at, code, ledger.scope.OrganizationID, digest.ProfileVersion,
			digest.Purpose, digest.Value, record.State)
		if err != nil {
			return authintent.Record{}, err
		}
		if err := requireOneRow(result, "close authentication intent"); err != nil {
			return authintent.Record{}, webaccess.ErrConflict
		}
		record.State, record.ClosedAt, record.ClosureCode = authintent.StateClosed, intentTimePointer(at), code
		if err := insertAuthenticationIntentAudit(ctx, tx, record); err != nil {
			return authintent.Record{}, err
		}
		return record, nil
	})
	return err
}

func (ledger *ProductionAuthenticationIntentLedger) Expired(ctx context.Context, now time.Time,
	maximum int) ([]authintent.Record, error) {
	if ledger == nil || ctx == nil || ctx.Err() != nil || !authenticationIntentTime(now) || maximum < 1 ||
		maximum > authintent.MaximumReconciliationBatch {
		return nil, webaccess.ErrInvalidContract
	}
	var records []authintent.Record
	err := ledger.store.withTenantTx(ctx, ledger.scope.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+authenticationIntentColumns+` FROM web_authentication_intents
			WHERE organization_id=$1 AND access_plane=$2 AND state<>'CLOSED' AND expires_at<=$3
			ORDER BY expires_at,state_digest LIMIT $4`, ledger.scope.OrganizationID, ledger.scope.AccessPlane, now, maximum)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			record, err := scanAuthenticationIntent(rows)
			record.Authority.Scope.OrganizationID = ledger.scope.OrganizationID
			if err != nil || authintent.ValidateRecord(record) != nil || record.Authority.Scope != ledger.scope {
				return webaccess.ErrUnavailable
			}
			records = append(records, record)
		}
		return rows.Err()
	})
	return records, authenticationIntentError(err)
}

func (ledger *ProductionAuthenticationIntentLedger) transition(ctx context.Context, digest webaccess.CorrelationDigest,
	at time.Time, change func(context.Context, *sql.Tx, authintent.Record) (authintent.Record, error)) (authintent.Record, error) {
	if ledger == nil || ctx == nil || ctx.Err() != nil || webaccess.ValidateCorrelationDigest(digest) != nil ||
		digest.Purpose != webaccess.PurposeOAuthState || !authenticationIntentTime(at) || change == nil {
		return authintent.Record{}, webaccess.ErrInvalidContract
	}
	var output authintent.Record
	err := ledger.store.withTenantTx(ctx, ledger.scope.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		record, err := loadAuthenticationIntent(ctx, tx, ledger.scope, digest, true)
		if err != nil {
			return err
		}
		output, err = change(ctx, tx, record)
		if err != nil {
			return err
		}
		if authintent.ValidateRecord(output) != nil {
			return webaccess.ErrUnavailable
		}
		return nil
	})
	return output, authenticationIntentError(err)
}

const authenticationIntentColumns = `access_plane,browser_origin,state_profile,state_purpose,state_digest,
	schema_version,provider_id,request_id,callback_id,return_route_id,nonce_profile,nonce_purpose,nonce_digest,
	login_binding_profile,login_binding_purpose,login_binding_digest,pkce_profile,pkce_method,pkce_challenge,
	custody_adapter,custody_reference,custody_version,state,closure_code,requested_at,expires_at,authorized_at,
	ready_at,claimed_at,cleanup_required_at,closed_at`

type intentScanner interface{ Scan(...any) error }

func scanAuthenticationIntent(scanner intentScanner) (authintent.Record, error) {
	var record authintent.Record
	var plane string
	var closure sql.NullString
	var ready, claimed, cleanup, closed sql.NullTime
	authority, reference := &record.Authority, &record.Reference
	err := scanner.Scan(&plane, &authority.Scope.BrowserOrigin, &authority.StateDigest.ProfileVersion,
		&authority.StateDigest.Purpose, &authority.StateDigest.Value, &authority.Scope.SchemaVersion,
		&authority.Scope.ProviderID, &authority.RequestID, &authority.CallbackID, &authority.ReturnRouteID,
		&authority.NonceDigest.ProfileVersion, &authority.NonceDigest.Purpose, &authority.NonceDigest.Value,
		&authority.LoginBinding.ProfileVersion, &authority.LoginBinding.Purpose, &authority.LoginBinding.Value,
		&authority.CodeChallenge.ProfileVersion, &authority.CodeChallenge.Method, &authority.CodeChallenge.Value,
		&reference.Adapter, &reference.Value, &reference.Version, &record.State, &closure,
		&authority.RequestedAt, &authority.ExpiresAt, &record.AuthorizedAt, &ready, &claimed, &cleanup, &closed)
	if err != nil {
		return authintent.Record{}, err
	}
	authority.Scope.OrganizationID = ""
	authority.Scope.AccessPlane = webaccess.AuthenticationAccessPlane(plane)
	if closure.Valid {
		record.ClosureCode = authintent.ClosureCode(closure.String)
	}
	record.ReadyAt = nullableIntentTime(ready)
	record.ClaimedAt = nullableIntentTime(claimed)
	record.CleanupRequiredAt = nullableIntentTime(cleanup)
	record.ClosedAt = nullableIntentTime(closed)
	normalizeAuthenticationIntentTimes(&record)
	return record, nil
}

func loadAuthenticationIntent(ctx context.Context, tx *sql.Tx, scope webaccess.AuthenticationIntentScope,
	digest webaccess.CorrelationDigest, lock bool) (authintent.Record, error) {
	query := `SELECT ` + authenticationIntentColumns + ` FROM web_authentication_intents
		WHERE organization_id=$1 AND state_profile=$2 AND state_purpose=$3 AND state_digest=$4`
	if lock {
		query += ` FOR UPDATE`
	}
	record, err := scanAuthenticationIntent(tx.QueryRowContext(ctx, query, scope.OrganizationID,
		digest.ProfileVersion, digest.Purpose, digest.Value))
	if errors.Is(err, sql.ErrNoRows) {
		return authintent.Record{}, webaccess.ErrNotFound
	}
	if err != nil {
		return authintent.Record{}, err
	}
	record.Authority.Scope.OrganizationID = scope.OrganizationID
	if authintent.ValidateRecord(record) != nil || record.Authority.Scope != scope {
		return authintent.Record{}, webaccess.ErrUnavailable
	}
	return record, nil
}

func insertAuthenticationIntentAudit(ctx context.Context, tx *sql.Tx, record authintent.Record) error {
	return insertAudit(ctx, tx, record.Authority.Scope.OrganizationID, "system", "pqcscan-web",
		"web_authentication_intent."+authenticationIntentAction(record.State), "web_authentication_intent",
		record.Authority.RequestID, map[string]any{"access_plane": record.Authority.Scope.AccessPlane,
			"provider_id": record.Authority.Scope.ProviderID, "state": record.State, "closure_code": record.ClosureCode})
}

func authenticationIntentAction(state authintent.State) string {
	switch state {
	case authintent.StateAuthorized:
		return "authorized"
	case authintent.StateReady:
		return "ready"
	case authintent.StateClaimed:
		return "claimed"
	case authintent.StateCleanupRequired:
		return "cleanup_required"
	case authintent.StateClosed:
		return "closed"
	default:
		return "invalid"
	}
}

func authenticationIntentDatabaseTime(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var now time.Time
	if err := tx.QueryRowContext(ctx, `SELECT date_trunc('microseconds',statement_timestamp())`).Scan(&now); err != nil {
		return time.Time{}, err
	}
	return now.UTC(), nil
}

func authenticationIntentError(err error) error {
	if err == nil || errors.Is(err, webaccess.ErrInvalidContract) || errors.Is(err, webaccess.ErrUnavailable) ||
		errors.Is(err, webaccess.ErrConflict) || errors.Is(err, webaccess.ErrUnauthenticated) || errors.Is(err, webaccess.ErrNotFound) {
		return err
	}
	return webaccess.ErrUnavailable
}

func authenticationIntentTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond()%1000 == 0
}
func intentTimePointer(value time.Time) *time.Time { return &value }
func nullableIntentTime(value sql.NullTime) *time.Time {
	if !value.Valid {
		return nil
	}
	result := value.Time.UTC()
	return &result
}
func normalizeAuthenticationIntentTimes(record *authintent.Record) {
	record.Authority.RequestedAt = record.Authority.RequestedAt.UTC()
	record.Authority.ExpiresAt = record.Authority.ExpiresAt.UTC()
	record.AuthorizedAt = record.AuthorizedAt.UTC()
}

var _ authintent.Ledger = (*ProductionAuthenticationIntentLedger)(nil)
