package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	sessioncustody "github.com/example/pqcscan/internal/sessioncustody/production"
	"github.com/example/pqcscan/internal/webaccess"
)

const ProductionSessionTokenCustodyLedgerName = "production-postgres-session-token-custody-ledger"

type ProductionSessionTokenCustodyLedger struct {
	store *Store
	scope webaccess.SessionTokenCustodyScope
}

func NewProductionSessionTokenCustodyLedger(store *Store,
	scope webaccess.SessionTokenCustodyScope) (*ProductionSessionTokenCustodyLedger, error) {
	if store == nil || store.db == nil || webaccess.ValidateSessionTokenCustodyScope(scope) != nil {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProductionSessionTokenCustodyLedger{store: store, scope: scope}, nil
}

func (*ProductionSessionTokenCustodyLedger) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: ProductionSessionTokenCustodyLedgerName, Class: webaccess.ClassProduction}
}
func (ledger *ProductionSessionTokenCustodyLedger) Scope() webaccess.SessionTokenCustodyScope {
	return ledger.scope
}

func (ledger *ProductionSessionTokenCustodyLedger) Authorize(ctx context.Context, record sessioncustody.Record) error {
	if ledger == nil || ctx == nil || ctx.Err() != nil || sessioncustody.ValidateRecord(record) != nil ||
		record.State != sessioncustody.StateAuthorized || record.Authority.Scope != ledger.scope {
		return webaccess.ErrInvalidContract
	}
	err := ledger.store.withTenantTx(ctx, ledger.scope.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		serverNow, err := sessionCustodyDatabaseTime(ctx, tx)
		if err != nil || record.AuthorizedAt.Before(serverNow.Add(-30*time.Second)) || record.AuthorizedAt.After(serverNow.Add(30*time.Second)) {
			return webaccess.ErrUnavailable
		}
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`,
			"web-session-token-custody:"+ledger.scope.OrganizationID+":"+string(ledger.scope.AccessPlane)); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM web_session_token_custody
			WHERE organization_id=$1 AND ((session_profile=$2 AND session_purpose=$3 AND session_digest=$4)
			OR (custody_adapter=$5 AND custody_reference=$6 AND custody_version=$7)))`,
			ledger.scope.OrganizationID, record.Authority.Session.SessionKey.ProfileVersion,
			record.Authority.Session.SessionKey.Purpose, record.Authority.Session.SessionKey.Value,
			record.Reference.Adapter, record.Reference.Value, record.Reference.Version).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return webaccess.ErrConflict
		}
		var active int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM web_session_token_custody
			WHERE organization_id=$1 AND access_plane=$2 AND state<>'CLOSED' AND token_expires_at>$3`,
			ledger.scope.OrganizationID, ledger.scope.AccessPlane, serverNow).Scan(&active); err != nil {
			return err
		}
		if active >= sessioncustody.MaximumPendingRecords {
			return webaccess.ErrUnavailable
		}
		scopes, err := json.Marshal(record.Authority.Scopes)
		if err != nil {
			return webaccess.ErrInvalidContract
		}
		authority, reference, material := record.Authority, record.Reference, record.MaterialReference
		_, err = tx.ExecContext(ctx, `INSERT INTO web_session_token_custody(
			organization_id,access_plane,browser_origin,session_profile,session_purpose,session_digest,
			schema_version,provider_id,token_type,scopes_json,token_expires_at,
			custody_adapter,custody_reference,custody_version,material_adapter,material_reference,material_version,
			state,authorized_at,updated_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$19)`,
			ledger.scope.OrganizationID, ledger.scope.AccessPlane, ledger.scope.BrowserOrigin,
			authority.Session.SessionKey.ProfileVersion, authority.Session.SessionKey.Purpose,
			authority.Session.SessionKey.Value, webaccess.SchemaVersion, ledger.scope.ProviderID,
			authority.TokenType, scopes, authority.TokenExpiresAt, reference.Adapter, reference.Value,
			reference.Version, material.Adapter, material.Value, material.Version, record.State, record.AuthorizedAt)
		if err != nil {
			return err
		}
		return insertSessionCustodyAudit(ctx, tx, record)
	})
	return sessionCustodyError(err)
}

func (ledger *ProductionSessionTokenCustodyLedger) MarkReady(ctx context.Context,
	key webaccess.CorrelationDigest, at time.Time) (sessioncustody.Record, error) {
	return ledger.transition(ctx, key, at, func(ctx context.Context, tx *sql.Tx,
		record sessioncustody.Record) (sessioncustody.Record, error) {
		if record.State != sessioncustody.StateAuthorized || !at.Before(record.Authority.TokenExpiresAt) {
			return sessioncustody.Record{}, webaccess.ErrConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_session_token_custody SET state='READY',ready_at=$1,updated_at=$1
			WHERE organization_id=$2 AND session_profile=$3 AND session_purpose=$4 AND session_digest=$5 AND state='AUTHORIZED'`,
			at, ledger.scope.OrganizationID, key.ProfileVersion, key.Purpose, key.Value)
		if err != nil {
			return sessioncustody.Record{}, err
		}
		if err := requireOneRow(result, "mark session token custody ready"); err != nil {
			return sessioncustody.Record{}, webaccess.ErrConflict
		}
		record.State, record.ReadyAt = sessioncustody.StateReady, sessionCustodyTimePointer(at)
		if err := insertSessionCustodyAudit(ctx, tx, record); err != nil {
			return sessioncustody.Record{}, err
		}
		return record, nil
	})
}

func (ledger *ProductionSessionTokenCustodyLedger) Bind(ctx context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference, at time.Time) (sessioncustody.Record, error) {
	return ledger.transition(ctx, authority.SessionKey, at, func(ctx context.Context, tx *sql.Tx,
		record sessioncustody.Record) (sessioncustody.Record, error) {
		if !sessionCustodyRecordMatches(record, authority, reference) {
			return sessioncustody.Record{}, webaccess.ErrForbidden
		}
		if record.State == sessioncustody.StateBound {
			return record, nil
		}
		if record.State != sessioncustody.StateReady || !at.Before(record.Authority.TokenExpiresAt) {
			return sessioncustody.Record{}, webaccess.ErrConflict
		}
		bound, err := exactActiveWebSessionExists(ctx, tx, authority, reference, at)
		if err != nil {
			return sessioncustody.Record{}, err
		}
		if !bound {
			return sessioncustody.Record{}, webaccess.ErrConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_session_token_custody SET state='BOUND',bound_at=$1,updated_at=$1
			WHERE organization_id=$2 AND session_profile=$3 AND session_purpose=$4 AND session_digest=$5 AND state='READY'`,
			at, ledger.scope.OrganizationID, authority.SessionKey.ProfileVersion, authority.SessionKey.Purpose,
			authority.SessionKey.Value)
		if err != nil {
			return sessioncustody.Record{}, err
		}
		if err := requireOneRow(result, "bind session token custody"); err != nil {
			return sessioncustody.Record{}, webaccess.ErrConflict
		}
		record.State, record.BoundAt = sessioncustody.StateBound, sessionCustodyTimePointer(at)
		if err := insertSessionCustodyAudit(ctx, tx, record); err != nil {
			return sessioncustody.Record{}, err
		}
		return record, nil
	})
}

func (ledger *ProductionSessionTokenCustodyLedger) LoadBound(ctx context.Context,
	authority webaccess.CustodyAuthority, reference webaccess.CustodyReference,
	at time.Time) (sessioncustody.Record, error) {
	if ledger == nil || ctx == nil || ctx.Err() != nil || webaccess.ValidateCustodyAuthority(authority) != nil ||
		webaccess.ValidateCustodyReference(reference) != nil || !sessionCustodyTime(at) {
		return sessioncustody.Record{}, webaccess.ErrInvalidContract
	}
	var output sessioncustody.Record
	err := ledger.store.withTenantTx(ctx, ledger.scope.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		record, err := loadSessionCustodyRecord(ctx, tx, ledger.scope, authority.SessionKey, false)
		if err != nil {
			return err
		}
		if !sessionCustodyRecordMatches(record, authority, reference) || record.State != sessioncustody.StateBound ||
			!at.Before(record.Authority.TokenExpiresAt) {
			return webaccess.ErrUnauthenticated
		}
		active, err := exactActiveWebSessionExists(ctx, tx, authority, reference, at)
		if err != nil {
			return err
		}
		if !active {
			return webaccess.ErrUnauthenticated
		}
		output = record
		return nil
	})
	return output, sessionCustodyError(err)
}

func (ledger *ProductionSessionTokenCustodyLedger) RequireCleanup(ctx context.Context,
	authority webaccess.CustodyAuthority, reference webaccess.CustodyReference, code sessioncustody.ClosureCode,
	at time.Time) (sessioncustody.Record, error) {
	return ledger.transition(ctx, authority.SessionKey, at, func(ctx context.Context, tx *sql.Tx,
		record sessioncustody.Record) (sessioncustody.Record, error) {
		if !sessionCustodyRecordMatches(record, authority, reference) {
			return sessioncustody.Record{}, webaccess.ErrForbidden
		}
		if record.State == sessioncustody.StateClosed {
			if record.ClosureCode == code {
				return record, nil
			}
			return sessioncustody.Record{}, webaccess.ErrConflict
		}
		if record.State == sessioncustody.StateCleanupRequired {
			if record.ClosureCode != code {
				return sessioncustody.Record{}, webaccess.ErrConflict
			}
			return record, nil
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_session_token_custody
			SET state='CLEANUP_REQUIRED',cleanup_required_at=$1,closure_code=$2,updated_at=$1
			WHERE organization_id=$3 AND session_profile=$4 AND session_purpose=$5 AND session_digest=$6
			AND state IN ('AUTHORIZED','READY','BOUND')`, at, code, ledger.scope.OrganizationID,
			authority.SessionKey.ProfileVersion, authority.SessionKey.Purpose, authority.SessionKey.Value)
		if err != nil {
			return sessioncustody.Record{}, err
		}
		if err := requireOneRow(result, "require session token custody cleanup"); err != nil {
			return sessioncustody.Record{}, webaccess.ErrConflict
		}
		record.State, record.CleanupRequiredAt, record.ClosureCode = sessioncustody.StateCleanupRequired,
			sessionCustodyTimePointer(at), code
		if err := insertSessionCustodyAudit(ctx, tx, record); err != nil {
			return sessioncustody.Record{}, err
		}
		return record, nil
	})
}

func (ledger *ProductionSessionTokenCustodyLedger) Close(ctx context.Context,
	authority webaccess.CustodyAuthority, reference webaccess.CustodyReference,
	code sessioncustody.ClosureCode, at time.Time) error {
	_, err := ledger.transition(ctx, authority.SessionKey, at, func(ctx context.Context, tx *sql.Tx,
		record sessioncustody.Record) (sessioncustody.Record, error) {
		if !sessionCustodyRecordMatches(record, authority, reference) {
			return sessioncustody.Record{}, webaccess.ErrForbidden
		}
		if record.State == sessioncustody.StateClosed && record.ClosureCode == code {
			return record, nil
		}
		if record.State != sessioncustody.StateCleanupRequired || record.ClosureCode != code {
			return sessioncustody.Record{}, webaccess.ErrConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_session_token_custody SET state='CLOSED',closed_at=$1,updated_at=$1
			WHERE organization_id=$2 AND session_profile=$3 AND session_purpose=$4 AND session_digest=$5
			AND state='CLEANUP_REQUIRED' AND closure_code=$6`, at, ledger.scope.OrganizationID,
			authority.SessionKey.ProfileVersion, authority.SessionKey.Purpose, authority.SessionKey.Value, code)
		if err != nil {
			return sessioncustody.Record{}, err
		}
		if err := requireOneRow(result, "close session token custody"); err != nil {
			return sessioncustody.Record{}, webaccess.ErrConflict
		}
		record.State, record.ClosedAt = sessioncustody.StateClosed, sessionCustodyTimePointer(at)
		if err := insertSessionCustodyAudit(ctx, tx, record); err != nil {
			return sessioncustody.Record{}, err
		}
		return record, nil
	})
	return err
}

func (ledger *ProductionSessionTokenCustodyLedger) ReconciliationCandidates(ctx context.Context, now time.Time,
	maximum int) ([]sessioncustody.Record, error) {
	if ledger == nil || ctx == nil || ctx.Err() != nil || !sessionCustodyTime(now) || maximum < 1 ||
		maximum > sessioncustody.MaximumReconciliationBatch {
		return nil, webaccess.ErrInvalidContract
	}
	var records []sessioncustody.Record
	err := ledger.store.withTenantTx(ctx, ledger.scope.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+sessionCustodyColumns+` FROM web_session_token_custody
			WHERE organization_id=$1 AND access_plane=$2 AND state<>'CLOSED' AND (
				state='CLEANUP_REQUIRED' OR token_expires_at<=$3
				OR (state='AUTHORIZED' AND authorized_at+make_interval(secs=>$4)<=$3)
				OR (state='READY' AND ready_at+make_interval(secs=>$4)<=$3)
				OR (state='BOUND' AND NOT EXISTS (SELECT 1 FROM web_sessions s
					WHERE s.organization_id=web_session_token_custody.organization_id
					AND s.digest_profile=web_session_token_custody.session_profile
					AND s.digest_purpose=web_session_token_custody.session_purpose
					AND s.digest_value=web_session_token_custody.session_digest
					AND s.provider_id=web_session_token_custody.provider_id
					AND s.custody_adapter=web_session_token_custody.custody_adapter
					AND s.custody_reference=web_session_token_custody.custody_reference
					AND s.custody_version=web_session_token_custody.custody_version
					AND s.schema_version=$6 AND s.state='ACTIVE' AND s.issued_at<=$3
					AND s.idle_expires_at>$3 AND s.absolute_expires_at>$3))
			) ORDER BY token_expires_at,session_digest LIMIT $5`, ledger.scope.OrganizationID,
			ledger.scope.AccessPlane, now, int(sessioncustody.MaximumBindingDelay/time.Second), maximum,
			webaccess.SessionSchemaVersion)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			record, err := scanSessionCustodyRecord(rows)
			record.Authority.Scope.OrganizationID = ledger.scope.OrganizationID
			record.Authority.Session.OrganizationID = ledger.scope.OrganizationID
			if err != nil || sessioncustody.ValidateRecord(record) != nil || record.Authority.Scope != ledger.scope {
				return webaccess.ErrUnavailable
			}
			records = append(records, record)
		}
		return rows.Err()
	})
	return records, sessionCustodyError(err)
}

func (ledger *ProductionSessionTokenCustodyLedger) transition(ctx context.Context, key webaccess.CorrelationDigest,
	at time.Time, change func(context.Context, *sql.Tx, sessioncustody.Record) (sessioncustody.Record, error)) (sessioncustody.Record, error) {
	if ledger == nil || ctx == nil || ctx.Err() != nil || webaccess.ValidateCorrelationDigest(key) != nil ||
		key.Purpose != webaccess.PurposeSession || !sessionCustodyTime(at) || change == nil {
		return sessioncustody.Record{}, webaccess.ErrInvalidContract
	}
	var output sessioncustody.Record
	err := ledger.store.withTenantTx(ctx, ledger.scope.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		record, err := loadSessionCustodyRecord(ctx, tx, ledger.scope, key, true)
		if err != nil {
			return err
		}
		output, err = change(ctx, tx, record)
		if err != nil {
			return err
		}
		if sessioncustody.ValidateRecord(output) != nil {
			return webaccess.ErrUnavailable
		}
		return nil
	})
	return output, sessionCustodyError(err)
}

const sessionCustodyColumns = `access_plane,browser_origin,session_profile,session_purpose,session_digest,
	schema_version,provider_id,token_type,scopes_json,token_expires_at,
	custody_adapter,custody_reference,custody_version,material_adapter,material_reference,material_version,
	state,closure_code,authorized_at,ready_at,bound_at,cleanup_required_at,closed_at`

type sessionCustodyScanner interface{ Scan(...any) error }

func scanSessionCustodyRecord(scanner sessionCustodyScanner) (sessioncustody.Record, error) {
	var record sessioncustody.Record
	var plane string
	var scopes []byte
	var closure sql.NullString
	var ready, bound, cleanup, closed sql.NullTime
	authority, reference, material := &record.Authority, &record.Reference, &record.MaterialReference
	err := scanner.Scan(&plane, &authority.Scope.BrowserOrigin, &authority.Session.SessionKey.ProfileVersion,
		&authority.Session.SessionKey.Purpose, &authority.Session.SessionKey.Value, &authority.Scope.SchemaVersion,
		&authority.Scope.ProviderID, &authority.TokenType, &scopes, &authority.TokenExpiresAt,
		&reference.Adapter, &reference.Value, &reference.Version, &material.Adapter, &material.Value,
		&material.Version, &record.State, &closure, &record.AuthorizedAt, &ready, &bound, &cleanup, &closed)
	if err != nil {
		return sessioncustody.Record{}, err
	}
	authority.Scope.AccessPlane = webaccess.AuthenticationAccessPlane(plane)
	authority.Session.OrganizationID = ""
	authority.Session.ProviderID = authority.Scope.ProviderID
	if err := json.Unmarshal(scopes, &authority.Scopes); err != nil {
		return sessioncustody.Record{}, err
	}
	if closure.Valid {
		record.ClosureCode = sessioncustody.ClosureCode(closure.String)
	}
	record.ReadyAt = nullableSessionCustodyTime(ready)
	record.BoundAt = nullableSessionCustodyTime(bound)
	record.CleanupRequiredAt = nullableSessionCustodyTime(cleanup)
	record.ClosedAt = nullableSessionCustodyTime(closed)
	authority.TokenExpiresAt = authority.TokenExpiresAt.UTC()
	record.AuthorizedAt = record.AuthorizedAt.UTC()
	return record, nil
}

func loadSessionCustodyRecord(ctx context.Context, tx *sql.Tx, scope webaccess.SessionTokenCustodyScope,
	key webaccess.CorrelationDigest, lock bool) (sessioncustody.Record, error) {
	query := `SELECT ` + sessionCustodyColumns + ` FROM web_session_token_custody
		WHERE organization_id=$1 AND session_profile=$2 AND session_purpose=$3 AND session_digest=$4`
	if lock {
		query += ` FOR UPDATE`
	}
	record, err := scanSessionCustodyRecord(tx.QueryRowContext(ctx, query, scope.OrganizationID,
		key.ProfileVersion, key.Purpose, key.Value))
	if errors.Is(err, sql.ErrNoRows) {
		return sessioncustody.Record{}, webaccess.ErrNotFound
	}
	if err != nil {
		return sessioncustody.Record{}, err
	}
	record.Authority.Scope.OrganizationID = scope.OrganizationID
	record.Authority.Session.OrganizationID = scope.OrganizationID
	if sessioncustody.ValidateRecord(record) != nil || record.Authority.Scope != scope {
		return sessioncustody.Record{}, webaccess.ErrUnavailable
	}
	return record, nil
}

func exactActiveWebSessionExists(ctx context.Context, tx *sql.Tx, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference, at time.Time) (bool, error) {
	var exists bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM web_sessions
		WHERE organization_id=$1 AND digest_profile=$2 AND digest_purpose=$3 AND digest_value=$4
		AND provider_id=$5 AND custody_adapter=$6 AND custody_reference=$7 AND custody_version=$8
		AND schema_version=$9 AND state='ACTIVE' AND issued_at<=$10 AND idle_expires_at>$10 AND absolute_expires_at>$10)`,
		authority.OrganizationID, authority.SessionKey.ProfileVersion, authority.SessionKey.Purpose,
		authority.SessionKey.Value, authority.ProviderID, reference.Adapter, reference.Value, reference.Version,
		webaccess.SessionSchemaVersion, at).Scan(&exists)
	return exists, err
}

func sessionCustodyRecordMatches(record sessioncustody.Record, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference) bool {
	return record.Authority.Session == authority && record.Reference == reference
}

func insertSessionCustodyAudit(ctx context.Context, tx *sql.Tx, record sessioncustody.Record) error {
	return insertAudit(ctx, tx, record.Authority.Scope.OrganizationID, "system", "pqcscan-web",
		"web_session_token_custody."+sessionCustodyAction(record.State), "web_session_token_custody",
		record.Authority.Session.SessionKey.Value[:32], map[string]any{"access_plane": record.Authority.Scope.AccessPlane,
			"provider_id": record.Authority.Scope.ProviderID, "state": record.State, "closure_code": record.ClosureCode})
}

func sessionCustodyAction(state sessioncustody.State) string {
	switch state {
	case sessioncustody.StateAuthorized:
		return "authorized"
	case sessioncustody.StateReady:
		return "ready"
	case sessioncustody.StateBound:
		return "bound"
	case sessioncustody.StateCleanupRequired:
		return "cleanup_required"
	case sessioncustody.StateClosed:
		return "closed"
	default:
		return "invalid"
	}
}

func sessionCustodyDatabaseTime(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var now time.Time
	if err := tx.QueryRowContext(ctx, `SELECT date_trunc('microseconds',statement_timestamp())`).Scan(&now); err != nil {
		return time.Time{}, err
	}
	return now.UTC(), nil
}

func sessionCustodyError(err error) error {
	if err == nil || errors.Is(err, webaccess.ErrInvalidContract) || errors.Is(err, webaccess.ErrUnavailable) ||
		errors.Is(err, webaccess.ErrConflict) || errors.Is(err, webaccess.ErrUnauthenticated) ||
		errors.Is(err, webaccess.ErrNotFound) || errors.Is(err, webaccess.ErrForbidden) {
		return err
	}
	return webaccess.ErrUnavailable
}

func sessionCustodyTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond()%1000 == 0
}
func sessionCustodyTimePointer(value time.Time) *time.Time { return &value }
func nullableSessionCustodyTime(value sql.NullTime) *time.Time {
	if !value.Valid {
		return nil
	}
	result := value.Time.UTC()
	return &result
}

var _ sessioncustody.Ledger = (*ProductionSessionTokenCustodyLedger)(nil)
