package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

var ErrCreationAuthorityUnavailable = errors.New("creation service database authority is unavailable or inconsistent")

const jobIssuerRole = "pqcscan_job_issuer"
const resultReceiverRole = "pqcscan_result_receiver"

const CreationAuthorityProfile = "postgres-creation-role-split-v1"

type creationIdentity struct{ database, address, port, principal, role string }

// OpenJobIssuerDatabase selects a fixed deployment role, never request data.
// It does not own credentials, grant memberships, or fall back to another DSN.
func OpenJobIssuerDatabase(dsn string) (*sql.DB, error) {
	return openCreationDatabase(dsn, jobIssuerRole)
}
func OpenResultReceiverDatabase(dsn string) (*sql.DB, error) {
	return openCreationDatabase(dsn, resultReceiverRole)
}

func openCreationDatabase(dsn, role string) (*sql.DB, error) {
	if dsn == "" {
		return nil, ErrCreationAuthorityUnavailable
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil || dsn == "" {
		return nil, ErrCreationAuthorityUnavailable
	}
	// Public tables precede pg_temp, including its implicit-table search rule.
	if config.RuntimeParams == nil {
		config.RuntimeParams = make(map[string]string)
	}
	config.RuntimeParams["search_path"] = "pg_catalog, public, pg_temp"
	db := stdlib.OpenDB(*config, stdlib.OptionAfterConnect(func(ctx context.Context, c *pgx.Conn) error {
		// role is one of two fixed constants, not a SQL identifier supplied by a caller.
		if _, err := c.Exec(ctx, "SET ROLE "+role); err != nil {
			return ErrCreationAuthorityUnavailable
		}
		return nil
	}))
	return db, nil
}

// NewWithCreationDatabases enables ONLY current creation/acceptance paths.
// The three pools must have distinct principals and one database endpoint.
// Default New has no creation authority. This does not issue action scope or
// authenticate a human policy selector; the existing API authorization remains.
func NewWithCreationDatabases(ctx context.Context, app, issuer, receiver *sql.DB) (*Store, error) {
	if ctx == nil || ctx.Err() != nil || app == nil || issuer == nil || receiver == nil || app == issuer || app == receiver || issuer == receiver {
		return nil, ErrCreationAuthorityUnavailable
	}
	var shared creationIdentity
	var restricted bool
	if err := app.QueryRowContext(ctx, `SELECT current_database(),COALESCE(inet_server_addr()::text,'local'),COALESCE(inet_server_port()::text,'local'),session_user,current_user,
		current_user='pqcscan_app' AND session_user=current_user AND current_setting('row_security')='on'
		AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolinherit
		AND NOT pg_has_role(current_user,'pqcscan_job_issuer','MEMBER') AND NOT pg_has_role(current_user,'pqcscan_result_receiver','MEMBER')
		AND NOT has_any_column_privilege(current_user,'public.scan_jobs','INSERT')
		AND NOT has_any_column_privilege(current_user,'public.scan_results','INSERT')
		AND NOT has_any_column_privilege(current_user,'public.result_receipts','INSERT')
		FROM pg_roles WHERE rolname=current_user`).Scan(&shared.database, &shared.address, &shared.port, &shared.principal, &shared.role, &restricted); err != nil || !restricted {
		return nil, ErrCreationAuthorityUnavailable
	}
	i, err := inspectCreationIdentity(ctx, issuer, jobIssuerRole)
	if err != nil {
		return nil, ErrCreationAuthorityUnavailable
	}
	r, err := inspectCreationIdentity(ctx, receiver, resultReceiverRole)
	if err != nil || i.principal == r.principal || i.principal == shared.principal || r.principal == shared.principal || !sameCreationEndpoint(shared, i) || !sameCreationEndpoint(shared, r) {
		return nil, ErrCreationAuthorityUnavailable
	}
	return &Store{db: app, jobIssuer: issuer, resultReceiver: receiver, issuerIdentity: i, receiverIdentity: r}, nil
}

type creationQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func inspectCreationIdentity(ctx context.Context, q creationQuery, role string) (creationIdentity, error) {
	var out creationIdentity
	var valid bool
	if err := q.QueryRowContext(ctx, `SELECT current_database(),COALESCE(inet_server_addr()::text,'local'),COALESCE(inet_server_port()::text,'local'),session_user,current_user,
		current_user=$1 AND session_user<>current_user AND current_setting('row_security')='on'
		AND current_setting('search_path')='pg_catalog, public, pg_temp'
		AND s.rolcanlogin AND NOT s.rolsuper AND NOT s.rolbypassrls AND NOT s.rolcreatedb AND NOT s.rolcreaterole AND NOT s.rolinherit
		AND (s.rolvaliduntil IS NULL OR s.rolvaliduntil>clock_timestamp())
		AND NOT r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolinherit
		AND (SELECT count(*)=1 FROM pg_auth_members WHERE member=s.oid)
		AND EXISTS(SELECT 1 FROM pg_auth_members WHERE member=s.oid AND roleid=r.oid AND set_option AND NOT inherit_option AND NOT admin_option)
		AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid)
		AND NOT pg_has_role('pqcscan_app','pqcscan_job_issuer','MEMBER') AND NOT pg_has_role('pqcscan_app','pqcscan_result_receiver','MEMBER')
		AND NOT has_any_column_privilege('pqcscan_app','public.scan_jobs','INSERT')
		AND NOT has_any_column_privilege('pqcscan_app','public.scan_results','INSERT')
		AND NOT has_any_column_privilege('pqcscan_app','public.result_receipts','INSERT')
		AND NOT has_schema_privilege(session_user,'public','CREATE') AND NOT has_schema_privilege(current_user,'public','CREATE')
		AND NOT has_any_column_privilege(session_user,'public.scan_jobs','INSERT')
		AND NOT has_any_column_privilege(session_user,'public.scan_results','INSERT')
		AND NOT has_any_column_privilege(session_user,'public.result_receipts','INSERT')
		AND NOT has_table_privilege(session_user,'public.scan_jobs','DELETE,TRUNCATE,TRIGGER')
		AND NOT has_table_privilege(session_user,'public.scan_results','DELETE,TRUNCATE,TRIGGER')
		AND NOT has_table_privilege(session_user,'public.result_receipts','DELETE,TRUNCATE,TRIGGER')
		AND NOT has_any_column_privilege(session_user,'public.scan_jobs','UPDATE')
		AND NOT has_any_column_privilege(session_user,'public.scan_leases','UPDATE')
		AND NOT has_any_column_privilege(session_user,'public.scan_results','UPDATE')
		AND NOT has_any_column_privilege(session_user,'public.result_receipts','UPDATE')
		AND NOT has_table_privilege(current_user,'public.scan_jobs','DELETE,TRUNCATE,TRIGGER')
		AND NOT has_table_privilege(current_user,'public.scan_results','DELETE,TRUNCATE,TRIGGER')
		AND NOT has_table_privilege(current_user,'public.result_receipts','DELETE,TRUNCATE,TRIGGER')
		AND NOT has_any_column_privilege(current_user,'public.scan_results','UPDATE')
		AND NOT has_any_column_privilege(current_user,'public.result_receipts','UPDATE')
		AND CASE WHEN $1='pqcscan_job_issuer' THEN
			NOT EXISTS(SELECT 1 FROM unnest(ARRAY['organization_id','id','asset_id','state','execution_mode','requested_at','deadline','requested_by','job_schema_version','job_json']) AS c
				WHERE NOT has_column_privilege(current_user,'public.scan_jobs',c,'INSERT'))
			AND
			NOT has_any_column_privilege(current_user,'public.scan_results','INSERT') AND NOT has_any_column_privilege(current_user,'public.result_receipts','INSERT')
			AND NOT has_any_column_privilege(current_user,'public.scan_jobs','UPDATE')
			AND NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='public.assets'::regclass AND attnum>0 AND NOT attisdropped AND attname<>'updated_at'
				AND has_column_privilege(current_user,'public.assets',attname,'UPDATE'))
		ELSE NOT EXISTS(SELECT 1 FROM unnest(ARRAY['organization_id','job_id','outcome','result_schema_version','report_schema_version','runner_id','signature_profile','key_id','ml_dsa_key_id','ed25519_key_id','envelope_digest','submission_json','envelope_json','report_json','accepted_at']) AS c
				WHERE NOT has_column_privilege(current_user,'public.scan_results',c,'INSERT'))
			AND NOT EXISTS(SELECT 1 FROM unnest(ARRAY['organization_id','job_id','idempotency_key','runner_id','lease_id','lease_attempt','signature_profile','key_id','ml_dsa_key_id','ed25519_key_id','submission_digest','envelope_digest','outcome','accepted_at']) AS c
				WHERE NOT has_column_privilege(current_user,'public.result_receipts',c,'INSERT'))
			AND NOT has_any_column_privilege(current_user,'public.scan_jobs','INSERT')
			AND NOT has_table_privilege(current_user,'public.scan_jobs','UPDATE')
			AND NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='public.scan_jobs'::regclass AND attnum>0 AND NOT attisdropped AND attname NOT IN ('state','version','updated_at')
				AND has_column_privilege(current_user,'public.scan_jobs',attname,'UPDATE'))
			AND NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='public.scan_leases'::regclass AND attnum>0 AND NOT attisdropped AND attname NOT IN ('active','version')
				AND has_column_privilege(current_user,'public.scan_leases',attname,'UPDATE')) END
		FROM pg_roles s,pg_roles r WHERE s.rolname=session_user AND r.rolname=current_user`, role).
		Scan(&out.database, &out.address, &out.port, &out.principal, &out.role, &valid); err != nil || !valid {
		return creationIdentity{}, ErrCreationAuthorityUnavailable
	}
	return out, nil
}

func sameCreationEndpoint(a, b creationIdentity) bool {
	return a.database == b.database && a.address == b.address && a.port == b.port
}

// Revalidate every acquired connection/transaction; a startup-only pool probe
// cannot establish the identity of later pooled connections. No app/admin fallback.
func (s *Store) withCreationTenantTx(ctx context.Context, org, role string, fn func(*sql.Tx) error) error {
	if s == nil || ctx == nil || ctx.Err() != nil || validateOrganizationID(org) != nil {
		return ErrCreationAuthorityUnavailable
	}
	if _, borrowed := ctx.Value(providerBrowserTxKey{}).(*providerBrowserTx); borrowed {
		return ErrCreationAuthorityUnavailable
	}
	db, expected := s.jobIssuer, s.issuerIdentity
	if role == resultReceiverRole {
		db, expected = s.resultReceiver, s.receiverIdentity
	} else if role != jobIssuerRole {
		return ErrCreationAuthorityUnavailable
	}
	if db == nil {
		return ErrCreationAuthorityUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ctx = bounded
	for attempt := 1; attempt <= maxTransactionAttempts; attempt++ {
		err := func() error {
			tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
			if err != nil {
				return ErrCreationAuthorityUnavailable
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, `SELECT set_config('statement_timeout','10000',true),set_config('lock_timeout','5000',true)`); err != nil {
				return ErrCreationAuthorityUnavailable
			}
			actual, err := inspectCreationIdentity(ctx, tx, role)
			if err != nil || actual != expected {
				return ErrCreationAuthorityUnavailable
			}
			if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, org); err != nil {
				return ErrCreationAuthorityUnavailable
			}
			if err := fn(tx); err != nil {
				return err
			}
			return tx.Commit()
		}()
		if err == nil {
			return nil
		}
		if !isRetryableTransactionError(err) || attempt == maxTransactionAttempts {
			return err
		}
		if ctx.Err() != nil {
			return ErrCreationAuthorityUnavailable
		}
	}
	return ErrCreationAuthorityUnavailable
}
