package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var errReviewSnapshotUnavailable = errors.New("review snapshot is unavailable")

// withReadOnlyReviewSnapshot is private non-issuing infrastructure, not a
// capability or product callback API. Only the dormant checkpoint wrappers
// consume it. A future authorized writer needs a separately reviewed boundary.
func (s *Store) withReadOnlyReviewSnapshot(ctx context.Context, org string, check func(context.Context, *sql.Tx, time.Time) error) error {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || validateOrganizationID(org) != nil || check == nil {
		return errReviewSnapshotUnavailable
	}
	if _, borrowed := ctx.Value(providerBrowserTxKey{}).(*providerBrowserTx); borrowed {
		return errReviewSnapshotUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(bounded, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return errReviewSnapshotUnavailable
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(bounded, `SELECT set_config('app.organization_id',$1,true),set_config('statement_timeout','5000',true),set_config('search_path','pg_catalog, public, pg_temp',true)`, org); err != nil {
		return errReviewSnapshotUnavailable
	}
	var at time.Time
	var restricted bool
	if err := tx.QueryRowContext(bounded, `WITH observed AS MATERIALIZED (SELECT clock_timestamp() AS at) SELECT observed.at,
		current_user='pqcscan_app' AND session_user=current_user AND current_setting('row_security')='on'
		AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolinherit
		AND (rolvaliduntil IS NULL OR rolvaliduntil>observed.at)
		AND NOT pg_has_role(current_user,'pqcscan_job_issuer','MEMBER')
		AND NOT pg_has_role(current_user,'pqcscan_result_receiver','MEMBER')
		AND NOT has_any_column_privilege(current_user,'public.scan_jobs','INSERT')
		AND NOT has_any_column_privilege(current_user,'public.scan_results','INSERT')
		AND NOT has_any_column_privilege(current_user,'public.result_receipts','INSERT')
		FROM pg_roles CROSS JOIN observed WHERE rolname=current_user`).Scan(&at, &restricted); err != nil || !restricted {
		return errReviewSnapshotUnavailable
	}
	if err := check(bounded, tx, at.UTC()); err != nil || bounded.Err() != nil {
		return errReviewSnapshotUnavailable
	}
	return nil // Rollback ends the snapshot, never a commit or authority grant.
}
