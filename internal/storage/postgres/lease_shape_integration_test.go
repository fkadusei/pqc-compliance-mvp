//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"testing"
)

// This uses a temporary copy of the lease table's real CHECK constraints.
// The transaction rolls back, leaving production-shaped lease rows and
// migration 087's all-NULL issuance lock unchanged.
func assertStagedReport17LeaseShape(t *testing.T, ctx context.Context, adminDB *sql.DB, org, leaseID string) {
	t.Helper()
	var count int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FROM pg_constraint
		WHERE conrelid='scan_leases'::regclass AND conname IN
		('scan_leases_source_context_capability_dormant','scan_leases_source_context_capability_shape')`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("both dormant and exact-shape lease constraints must exist: count=%d error=%v", count, err)
	}
	if _, err := adminDB.ExecContext(ctx, `UPDATE scan_leases SET
		source_context_report_schema_version='1.7.0',
		source_context_schema_version='1.0.0',
		source_context_result_schema_version='1.1.0'
		WHERE organization_id=$1 AND id=$2`, org, leaseID); !hasSQLState(err, "23514") {
		t.Fatalf("exact tuple bypassed the dormant issuance constraint: %v", err)
	}
	tx, err := adminDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, statement := range []string{
		`CREATE TEMP TABLE lease_capability_probe (LIKE scan_leases INCLUDING CONSTRAINTS) ON COMMIT DROP`,
		`ALTER TABLE pg_temp.lease_capability_probe DROP CONSTRAINT scan_leases_source_context_capability_dormant`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			t.Fatalf("prepare temporary structural constraint probe: %v", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO pg_temp.lease_capability_probe
		SELECT * FROM scan_leases WHERE organization_id=$1 AND id=$2`, org, leaseID); err != nil {
		t.Fatalf("copy capability-free lease into temporary probe: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pg_temp.lease_capability_probe SET
		source_context_report_schema_version='1.7.0',
		source_context_schema_version='1.0.0',
		source_context_result_schema_version='1.1.0'`); err != nil {
		t.Fatalf("exact future tuple is not structurally valid: %v", err)
	}
	for _, candidate := range []struct {
		name      string
		statement string
	}{
		{"partial tuple", `UPDATE pg_temp.lease_capability_probe SET source_context_schema_version=NULL`},
		{"wrong report", `UPDATE pg_temp.lease_capability_probe SET source_context_report_schema_version='1.6.0'`},
		{"wrong context", `UPDATE pg_temp.lease_capability_probe SET source_context_schema_version='2.0.0'`},
		{"wrong result", `UPDATE pg_temp.lease_capability_probe SET source_context_result_schema_version='1.0.0'`},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			if _, err := tx.ExecContext(ctx, `SAVEPOINT invalid_tuple`); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, candidate.statement); !hasSQLState(err, "23514") {
				t.Fatalf("non-exact future tuple was accepted: %v", err)
			}
			if _, err := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT invalid_tuple`); err != nil {
				t.Fatal(err)
			}
		})
	}
}
