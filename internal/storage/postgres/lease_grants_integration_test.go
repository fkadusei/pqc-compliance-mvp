//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"testing"
)

func assertRuntimeLeaseColumnPrivileges(t *testing.T, ctx context.Context, appDB *sql.DB, org, leaseID string) {
	t.Helper()
	for _, privilege := range []string{"INSERT", "UPDATE", "DELETE"} {
		var allowed bool
		if err := appDB.QueryRowContext(ctx, `SELECT has_table_privilege('pqcscan_app','scan_leases',$1)`, privilege).Scan(&allowed); err != nil || allowed {
			t.Fatalf("runtime role retains table-wide lease %s: allowed=%v error=%v", privilege, allowed, err)
		}
	}
	for _, candidate := range []struct {
		privilege string
		column    string
		allowed   bool
	}{
		{"INSERT", "organization_id", true}, {"INSERT", "id", true},
		{"INSERT", "job_id", true}, {"INSERT", "runner_id", true},
		{"INSERT", "attempt", true}, {"INSERT", "acquired_at", true},
		{"INSERT", "expires_at", true}, {"INSERT", "signature_profile", true},
		{"INSERT", "ml_dsa_key_id", true}, {"INSERT", "ed25519_key_id", true},
		{"INSERT", "last_heartbeat_at", true}, {"INSERT", "acquisition_grant_digest", true},
		{"UPDATE", "active", true}, {"UPDATE", "version", true},
		{"UPDATE", "credential_authorization_count", true},
		{"UPDATE", "expires_at", true}, {"UPDATE", "last_heartbeat_at", true},
		{"UPDATE", "renewal_count", true},
		{"INSERT", "source_context_report_schema_version", false},
		{"INSERT", "source_context_schema_version", false},
		{"INSERT", "source_context_result_schema_version", false},
		{"UPDATE", "source_context_report_schema_version", false},
		{"UPDATE", "source_context_schema_version", false},
		{"UPDATE", "source_context_result_schema_version", false},
	} {
		var allowed bool
		err := appDB.QueryRowContext(ctx, `SELECT has_column_privilege('pqcscan_app','scan_leases',$1,$2)`, candidate.column, candidate.privilege).Scan(&allowed)
		if err != nil || allowed != candidate.allowed {
			t.Fatalf("runtime lease %s(%s): allowed=%v want=%v error=%v", candidate.privilege, candidate.column, allowed, candidate.allowed, err)
		}
	}
	for _, candidate := range []struct {
		name      string
		statement string
	}{
		{"capability update", `UPDATE scan_leases SET source_context_report_schema_version=NULL WHERE organization_id=$1 AND id=$2`},
		{"capability insert", `INSERT INTO scan_leases(source_context_report_schema_version)
			SELECT NULL FROM scan_leases WHERE organization_id=$1 AND id=$2`},
		{"lease delete", `DELETE FROM scan_leases WHERE organization_id=$1 AND id=$2`},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			tx, err := appDB.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, org); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, candidate.statement, org, leaseID); !hasSQLState(err, "42501") {
				t.Fatalf("runtime role was not denied direct %s: %v", candidate.name, err)
			}
		})
	}
	t.Run("allowed lifecycle update", func(t *testing.T) {
		tx, err := appDB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, org); err != nil {
			t.Fatal(err)
		}
		result, err := tx.ExecContext(ctx, `UPDATE scan_leases SET version=version+1 WHERE organization_id=$1 AND id=$2`, org, leaseID)
		if err != nil {
			t.Fatalf("runtime role lost normal lease update: %v", err)
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			t.Fatalf("normal lease update touched %d rows: %v", count, err)
		}
	})
}
