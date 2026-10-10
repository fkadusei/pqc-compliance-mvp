//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"testing"
)

func assertDormantRuntimeJobWriteGuard(t *testing.T, ctx context.Context, adminDB, appDB *sql.DB, org, jobID string) {
	t.Helper()
	var present bool
	if err := adminDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint
		WHERE conrelid='scan_jobs'::regclass AND conname='scan_jobs_report17_dormant')`).Scan(&present); err != nil || !present {
		t.Fatalf("dormant job constraint is absent: present=%v error=%v", present, err)
	}
	for _, privilege := range []string{"INSERT", "UPDATE", "DELETE"} {
		var allowed bool
		if err := appDB.QueryRowContext(ctx, `SELECT has_table_privilege('pqcscan_app','scan_jobs',$1)`, privilege).Scan(&allowed); err != nil || allowed {
			t.Fatalf("runtime role retains table-wide job %s: allowed=%v error=%v", privilege, allowed, err)
		}
	}
	for _, candidate := range []struct {
		privilege string
		column    string
		allowed   bool
	}{
		{"INSERT", "organization_id", false}, {"INSERT", "id", false},
		{"INSERT", "asset_id", false}, {"INSERT", "state", false},
		{"INSERT", "execution_mode", false}, {"INSERT", "requested_at", false},
		{"INSERT", "deadline", false}, {"INSERT", "requested_by", false},
		{"INSERT", "job_schema_version", false}, {"INSERT", "job_json", false},
		{"UPDATE", "state", true}, {"UPDATE", "version", true},
		{"UPDATE", "updated_at", true}, {"UPDATE", "cancel_requested_at", true},
		{"UPDATE", "cancel_requested_by", true},
		{"UPDATE", "terminal_reason_code", true}, {"UPDATE", "terminal_at", true},
		{"UPDATE", "failure_count", true},
		{"UPDATE", "job_schema_version", false}, {"UPDATE", "job_json", false},
		{"UPDATE", "asset_id", false}, {"UPDATE", "requested_by", false},
	} {
		var allowed bool
		err := appDB.QueryRowContext(ctx, `SELECT has_column_privilege('pqcscan_app','scan_jobs',$1,$2)`, candidate.column, candidate.privilege).Scan(&allowed)
		if err != nil || allowed != candidate.allowed {
			t.Fatalf("runtime job %s(%s): allowed=%v want=%v error=%v", candidate.privilege, candidate.column, allowed, candidate.allowed, err)
		}
	}
	for _, candidate := range []struct {
		name      string
		db        *sql.DB
		statement string
		wantState string
	}{
		{"runtime job 1.3 insert", appDB, `INSERT INTO scan_jobs(
			organization_id,id,asset_id,state,execution_mode,requested_at,deadline,requested_by,job_schema_version,job_json)
			SELECT organization_id,'job-denied-v13',asset_id,'QUEUED',execution_mode,
			requested_at,deadline,requested_by,'1.3.0',
			jsonb_set(job_json,'{schema_version}','"1.3.0"'::jsonb)
			FROM scan_jobs WHERE organization_id=$1 AND id=$2`, "42501"},
		{"admin job 1.3 insert", adminDB, `INSERT INTO scan_jobs(
			organization_id,id,asset_id,state,execution_mode,requested_at,deadline,requested_by,job_schema_version,job_json)
			SELECT organization_id,'job-denied-v13',asset_id,'QUEUED',execution_mode,
			requested_at,deadline,requested_by,'1.3.0',
			jsonb_set(job_json,'{schema_version}','"1.3.0"'::jsonb)
			FROM scan_jobs WHERE organization_id=$1 AND id=$2`, "23514"},
		{"missing JSON schema", adminDB, `INSERT INTO scan_jobs(
			organization_id,id,asset_id,state,execution_mode,requested_at,deadline,requested_by,job_schema_version,job_json)
			SELECT organization_id,'job-denied-missing',asset_id,'QUEUED',execution_mode,
			requested_at,deadline,requested_by,'1.0.0',job_json - 'schema_version'
			FROM scan_jobs WHERE organization_id=$1 AND id=$2`, "23514"},
		{"admin job 1.3 update", adminDB, `UPDATE scan_jobs SET job_schema_version='1.3.0',
			job_json=jsonb_set(job_json,'{schema_version}','"1.3.0"'::jsonb)
			WHERE organization_id=$1 AND id=$2`, "23514"},
		{"runtime immutable JSON update", appDB, `UPDATE scan_jobs SET job_json=job_json WHERE organization_id=$1 AND id=$2`, "42501"},
		{"runtime schema update", appDB, `UPDATE scan_jobs SET job_schema_version=job_schema_version WHERE organization_id=$1 AND id=$2`, "42501"},
		{"runtime job delete", appDB, `DELETE FROM scan_jobs WHERE organization_id=$1 AND id=$2`, "42501"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			tx, err := candidate.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if candidate.db == appDB {
				if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, org); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := tx.ExecContext(ctx, candidate.statement, org, jobID); !hasSQLState(err, candidate.wantState) {
				t.Fatalf("job write guard returned %v, want SQLSTATE %s", err, candidate.wantState)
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
		result, err := tx.ExecContext(ctx, `UPDATE scan_jobs SET version=version+1 WHERE organization_id=$1 AND id=$2`, org, jobID)
		if err != nil {
			t.Fatalf("runtime role lost normal job update: %v", err)
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			t.Fatalf("normal job update touched %d rows: %v", count, err)
		}
	})
}
