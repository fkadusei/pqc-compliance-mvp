//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPostgresCreationAuthority(t *testing.T) {
	aDSN, pDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if aDSN == "" || pDSN == "" {
		t.Skip("local PostgreSQL test sources required")
	}
	ctx := t.Context()
	admin := openIntegrationDB(t, ctx, aDSN)
	t.Cleanup(func() { admin.Close() })
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openIntegrationDB(t, ctx, pDSN)
	t.Cleanup(func() { app.Close() })
	s := creationIntegrationStore(t, ctx, admin, app, pDSN)
	org, err := randomID("creation-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupIntegrationOrganization(t, admin, org) })
	job, _, _ := integrationFixture(org)
	if err := s.UpsertOrganization(ctx, Organization{ID: org, Name: "Creation rollback fixture"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAsset(ctx, org, "user-001", job.Asset); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	rollback := errors.New("controlled rollback")
	err = s.withCreationTenantTx(ctx, org, jobIssuerRole, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO scan_jobs(organization_id,id,asset_id,state,execution_mode,requested_at,deadline,requested_by,job_schema_version,job_json)
			VALUES($1,$2,$3,'QUEUED',$4,$5,$6,$7,$8,$9)`, org, job.JobID, job.Asset.ID, job.ExecutionMode, job.RequestedAt, job.Deadline, job.RequestedBy, job.SchemaVersion, body); err != nil {
			return err
		}
		if err := insertAudit(ctx, tx, org, "user", "user-001", "creation.test", "scan_job", job.JobID, map[string]any{}); err != nil {
			return err
		}
		return rollback
	})
	if err != rollback {
		t.Fatal("controlled issuer rollback failed", err)
	}
	if err := withTenantQuery(ctx, app, org, func(tx *sql.Tx) error {
		var jobs, audits int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM scan_jobs WHERE organization_id=$1),(SELECT count(*) FROM audit_events WHERE organization_id=$1 AND action='creation.test')`, org).Scan(&jobs, &audits); err != nil {
			return err
		}
		if jobs != 0 || audits != 0 {
			return errors.New("partial creation committed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"scan_jobs", "scan_results", "result_receipts"} {
		t.Run("runtime_insert_"+table, func(t *testing.T) {
			var tableInsert, columnInsert bool
			if err := app.QueryRowContext(ctx, `SELECT has_table_privilege(current_user,$1,'INSERT'),has_any_column_privilege(current_user,$1,'INSERT')`, table).Scan(&tableInsert, &columnInsert); err != nil || tableInsert || columnInsert {
				t.Fatal("runtime INSERT grant survived", err)
			}
			_, err := app.ExecContext(ctx, "INSERT INTO "+table+" DEFAULT VALUES")
			if !hasSQLState(err, "42501") {
				t.Fatal("INSERT not privilege-denied", err)
			}
		})
	}
	for _, role := range []string{jobIssuerRole, resultReceiverRole} {
		t.Run("runtime_role_"+role, func(t *testing.T) {
			_, err := app.ExecContext(ctx, "SET ROLE "+role)
			if !hasSQLState(err, "42501") {
				t.Fatal("runtime acquired creator role", err)
			}
		})
	}
	for _, tc := range []struct {
		name  string
		db    *sql.DB
		table string
	}{
		{"issuer_result", s.jobIssuer, "scan_results"}, {"issuer_receipt", s.jobIssuer, "result_receipts"}, {"receiver_job", s.resultReceiver, "scan_jobs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.db.ExecContext(ctx, "INSERT INTO "+tc.table+" DEFAULT VALUES")
			if !hasSQLState(err, "42501") {
				t.Fatal("cross-purpose write not denied", err)
			}
		})
	}
	if _, err := NewWithCreationDatabases(ctx, app, s.resultReceiver, s.jobIssuer); err != ErrCreationAuthorityUnavailable {
		t.Fatal("swapped sources admitted")
	}
	if _, err := NewWithCreationDatabases(ctx, app, app, s.resultReceiver); err != ErrCreationAuthorityUnavailable {
		t.Fatal("runtime fallback admitted")
	}
	elevated, err := OpenJobIssuerDatabase(aDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { elevated.Close() })
	if _, err := NewWithCreationDatabases(ctx, app, elevated, s.resultReceiver); err != ErrCreationAuthorityUnavailable {
		t.Fatal("admin source admitted")
	}
	// Each transaction must notice membership drift after construction.
	principal := s.issuerIdentity.principal
	quoted := "\"" + strings.ReplaceAll(principal, "\"", "\"\"") + "\""
	var originalExpiry time.Time
	if err := admin.QueryRowContext(ctx, `SELECT rolvaliduntil FROM pg_roles WHERE rolname=$1`, principal).Scan(&originalExpiry); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, "ALTER ROLE "+quoted+" VALID UNTIL '2000-01-01'"); err != nil {
		t.Fatal(err)
	}
	calledExpired := false
	expiredErr := s.withCreationTenantTx(ctx, org, jobIssuerRole, func(*sql.Tx) error { calledExpired = true; return nil })
	if _, err := admin.ExecContext(ctx, "ALTER ROLE "+quoted+" VALID UNTIL '"+originalExpiry.UTC().Format(time.RFC3339)+"'"); err != nil {
		t.Fatal("restore fixture expiry")
	}
	if expiredErr != ErrCreationAuthorityUnavailable || calledExpired {
		t.Fatal("expired login reached callback")
	}
	if _, err := admin.ExecContext(ctx, "GRANT "+resultReceiverRole+" TO "+quoted+" WITH INHERIT FALSE"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.ExecContext(context.WithoutCancel(ctx), "REVOKE "+resultReceiverRole+" FROM "+quoted); err != nil {
			t.Fatal("restore fixture membership")
		}
	}()
	called := false
	err = s.withCreationTenantTx(ctx, "org-check", jobIssuerRole, func(*sql.Tx) error { called = true; return nil })
	if err != ErrCreationAuthorityUnavailable || called {
		t.Fatal("changed pooled authority reached callback")
	}
}
