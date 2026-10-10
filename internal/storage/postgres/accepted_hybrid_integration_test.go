//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/execution"
)

func testAcceptedHybridRevalidation(t *testing.T, ctx context.Context, admin *sql.DB, store *Store, org, job string, compatibility execution.CompatibilityPolicy) {
	t.Helper()
	t.Run("accepted_hybrid_revalidation", func(t *testing.T) {
		if err := store.CheckAcceptedHybridResult(ctx, org, job, compatibility); err != nil {
			t.Fatal(err)
		}
		adminStore, err := New(admin)
		if err != nil {
			t.Fatal(err)
		}
		if err := adminStore.CheckAcceptedHybridResult(ctx, org, job, compatibility); err != ErrAcceptedResultUnavailable {
			t.Fatalf("elevated reader admitted: %v", err)
		}
		for _, lookup := range [][2]string{{"other-" + org, job}, {org, "missing-job"}} {
			if err := store.CheckAcceptedHybridResult(ctx, lookup[0], lookup[1], compatibility); err != ErrAcceptedResultUnavailable {
				t.Fatalf("lookup denial: %v", err)
			}
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if err := store.CheckAcceptedHybridResult(cancelled, org, job, compatibility); err != ErrAcceptedResultUnavailable {
			t.Fatalf("cancel denial: %v", err)
		}
		var before []byte
		if err := admin.QueryRowContext(ctx, `SELECT jsonb_build_object('result',to_jsonb(r),'receipt',to_jsonb(c),'job',to_jsonb(j),'lease',to_jsonb(l))
			FROM scan_results r JOIN result_receipts c USING(organization_id,job_id)
			JOIN scan_jobs j ON j.organization_id=r.organization_id AND j.id=r.job_id
			JOIN scan_leases l ON l.organization_id=c.organization_id AND l.id=c.lease_id
			WHERE r.organization_id=$1 AND r.job_id=$2`, org, job).Scan(&before); err != nil {
			t.Fatal(err)
		}
		// These are deliberate DBA-side mutations of disposable test rows ONLY.
		// Each statement is restored before the next case; runtime grants do not
		// permit them. No received history is changed by the product checkpoint.
		for _, tc := range []struct{ name, table, column, change string }{
			{"envelope canary", "scan_results", "envelope_json", `jsonb_set(envelope_json,'{report,conclusion}','"PRIVATE KEY CANARY"')`},
			{"report canary", "scan_results", "report_json", `jsonb_set(report_json,'{conclusion}','"PRIVATE KEY CANARY"')`},
			{"submission canary", "scan_results", "submission_json", `jsonb_set(submission_json,'{envelope,report,conclusion}','"PRIVATE KEY CANARY"')`},
			{"ML-DSA signature", "scan_results", "submission_json", `jsonb_set(submission_json,'{signatures,0,signature}','"AAAA"')`},
			{"Ed25519 signature", "scan_results", "submission_json", `jsonb_set(submission_json,'{signatures,1,signature}','"AAAA"')`},
			{"receipt digest", "result_receipts", "submission_digest", `'sha256:'||repeat('f',64)`},
			{"result digest", "scan_results", "envelope_digest", `'sha256:'||repeat('f',64)`},
			{"result schema", "scan_results", "report_schema_version", `'1.7.0'`},
			{"job state", "scan_jobs", "state", `'QUEUED'`},
			{"job actor marker", "scan_jobs", "requested_by", `'different-actor'`},
			{"future receipt", "result_receipts", "accepted_at", `clock_timestamp()+interval '1 day'`},
			{"active lease", "scan_leases", "active", `true`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				where := "organization_id=$1 AND job_id=$2"
				if tc.table == "scan_jobs" {
					where = "organization_id=$1 AND id=$2"
				}
				// All identifiers and expressions above are static, authored test data.
				var original []byte
				if err := admin.QueryRowContext(ctx, "SELECT to_jsonb("+tc.column+") FROM "+tc.table+" WHERE "+where, org, job).Scan(&original); err != nil {
					t.Fatal(err)
				}
				if _, err := admin.ExecContext(ctx, "UPDATE "+tc.table+" SET "+tc.column+"="+tc.change+" WHERE "+where, org, job); err != nil {
					t.Fatal(err)
				}
				defer func() {
					// jsonb_populate_record restores the exact typed scalar/JSON value.
					_, err := admin.ExecContext(ctx, "UPDATE "+tc.table+" SET "+tc.column+"=(jsonb_populate_record(NULL::"+tc.table+",jsonb_build_object('"+tc.column+"',$3::jsonb)))."+tc.column+" WHERE "+where, org, job, string(original))
					if err != nil {
						t.Fatal("restore disposable fixture", err)
					}
				}()
				if err := store.CheckAcceptedHybridResult(ctx, org, job, compatibility); err != ErrAcceptedResultUnavailable || strings.Contains(err.Error(), "CANARY") {
					t.Fatalf("expected fixed denial: %v", err)
				}
			})
		}
		if err := store.CheckAcceptedHybridResult(ctx, org, job, compatibility); err != nil {
			t.Fatal("restored snapshot", err)
		}
		var after []byte
		if err := admin.QueryRowContext(ctx, `SELECT jsonb_build_object('result',to_jsonb(r),'receipt',to_jsonb(c),'job',to_jsonb(j),'lease',to_jsonb(l))
			FROM scan_results r JOIN result_receipts c USING(organization_id,job_id)
			JOIN scan_jobs j ON j.organization_id=r.organization_id AND j.id=r.job_id
			JOIN scan_leases l ON l.organization_id=c.organization_id AND l.id=c.lease_id
			WHERE r.organization_id=$1 AND r.job_id=$2`, org, job).Scan(&after); err != nil || string(before) != string(after) {
			t.Fatal("snapshot changed", err)
		}
	})
}
