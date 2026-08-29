//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/platformhealth"
)

func TestPostgresPlatformComponentFreshnessIsTenantWrittenAndAggregateRead(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PQC_POSTGRES_ADMIN_TEST_DSN and PQC_POSTGRES_APP_TEST_DSN to run PostgreSQL integration tests")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	adminDB := openIntegrationDB(t, ctx, adminDSN)
	t.Cleanup(func() { adminDB.Close() })
	if err := ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openIntegrationDB(t, ctx, appDSN)
	t.Cleanup(func() { appDB.Close() })
	store, _ := New(appDB)
	workerOrg, _ := randomID("health-worker-")
	collectorOrg, _ := randomID("health-collector-")
	for _, organizationID := range []string{workerOrg, collectorOrg} {
		organizationID := organizationID
		t.Cleanup(func() { cleanupIntegrationOrganization(t, adminDB, organizationID) })
		if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Platform Health"}); err != nil {
			t.Fatal(err)
		}
	}
	observedAt := time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := store.RecordPlatformComponentHeartbeat(ctx, workerOrg, platformhealth.ComponentWorker, "runner-secret-canary", observedAt); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordPlatformComponentHeartbeat(ctx, collectorOrg, platformhealth.ComponentCollector, "collector-secret-canary", observedAt.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	assertTenantHeartbeatRows(t, ctx, appDB, workerOrg, 1)
	assertTenantHeartbeatRows(t, ctx, appDB, collectorOrg, 1)
	var rowsWithoutTenant int
	if err := appDB.QueryRowContext(ctx, `SELECT count(*) FROM platform_component_heartbeats`).Scan(&rowsWithoutTenant); err != nil || rowsWithoutTenant != 0 {
		t.Fatalf("RLS-less read rows=%d error=%v", rowsWithoutTenant, err)
	}

	fresh, err := store.GetPlatformComponentFreshness(ctx, observedAt.Add(2*time.Minute), 10*time.Minute)
	if err != nil || fresh.Worker.State != platformhealth.StateFresh || fresh.Collector.State != platformhealth.StateFresh {
		t.Fatalf("fresh=%+v error=%v", fresh, err)
	}
	stale, err := store.GetPlatformComponentFreshness(ctx, observedAt.Add(32*time.Minute), 10*time.Minute)
	if err != nil || stale.Worker.State != platformhealth.StateStale || stale.Collector.State != platformhealth.StateStale {
		t.Fatalf("stale=%+v error=%v", stale, err)
	}
}

func assertTenantHeartbeatRows(t *testing.T, ctx context.Context, database *sql.DB, organizationID string, want int) {
	t.Helper()
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM platform_component_heartbeats`).Scan(&count); err != nil || count != want {
		t.Fatalf("organization=%s rows=%d error=%v", organizationID, count, err)
	}
}
