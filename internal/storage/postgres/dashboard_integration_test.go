//go:build postgres_integration

package postgres

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/dashboard"
	"github.com/example/pqcscan/internal/execution"
)

func TestPostgresDashboardAssetPaginationAndStaleSnapshot(t *testing.T) {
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
	store, err := New(appDB)
	if err != nil {
		t.Fatal(err)
	}
	organizationID, err := randomID("dashboard-")
	if err != nil {
		t.Fatal(err)
	}
	otherOrganizationID, err := randomID("dashboard-other-")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{organizationID, otherOrganizationID} {
		id := id
		t.Cleanup(func() { cleanupIntegrationOrganization(t, adminDB, id) })
		if err := store.UpsertOrganization(ctx, Organization{ID: id, Name: "Dashboard Integration"}); err != nil {
			t.Fatal(err)
		}
	}
	asset := func(id, name string) execution.AssetContext {
		return execution.AssetContext{ID: id, Name: name, Type: "repository", Platform: "GitHub",
			Owner: execution.OwnerSnapshot{DirectoryID: "owner-001", Name: "Alex", Email: "alex@example.com", Team: "Security"}}
	}
	for _, candidate := range []execution.AssetContext{asset("asset-z", "Zulu"), asset("asset-a", "alpha")} {
		if err := store.UpsertAsset(ctx, organizationID, "admin-001", candidate); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.UpsertAsset(ctx, otherOrganizationID, "admin-001", asset("asset-secret", "Secret")); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	first, err := store.ListDashboardAssets(ctx, organizationID, dashboard.AssetQuery{Limit: 1}, now)
	if err != nil || len(first.Items) != 1 || first.Items[0].ID != "asset-a" || first.NextCursor == "" {
		t.Fatalf("first page=%+v error=%v", first, err)
	}
	second, err := store.ListDashboardAssets(ctx, organizationID, dashboard.AssetQuery{Limit: 1, Cursor: first.NextCursor}, now.Add(time.Second))
	if err != nil || len(second.Items) != 1 || second.Items[0].ID != "asset-z" || second.NextCursor != "" {
		t.Fatalf("second page=%+v error=%v", second, err)
	}
	other, err := store.ListDashboardAssets(ctx, otherOrganizationID, dashboard.AssetQuery{Limit: 10}, now)
	if err != nil || len(other.Items) != 1 || other.Items[0].ID != "asset-secret" {
		t.Fatalf("other tenant page=%+v error=%v", other, err)
	}
	filtered, err := store.ListDashboardAssets(ctx, organizationID, dashboard.AssetQuery{Limit: 10, Filters: dashboard.AssetFilters{Type: "repository", Platform: "github", OwnerTeam: "security"}}, now)
	if err != nil || len(filtered.Items) != 2 {
		t.Fatalf("filtered page=%+v error=%v", filtered, err)
	}
	boundFirst, err := store.ListDashboardAssets(ctx, organizationID, dashboard.AssetQuery{Limit: 1, Filters: dashboard.AssetFilters{Platform: "github"}}, now)
	if err != nil || boundFirst.NextCursor == "" {
		t.Fatalf("filter-bound first page=%+v error=%v", boundFirst, err)
	}
	if _, err := store.ListDashboardAssets(ctx, organizationID, dashboard.AssetQuery{Limit: 1, Cursor: boundFirst.NextCursor, Filters: dashboard.AssetFilters{Platform: "gitlab"}}, now.Add(time.Second)); !errors.Is(err, dashboard.ErrInvalidQuery) {
		t.Fatalf("cursor reused across filters: %v", err)
	}
	summary, err := store.GetDashboardPortfolioSummary(ctx, organizationID, now)
	if err != nil || summary.TotalAssets != 2 || summary.Source.NoEvidence != 2 || summary.PQC.NoEvidence != 2 {
		t.Fatalf("portfolio summary=%+v error=%v", summary, err)
	}
	otherSummary, err := store.GetDashboardPortfolioSummary(ctx, otherOrganizationID, now)
	if err != nil || otherSummary.TotalAssets != 1 || otherSummary.Source.NoEvidence != 1 {
		t.Fatalf("other portfolio summary=%+v error=%v", otherSummary, err)
	}

	updated := asset("asset-z", "Aardvark")
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", updated); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListDashboardAssets(ctx, organizationID, dashboard.AssetQuery{Limit: 1, Cursor: first.NextCursor}, time.Now().UTC().Add(time.Second)); !errors.Is(err, dashboard.ErrSnapshotStale) {
		t.Fatalf("changed portfolio did not stale cursor: %v", err)
	}
}
