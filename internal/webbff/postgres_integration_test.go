//go:build postgres_integration

package webbff

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresOIDCBFFLifecycle(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	adminDB := openDB(t, ctx, adminDSN)
	defer adminDB.Close()
	if err := postgres.ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openDB(t, ctx, appDSN)
	defer appDB.Close()
	store, err := postgres.New(appDB)
	if err != nil {
		t.Fatal(err)
	}
	organizationID := fmt.Sprintf("webbff-%d", time.Now().UnixNano())
	defer cleanupOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "Web BFF Integration"}); err != nil {
		t.Fatal(err)
	}
	principal := webaccess.GovernedPrincipal{OrganizationID: organizationID, Subject: "user-001",
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}
	harness := newHarnessWithBackend(t, webaccess.ModeEvaluation, store, principal)
	sessionCookie, csrfCookie, _, _ := harness.login(t)

	sessionRequest, _ := http.NewRequest(http.MethodGet, harness.server.URL+SessionPath, nil)
	sessionRequest.AddCookie(sessionCookie)
	response, err := harness.client.Do(sessionRequest)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("session status=%d", response.StatusCode)
	}

	logout, _ := http.NewRequest(http.MethodPost, harness.server.URL+LogoutPath, nil)
	logout.Header.Set("Origin", harness.server.URL)
	logout.Header.Set("Sec-Fetch-Site", "same-origin")
	logout.Header.Set("X-PQCScan-CSRF", csrfCookie.Value)
	logout.AddCookie(sessionCookie)
	logout.AddCookie(csrfCookie)
	response, err = harness.client.Do(logout)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status=%d", response.StatusCode)
	}
}

func openDB(t *testing.T, ctx context.Context, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		t.Fatal(err)
	}
	return db
}

func cleanupOrganization(t *testing.T, db *sql.DB, organizationID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, `DELETE FROM audit_events WHERE organization_id=$1`, organizationID); err != nil {
		t.Logf("cleanup audit: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM organizations WHERE id=$1`, organizationID); err != nil {
		t.Logf("cleanup organization: %v", err)
	}
}
