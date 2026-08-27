//go:build postgres_integration

package webbff

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/controlplane"
	"github.com/example/pqcscan/internal/execution"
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
	asset := execution.AssetContext{ID: "payments-api", Name: "Payments API", Type: "repository", Platform: "GitHub",
		Owner: execution.OwnerSnapshot{DirectoryID: "user-002", Name: "Alex Morgan", Email: "alex@example.com", Team: "Payments"}}
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	adminToken := strings.Repeat("a", 40)
	authenticator, err := controlplane.NewStaticAuthenticator([]controlplane.StaticCredential{{Token: adminToken, Principal: controlplane.Principal{
		OrganizationID: organizationID, Subject: "admin-001", Type: controlplane.PrincipalUser, Roles: []string{controlplane.RoleOrganizationAdmin},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	controlPlane, err := controlplane.NewServer(controlplane.Config{Authenticator: authenticator, Store: store, Clock: func() time.Time { return now },
		Compatibility: execution.CompatibilityPolicy{ResultSchemaVersions: []string{execution.ResultSchemaVersion}, ReportSchemaVersions: []string{"1.4.0"}, RunnerVersions: []string{"0.46.0"}, MaxClockSkew: 30 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	upstreamServer := httptest.NewTLSServer(controlPlane)
	defer upstreamServer.Close()
	upstreamClient := upstreamServer.Client()
	upstreamClient.Timeout = 5 * time.Second
	credential, _ := webaccess.NewSensitiveValue(adminToken)
	dashboardReader, err := NewEvaluationDashboardReader(EvaluationDashboardReaderConfig{OrganizationID: organizationID,
		BaseURL: upstreamServer.URL, Credential: credential}, upstreamClient)
	if err != nil {
		t.Fatal(err)
	}
	principal := webaccess.GovernedPrincipal{OrganizationID: organizationID, Subject: "user-001",
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}
	harness := newHarnessWithReader(t, webaccess.ModeEvaluation, store, principal, dashboardReader)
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
	for path, fragment := range map[string]string{
		"/v1/dashboard/portfolio-summary":   `"total_assets":1`,
		"/v1/dashboard/assets/payments-api": `"directory_status":"NOT_DIRECTORY_VERIFIED"`,
	} {
		request, _ := http.NewRequest(http.MethodGet, harness.server.URL+path, nil)
		request.AddCookie(sessionCookie)
		response, err := harness.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || !strings.Contains(string(body), fragment) {
			t.Fatalf("path=%s status=%d body=%s", path, response.StatusCode, body)
		}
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
