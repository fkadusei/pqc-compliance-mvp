//go:build postgres_integration

package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresLocalAdminProvisioningCLI(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	if dsn == "" {
		t.Skip("set PQC_POSTGRES_ADMIN_TEST_DSN")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := postgres.ApplyMigrations(ctx, db); err != nil {
		t.Fatal(err)
	}
	organizationID := fmt.Sprintf("local-cli-%d", time.Now().UnixNano())
	defer cleanupLocalCLIOrganization(t, db, organizationID)
	store, _ := postgres.New(db)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "Local CLI Integration"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PQC_POSTGRES_ADMIN_DSN", dsn)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	activationPath := filepath.Join(directory, "admin-one.activation")
	if err := run(ctx, []string{"provision-local-admin", "--organization-id", organizationID, "--account-id", organizationID + "-admin-one",
		"--username", "Admin.One", "--subject", "admin-one", "--activation-output", activationPath}, &output); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(activationPath)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(body))
	if _, err := webaccess.ParseOpaqueValue(token); err != nil || strings.Contains(output.String(), token) || strings.Contains(output.String(), organizationID) {
		t.Fatalf("output=%q token_valid=%v", output.String(), err)
	}
	info, _ := os.Stat(activationPath)
	if info == nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("activation mode=%v", info)
	}
	reissuePath := filepath.Join(directory, "admin-one-reissued.activation")
	output.Reset()
	if err := run(ctx, []string{"provision-local-admin", "--organization-id", organizationID, "--account-id", organizationID + "-admin-one",
		"--username", "admin.one", "--subject", "admin-one", "--activation-output", reissuePath}, &output); err != nil {
		t.Fatalf("reissue activation: %v", err)
	}
	reissueBody, _ := os.ReadFile(reissuePath)
	reissuedToken := strings.TrimSpace(string(reissueBody))
	if reissuedToken == token || strings.Contains(output.String(), reissuedToken) {
		t.Fatal("activation reissue was not fresh or leaked to output")
	}
	secondPath := filepath.Join(directory, "admin-two.activation")
	output.Reset()
	if err := run(ctx, []string{"provision-local-admin", "--organization-id", organizationID, "--account-id", organizationID + "-admin-two",
		"--username", "admin.two", "--subject", "admin-two", "--activation-output", secondPath}, &output); err != nil {
		t.Fatal(err)
	}
	var accounts, principals int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM web_local_accounts WHERE organization_id=$1`, organizationID).Scan(&accounts); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM web_local_principals WHERE organization_id=$1`, organizationID).Scan(&principals); err != nil {
		t.Fatal(err)
	}
	if accounts != 2 || principals != 2 {
		t.Fatalf("accounts=%d principals=%d", accounts, principals)
	}
	var stored string
	if err := db.QueryRowContext(ctx, `SELECT coalesce(string_agg(row_to_json(a)::text,' '),'') FROM web_local_accounts a WHERE organization_id=$1`, organizationID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, token) || strings.Contains(stored, reissuedToken) {
		t.Fatal("activation bearer persisted")
	}
}

func cleanupLocalCLIOrganization(t *testing.T, db *sql.DB, organizationID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, statement := range []string{
		`DELETE FROM web_local_login_sources WHERE organization_id=$1`,
		`DELETE FROM web_local_principals WHERE organization_id=$1`,
		`DELETE FROM web_local_accounts WHERE organization_id=$1`,
		`DELETE FROM audit_events WHERE organization_id=$1`,
		`DELETE FROM organizations WHERE id=$1`,
	} {
		if _, err := db.ExecContext(ctx, statement, organizationID); err != nil {
			t.Logf("cleanup: %v", err)
			return
		}
	}
}
