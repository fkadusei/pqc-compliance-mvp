//go:build postgres_integration

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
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
	operatorPath := filepath.Join(directory, "platform-operator.activation")
	output.Reset()
	if err := run(ctx, []string{"provision-local-platform-operator", "--organization-id", organizationID,
		"--account-id", organizationID + "-platform-operator", "--username", "platform.operator", "--subject", "platform-operator",
		"--activation-output", operatorPath}, &output); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), organizationID) {
		t.Fatalf("platform provisioning leaked organization identity: %q", output.String())
	}
	output.Reset()
	if err := run(ctx, []string{"local-identity-status", "--organization-id", organizationID,
		"--account-id", organizationID + "-platform-operator"}, &output); err != nil {
		t.Fatal(err)
	}
	var operatorStatus postgres.LocalIdentityStatus
	if json.Unmarshal(output.Bytes(), &operatorStatus) != nil || operatorStatus.State != localpassword.AccountPendingActivation ||
		len(operatorStatus.Roles) != 1 || operatorStatus.Roles[0] != webaccess.RolePlatformOperator {
		t.Fatalf("platform status=%+v output=%q", operatorStatus, output.String())
	}
	var accounts, principals int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM web_local_accounts WHERE organization_id=$1`, organizationID).Scan(&accounts); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM web_local_principals WHERE organization_id=$1`, organizationID).Scan(&principals); err != nil {
		t.Fatal(err)
	}
	if accounts != 3 || principals != 3 {
		t.Fatalf("accounts=%d principals=%d", accounts, principals)
	}
	var stored string
	if err := db.QueryRowContext(ctx, `SELECT coalesce(string_agg(row_to_json(a)::text,' '),'') FROM web_local_accounts a WHERE organization_id=$1`, organizationID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, token) || strings.Contains(stored, reissuedToken) {
		t.Fatal("activation bearer persisted")
	}
	provider, _ := localpassword.New(webaccess.ModeEvaluation, store)
	reissuedValue, _ := webaccess.ParseOpaqueValue(reissuedToken)
	firstPassword, _ := localpassword.NewPassword([]byte("cli-first-lifecycle-password-2026"))
	if _, err := provider.Activate(ctx, localpassword.ActivationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.one", Activation: reissuedValue, NewPassword: firstPassword,
		RequestedAt: time.Now().UTC().Truncate(time.Microsecond)}); err != nil {
		t.Fatal(err)
	}
	firstPassword.Destroy()
	secondBody, _ := os.ReadFile(secondPath)
	secondValue, _ := webaccess.ParseOpaqueValue(strings.TrimSpace(string(secondBody)))
	secondPassword, _ := localpassword.NewPassword([]byte("cli-second-lifecycle-password-2026"))
	if _, err := provider.Activate(ctx, localpassword.ActivationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.two", Activation: secondValue, NewPassword: secondPassword,
		RequestedAt: time.Now().UTC().Add(time.Second).Truncate(time.Microsecond)}); err != nil {
		t.Fatal(err)
	}
	secondPassword.Destroy()
	operatorBody, _ := os.ReadFile(operatorPath)
	operatorToken := strings.TrimSpace(string(operatorBody))
	operatorValue, _ := webaccess.ParseOpaqueValue(operatorToken)
	operatorPassword, _ := localpassword.NewPassword([]byte("cli-platform-operator-password-2026"))
	if _, err := provider.Activate(ctx, localpassword.ActivationRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "platform.operator", Activation: operatorValue, NewPassword: operatorPassword,
		RequestedAt: time.Now().UTC().Add(2 * time.Second).Truncate(time.Microsecond)}); err != nil {
		t.Fatal(err)
	}
	operatorPassword.Destroy()
	resolvedOperator, err := store.ResolveSession(ctx, organizationID, "platform-operator")
	if err != nil || len(resolvedOperator.Roles) != 1 || resolvedOperator.Roles[0] != webaccess.RolePlatformOperator {
		t.Fatalf("resolved platform operator=%+v error=%v", resolvedOperator, err)
	}
	administrators, err := provider.ListAdministrators(ctx, organizationID, 100)
	if err != nil || len(administrators) != 2 {
		t.Fatalf("organization administrator list included platform operator: values=%+v error=%v", administrators, err)
	}
	output.Reset()
	if err := run(ctx, []string{"disable-local-admin", "--organization-id", organizationID,
		"--account-id", operatorStatus.AccountID, "--expected-version", "2"}, &output); !errors.Is(err, postgres.ErrConflict) {
		t.Fatalf("organization-admin lifecycle command affected platform operator: %v", err)
	}
	output.Reset()
	if err := run(ctx, []string{"local-admin-status", "--organization-id", organizationID, "--account-id", organizationID + "-admin-one"}, &output); err != nil {
		t.Fatal(err)
	}
	var firstStatus localpassword.AccountStatus
	if json.Unmarshal(output.Bytes(), &firstStatus) != nil || firstStatus.State != localpassword.AccountActive || firstStatus.LifecycleVersion != 2 {
		t.Fatalf("first status=%+v output=%q", firstStatus, output.String())
	}
	recoveryPath := filepath.Join(directory, "admin-one.recovery")
	output.Reset()
	if err := run(ctx, []string{"begin-local-admin-recovery", "--organization-id", organizationID, "--account-id", firstStatus.AccountID,
		"--expected-version", "2", "--recovery-output", recoveryPath}, &output); err != nil {
		t.Fatal(err)
	}
	recoveryBody, err := os.ReadFile(recoveryPath)
	if err != nil {
		t.Fatal(err)
	}
	recoveryToken := strings.TrimSpace(string(recoveryBody))
	recoveryValue, recoveryErr := webaccess.ParseOpaqueValue(recoveryToken)
	recoveryInfo, _ := os.Stat(recoveryPath)
	if recoveryErr != nil || recoveryInfo == nil || recoveryInfo.Mode().Perm() != 0o600 || strings.Contains(output.String(), recoveryToken) ||
		strings.Contains(output.String(), organizationID) {
		t.Fatalf("recovery output=%q token_error=%v info=%v", output.String(), recoveryErr, recoveryInfo)
	}
	recoveryStatus, err := provider.AccountStatus(ctx, organizationID, firstStatus.AccountID)
	if err != nil || recoveryStatus.State != localpassword.AccountRecoveryPending || recoveryStatus.LifecycleVersion != 3 {
		t.Fatalf("recovery status=%+v error=%v", recoveryStatus, err)
	}
	staleRecoveryPath := filepath.Join(directory, "stale.recovery")
	if err := run(ctx, []string{"begin-local-admin-recovery", "--organization-id", organizationID, "--account-id", firstStatus.AccountID,
		"--expected-version", "2", "--recovery-output", staleRecoveryPath}, &output); !errors.Is(err, postgres.ErrConflict) {
		t.Fatalf("stale recovery error=%v", err)
	}
	if _, err := os.Stat(staleRecoveryPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale recovery output was not removed: %v", err)
	}
	recoveredPassword, _ := localpassword.NewPassword([]byte("cli-recovered-lifecycle-password-2026"))
	if _, err := provider.CompleteRecovery(ctx, localpassword.RecoveryRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.one", Recovery: recoveryValue, NewPassword: recoveredPassword,
		RequestedAt: time.Now().UTC().Add(2 * time.Second).Truncate(time.Microsecond)}); err != nil {
		t.Fatal(err)
	}
	recoveredPassword.Destroy()
	var recoveryPersisted int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM web_local_accounts value WHERE organization_id=$1 AND position($2 in row_to_json(value)::text)>0`,
		organizationID, recoveryToken).Scan(&recoveryPersisted); err != nil || recoveryPersisted != 0 {
		t.Fatal("recovery bearer persisted")
	}
	output.Reset()
	if err := run(ctx, []string{"disable-local-admin", "--organization-id", organizationID, "--account-id", firstStatus.AccountID,
		"--expected-version", "4"}, &output); err != nil || strings.Contains(output.String(), organizationID) {
		t.Fatalf("disable output=%q error=%v", output.String(), err)
	}
	if err := run(ctx, []string{"disable-local-admin", "--organization-id", organizationID, "--account-id", organizationID + "-admin-two",
		"--expected-version", "2"}, &output); !errors.Is(err, postgres.ErrConflict) {
		t.Fatalf("final administrator disable error=%v", err)
	}
	output.Reset()
	if err := run(ctx, []string{"remove-local-admin", "--organization-id", organizationID, "--account-id", firstStatus.AccountID,
		"--expected-version", "5"}, &output); err != nil {
		t.Fatal(err)
	}
	status, err := provider.AccountStatus(ctx, organizationID, firstStatus.AccountID)
	if err != nil || status.State != localpassword.AccountRemoved || status.LifecycleVersion != 6 {
		t.Fatalf("removed status=%+v error=%v", status, err)
	}
}

func cleanupLocalCLIOrganization(t *testing.T, db *sql.DB, organizationID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, statement := range []string{
		`DELETE FROM platform_component_heartbeats WHERE organization_id=$1`,
		`DELETE FROM web_local_login_sources WHERE organization_id=$1`,
		`DELETE FROM web_local_administrator_mutations WHERE organization_id=$1`,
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
