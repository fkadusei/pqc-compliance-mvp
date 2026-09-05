//go:build postgres_integration

package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/providermanagement"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// This test owns a separate disposable database. It never downgrades the
// configured development database or disables migration triggers.
func TestPostgresProviderMigration065Upgrade(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	if dsn == "" {
		t.Skip("set PostgreSQL integration administrator DSN")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, dsn)
	defer admin.Close()
	name, err := randomID("pqc-provider-upgrade-")
	if err != nil {
		t.Fatal(err)
	}
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("create isolated migration database failed")
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if _, err := admin.ExecContext(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Errorf("drop isolated migration database failed: %s", name)
		}
	}()
	configuration, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("parse integration database configuration failed")
	}
	configuration.Database = name
	db := stdlib.OpenDB(*configuration)
	defer db.Close()
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations(version text PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	var amended migration
	for _, item := range migrations {
		if item.version == "065_external_provider_transition.sql" {
			amended = item
			break
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, item.body); err == nil {
			_, err = tx.ExecContext(ctx, `INSERT INTO schema_migrations(version,checksum) VALUES($1,$2)`, item.version, item.checksum)
		}
		if err != nil {
			tx.Rollback()
			t.Fatalf("pre-065 migration %s failed: %v", item.version, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	store, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	organization := "provider-upgrade"
	if err := store.UpsertOrganization(ctx, Organization{ID: organization, Name: "Upgrade fixture"}); err != nil {
		t.Fatal(err)
	}
	provider, _ := managedUserTestProvider(t, store)
	now := time.Now().UTC().Truncate(time.Second)
	actor, password := activateManagedUserAdministratorFoundation(t, ctx, store, provider, organization, now)
	defer password.Destroy()
	create := providerManagementCreateRequest("legacy-external", "legacy-create")
	// Only candidate identity is needed by the legacy binding foreign key.
	service := providerManagementAuthority(actor, now.Add(time.Second))
	digest, err := providermanagement.ConfigurationDigest(create.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateCandidate(ctx, service, create, digest); err != nil {
		t.Fatal(err)
	}
	// Seed the valid migration-064 binding/receipt shape after local rollback.
	// This is an upgrade fixture, not a claim about a real IdP ceremony.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO web_identity_provider_transitions
		(organization_id,request_id,provider_id,access_plane,schema_version,action,request_json,outcome_json,created_at)
		VALUES($1,'legacy-rollback','legacy-external','ADMINISTRATION','1.0.0','ROLLBACK','{}',
		'{"binding":{"version":2,"provider_id":"local-managed"}}',$2),
		($1,'legacy-enable','legacy-external','ADMINISTRATION','1.0.0','ENABLE','{}',
		'{"binding":{"version":1,"provider_id":"legacy-external"}}',$2)`, organization, now)
	if err == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO web_identity_provider_bindings
		(organization_id,access_plane,schema_version,provider_id,provider_version,version,previous_provider_id,previous_provider_version,activated_at,rollback_expires_at)
		VALUES($1,'ADMINISTRATION','1.0.0','legacy-external',3,1,'local-managed',1,$2,$3)`, organization, now, now.Add(time.Minute))
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, `UPDATE web_identity_provider_bindings SET provider_id='local-managed',provider_version=1,
		version=2,previous_provider_id='legacy-external',previous_provider_version=4 WHERE organization_id=$1`, organization)
	}
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	addition := "-- Migration 064 can already retain an external rollback target after restoring\n-- managed-local. Classify that existing target before enforcing the new check.\nUPDATE web_identity_provider_bindings SET previous_source='EXTERNAL_CANDIDATE'\n    WHERE previous_provider_id<>'local-managed';\n"
	addition += "SET CONSTRAINTS web_identity_provider_bindings_transition_required IMMEDIATE;\nSET CONSTRAINTS web_identity_provider_bindings_transition_required DEFERRED;\n"
	legacy := strings.Replace(amended.body, addition, "", 1)
	if fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(legacy))) != "sha256:99198b6ba294836fae3d6569b35bb0ebd5e85e4b9997b70158dc0209f2cdc066" {
		t.Fatal("legacy reproduction is not exact")
	}
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(ctx, legacy)
	tx.Rollback()
	if err == nil || !strings.Contains(err.Error(), "23514") {
		t.Fatalf("original upgrade did not reproduce check failure: %v", err)
	}
	if err := ApplyMigrations(ctx, db); err != nil {
		t.Fatal(err)
	}
	var source string
	if err := db.QueryRowContext(ctx, `SELECT previous_source FROM web_identity_provider_bindings WHERE organization_id=$1`, organization).Scan(&source); err != nil || source != "EXTERNAL_CANDIDATE" {
		t.Fatalf("backfill=%s err=%v", source, err)
	}
	if err := ApplyMigrations(ctx, db); err != nil {
		t.Fatal(err)
	}
	const original = "sha256:99198b6ba294836fae3d6569b35bb0ebd5e85e4b9997b70158dc0209f2cdc066"
	if _, err := db.ExecContext(ctx, `UPDATE schema_migrations SET checksum=$1 WHERE version=$2`, original, amended.version); err != nil {
		t.Fatal(err)
	}
	if err := ApplyMigrations(ctx, db); err != nil {
		t.Fatal(err)
	}
	var recorded string
	if err := db.QueryRowContext(ctx, `SELECT checksum FROM schema_migrations WHERE version=$1`, amended.version).Scan(&recorded); err != nil || recorded != original {
		t.Fatal("historical checksum was rewritten")
	}
	if _, err := db.ExecContext(ctx, `UPDATE schema_migrations SET checksum=$1 WHERE version=$2`, "sha256:"+strings.Repeat("0", 64), amended.version); err != nil {
		t.Fatal(err)
	}
	if err := ApplyMigrations(ctx, db); err == nil {
		t.Fatal("unknown historical checksum accepted")
	}
}
