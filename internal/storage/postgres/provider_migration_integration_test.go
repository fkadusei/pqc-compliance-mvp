//go:build postgres_integration

package postgres

import (
	"context"
	"crypto/sha256"
	"database/sql"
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
	if err := seedHistoricalMigrationOrganization(ctx, db, organization, "Upgrade fixture"); err != nil {
		t.Fatal(err)
	}
	provider, _ := managedUserTestProvider(t, store)
	now := time.Now().UTC().Truncate(time.Second)
	_, password := activateManagedUserAdministratorFoundation(t, ctx, store, provider, organization, now)
	defer password.Destroy()
	create := providerManagementCreateRequest("legacy-external", "legacy-create")
	// Only candidate identity is needed by the legacy binding foreign key.
	digest, err := providermanagement.ConfigurationDigest(create.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	// Seed the valid migration-064 binding/receipt shape after local rollback.
	// Insert the pre-068 candidate shape directly: current runtime code correctly
	// requires reference_status, which does not exist at this historical point.
	// This is an upgrade fixture, not a claim about a real IdP ceremony.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO web_identity_provider_candidates(
		organization_id,provider_id,schema_version,display_name,access_plane,state,version,configuration_digest,
		identity_profile,mfa_profile,assurance_policy,authority_url,relying_party_id,callback_url,metadata_url,
		group_claim,external_group_id,required_acr,required_amr_json,maximum_authentication_age_seconds,
		public_trust_reference,credential_reference,created_at,updated_at)
		VALUES($1,'legacy-external','1.0.0','Legacy external provider','ADMINISTRATION','DRAFT',1,$2,
		'oidc_v1','none','baseline','https://idp.example.test','pqcscan-admin',
		'https://admin.pqcscan.example.test/auth/callback','https://idp.example.test/.well-known/openid-configuration',
		'groups','group-security-admins','urn:pqcscan:baseline','["pwd"]',300,
		'trust:corporate-oidc:v1','custody:corporate-oidc:v1',$3,$3)`, organization, digest, now)
	if err == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO web_identity_provider_receipts(
			organization_id,request_id,provider_id,schema_version,action,request_json,outcome_json,created_at)
			VALUES($1,'legacy-create','legacy-external','1.0.0','CREATE','{}',
			'{"provider_id":"legacy-external","version":1}',$2)`, organization, now)
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO audit_events(
			organization_id,occurred_at,actor_type,actor_id,action,object_type,object_id,details)
			VALUES($1,$2,'system','migration-fixture','identity_provider.candidate_created',
			'identity_provider','legacy-external',jsonb_build_object('configuration_digest',$3::text))`, organization, now, digest)
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO web_identity_provider_transitions
		(organization_id,request_id,provider_id,access_plane,schema_version,action,request_json,outcome_json,created_at)
		VALUES($1,'legacy-rollback','legacy-external','ADMINISTRATION','1.0.0','ROLLBACK','{}',
		'{"binding":{"version":2,"provider_id":"local-managed"}}',$2),
		($1,'legacy-enable','legacy-external','ADMINISTRATION','1.0.0','ENABLE','{}',
		'{"binding":{"version":1,"provider_id":"legacy-external"}}',$2)`, organization, now)
	}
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

func TestPostgresProviderReferenceMigrationQuarantinesLegacy(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	if dsn == "" {
		t.Skip("set PostgreSQL integration administrator DSN")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, dsn)
	defer admin.Close()
	name, err := randomID("pqc-provider-reference-upgrade-")
	if err != nil {
		t.Fatal(err)
	}
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("create isolated reference migration database failed")
	}
	configuration, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("parse integration database configuration failed")
	}
	configuration.Database = name
	db := stdlib.OpenDB(*configuration)
	defer func() {
		db.Close()
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if _, err := admin.ExecContext(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Errorf("drop isolated reference migration database failed: %s", name)
		}
	}()
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations(version text PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range migrations {
		if item.version == "068_provider_reference_kinds.sql" {
			found = true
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
			t.Fatalf("pre-068 migration %s failed: %v", item.version, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if !found {
		t.Fatal("migration 068 not found")
	}
	if err := seedHistoricalMigrationOrganization(ctx, db, "provider-reference-upgrade", "Reference upgrade fixture"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha3-384:" + strings.Repeat("1", 96)
	_, err = tx.ExecContext(ctx, `INSERT INTO web_identity_provider_candidates(
		organization_id,provider_id,schema_version,display_name,access_plane,state,version,configuration_digest,
		identity_profile,mfa_profile,assurance_policy,authority_url,relying_party_id,callback_url,metadata_url,
		group_claim,external_group_id,required_acr,required_amr_json,maximum_authentication_age_seconds,
		public_trust_reference,credential_reference,created_at,updated_at)
		VALUES('provider-reference-upgrade','legacy-reference','1.0.0','Legacy reference','ADMINISTRATION','DRAFT',1,$1,
		'oidc_v1','none','baseline','https://identity.example.test','pqcscan-admin','https://admin.example.test/auth/callback',NULL,
		'groups','stable-group-id','baseline','["pwd"]',300,'legacy-trust-value','legacy-custody-value',$2,$2)`,
		digest, now)
	if err == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO web_identity_provider_receipts(
			organization_id,request_id,provider_id,schema_version,action,request_json,outcome_json,created_at)
			VALUES('provider-reference-upgrade','legacy-reference-create','legacy-reference','1.0.0','CREATE','{}',
			'{"provider_id":"legacy-reference","version":1}',$1)`, now)
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO audit_events(organization_id,occurred_at,actor_type,actor_id,action,object_type,object_id,details)
			VALUES('provider-reference-upgrade',$1,'system','migration-fixture','identity_provider.candidate_created',
			'identity_provider','legacy-reference',jsonb_build_object('configuration_digest',$2::text))`, now, digest)
	}
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := ApplyMigrations(ctx, db); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := db.QueryRowContext(ctx, `SELECT reference_status FROM web_identity_provider_candidates
		WHERE organization_id='provider-reference-upgrade' AND provider_id='legacy-reference'`).Scan(&status); err != nil || status != "QUARANTINED" {
		t.Fatalf("legacy reference status=%q error=%v", status, err)
	}
	var validated bool
	if err := db.QueryRowContext(ctx, `SELECT convalidated FROM pg_constraint
		WHERE conname='web_identity_provider_candidates_reference_kind_check'`).Scan(&validated); err != nil {
		t.Fatal(err)
	}
	if validated {
		t.Fatal("legacy quarantine constraint was incorrectly marked fully validated")
	}
	_, err = db.ExecContext(ctx, `INSERT INTO web_identity_provider_candidates(
		organization_id,provider_id,schema_version,display_name,access_plane,state,version,configuration_digest,
		identity_profile,mfa_profile,assurance_policy,authority_url,relying_party_id,callback_url,metadata_url,
		group_claim,external_group_id,required_acr,required_amr_json,maximum_authentication_age_seconds,
		public_trust_reference,credential_reference,created_at,updated_at)
		SELECT organization_id,'new-invalid-reference',schema_version,display_name,access_plane,state,version,$1,
		identity_profile,mfa_profile,assurance_policy,authority_url,relying_party_id,callback_url,metadata_url,
		group_claim,external_group_id,required_acr,required_amr_json,maximum_authentication_age_seconds,
		public_trust_reference,credential_reference,created_at,updated_at
		FROM web_identity_provider_candidates WHERE organization_id='provider-reference-upgrade' AND provider_id='legacy-reference'`,
		"sha3-384:"+strings.Repeat("2", 96))
	if err == nil || !strings.Contains(err.Error(), "web_identity_provider_candidates_reference_kind_check") {
		t.Fatalf("new non-reference candidate was not rejected: %v", err)
	}
}

// seedHistoricalMigrationOrganization deliberately avoids current runtime
// provisioning. These tests stop before a historical migration and must build
// a fixture that could have existed at that exact schema version. Calling the
// current UpsertOrganization would incorrectly require tables introduced by
// later migrations and would stop testing the historical upgrade boundary.
func seedHistoricalMigrationOrganization(ctx context.Context, db *sql.DB, organizationID, name string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO organizations(id,name) VALUES($1,$2)`, organizationID, name)
	return err
}
