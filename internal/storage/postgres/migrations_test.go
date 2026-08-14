package postgres

import (
	"strings"
	"testing"
)

func TestMigrationCatalogIsOrderedAndChecksummed(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	for index, candidate := range migrations {
		if !strings.HasPrefix(candidate.checksum, "sha256:") || len(candidate.checksum) != 71 {
			t.Fatalf("migration %s has invalid checksum %q", candidate.version, candidate.checksum)
		}
		if index > 0 && migrations[index-1].version >= candidate.version {
			t.Fatalf("migrations are not strictly ordered: %s then %s", migrations[index-1].version, candidate.version)
		}
	}
}

func TestInitialMigrationEnforcesTenantAndAcceptanceBoundaries(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	body := migrations[0].body
	required := []string{
		"CREATE TABLE IF NOT EXISTS organizations",
		"CREATE TABLE IF NOT EXISTS assets",
		"CREATE TABLE IF NOT EXISTS scan_jobs",
		"CREATE TABLE IF NOT EXISTS scan_leases",
		"CREATE TABLE IF NOT EXISTS runner_keys",
		"CREATE TABLE IF NOT EXISTS scan_results",
		"CREATE TABLE IF NOT EXISTS result_receipts",
		"CREATE TABLE IF NOT EXISTS audit_events",
		"FORCE ROW LEVEL SECURITY",
		"current_setting('app.organization_id', true)",
		"scan_leases_one_active_job",
		"PRIMARY KEY (organization_id, job_id, idempotency_key)",
		"submission_json jsonb NOT NULL",
		"FOREIGN KEY (organization_id, lease_id, job_id, lease_attempt)",
		"FOREIGN KEY (organization_id, runner_id, key_id)",
	}
	for _, fragment := range required {
		if !strings.Contains(body, fragment) {
			t.Errorf("initial migration is missing %q", fragment)
		}
	}
}

func TestRuntimeGrantMigrationIsExplicitAndProtectsMigrationHistory(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 2 {
		t.Fatalf("expected runtime grant migration, got %d migrations", len(migrations))
	}
	body := migrations[1].body
	for _, fragment := range []string{
		"required runtime role pqcscan_app does not exist",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON",
		"GRANT USAGE, SELECT ON SEQUENCE audit_events_sequence_seq",
		"REVOKE ALL ON schema_migrations FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("runtime grant migration is missing %q", fragment)
		}
	}
}

func TestHybridRunnerKeyMigrationBindsAlgorithmToPublicKeySize(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 3 {
		t.Fatalf("expected hybrid runner-key migration, got %d migrations", len(migrations))
	}
	body := migrations[2].body
	for _, fragment := range []string{
		"algorithm IN ('Ed25519', 'ML-DSA-65')",
		"algorithm = 'Ed25519' AND octet_length(public_key) = 32",
		"algorithm = 'ML-DSA-65' AND octet_length(public_key) = 1952",
		"runner_keys_active_algorithm_lookup",
		"WHERE revoked_at IS NULL",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("hybrid runner-key migration is missing %q", fragment)
		}
	}
}
