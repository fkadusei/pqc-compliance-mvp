package postgres

import "testing"

func TestProviderMigrationCompatibilityIsExact(t *testing.T) {
	const old = "sha256:99198b6ba294836fae3d6569b35bb0ebd5e85e4b9997b70158dc0209f2cdc066"
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var candidate migration
	for _, item := range migrations {
		if item.version == "065_external_provider_transition.sql" {
			candidate = item
		}
	}
	if candidate.version == "" || !migrationChecksumMatches(candidate, old) || !migrationChecksumMatches(candidate, candidate.checksum) {
		t.Fatal("reviewed compatibility pair not recognized")
	}
	if migrationChecksumMatches(candidate, "sha256:unknown") {
		t.Fatal("unknown history accepted")
	}
	changed := candidate
	changed.checksum = "sha256:changed"
	if migrationChecksumMatches(changed, old) {
		t.Fatal("future edit accepted as reviewed amendment")
	}
	changed = candidate
	changed.version = "066_other.sql"
	if migrationChecksumMatches(changed, old) {
		t.Fatal("exception accepted for another migration")
	}
}
