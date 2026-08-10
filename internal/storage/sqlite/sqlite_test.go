package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
)

func TestMigrateSaveListAndReadReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history", "pqcscan.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("database permissions=%o, want 600", info.Mode().Perm())
	}

	report := testReport("asset-1", time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC), model.Yellow)
	scanID, err := store.SaveReport(context.Background(), report)
	if err != nil {
		t.Fatal(err)
	}
	if len(scanID) != 24 {
		t.Fatalf("unexpected scan id %q", scanID)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if sidecar, statErr := os.Stat(path + suffix); statErr == nil && sidecar.Mode().Perm()&0o077 != 0 {
			t.Fatalf("SQLite sidecar %s mode=%o, want private", suffix, sidecar.Mode().Perm())
		}
	}
	summaries, err := store.ListScans(context.Background(), "asset-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(summaries) != 1 || summaries[0].OwnerEmail != "owner@example.com" || summaries[0].FindingCount != 1 || summaries[0].ReadinessStatus != model.Yellow {
		t.Fatalf("unexpected summaries: %+v", summaries)
	}
	stored, err := store.GetReport(context.Background(), scanID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Asset.ID != report.Asset.ID || stored.Findings[0].RuleID != "rsa" || stored.Conclusion != report.Conclusion {
		t.Fatalf("stored report changed: %+v", stored)
	}
	var migrations int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&migrations); err != nil || migrations != 3 {
		t.Fatalf("migrations=%d err=%v", migrations, err)
	}
}

func TestAssetUpsertAndImmutableScans(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	first := testReport("asset-1", time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC), model.Red)
	if _, err := store.SaveReport(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveReport(context.Background(), first); err == nil {
		t.Fatal("duplicate immutable scan was accepted")
	}
	second := testReport("asset-1", first.GeneratedAt.Add(time.Hour), model.Green)
	second.Asset.Owner.Name = "New Owner"
	if _, err := store.SaveReport(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	summaries, err := store.ListScans(context.Background(), "asset-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(summaries) != 2 || summaries[0].ReadinessStatus != model.Green || summaries[0].OwnerName != "New Owner" || summaries[1].OwnerName != "Owner" {
		t.Fatalf("unexpected asset history: %+v", summaries)
	}
}

func TestRetentionPrunesChildren(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	base := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	for index := 0; index < 3; index++ {
		if _, err := store.SaveReport(context.Background(), testReport("asset-1", base.Add(time.Duration(index)*time.Hour), model.Red)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.SaveReport(context.Background(), testReport("asset-2", base, model.Gray)); err != nil {
		t.Fatal(err)
	}
	deleted, err := store.Prune(context.Background(), Retention{MaxScansPerAsset: 1})
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 2 {
		t.Fatalf("deleted=%d, want 2", deleted)
	}
	var scans, findings, components int
	store.db.QueryRow(`SELECT COUNT(*) FROM scans`).Scan(&scans)
	store.db.QueryRow(`SELECT COUNT(*) FROM findings`).Scan(&findings)
	store.db.QueryRow(`SELECT COUNT(*) FROM components`).Scan(&components)
	if scans != 2 || findings != 2 || components != 2 {
		t.Fatalf("cascade counts scans=%d findings=%d components=%d", scans, findings, components)
	}
}

func TestRejectsSymlinkDatabasePath(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.db")
	if err := os.WriteFile(realPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.db")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(linkPath); err == nil {
		t.Fatal("symlink database path was accepted")
	}
}

func TestOpenExistingDoesNotCreateMistypedDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	if _, err := OpenExisting(path); err == nil {
		t.Fatal("missing history database was created")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("missing path changed: %v", err)
	}
}

func TestAssetIDsCannotDifferOnlyByCase(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	first := testReport("Identity-service", time.Now().UTC(), model.Red)
	if _, err := store.SaveReport(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	second := testReport("identity-service", first.GeneratedAt.Add(time.Second), model.Red)
	if _, err := store.SaveReport(context.Background(), second); err == nil {
		t.Fatal("case-conflicting asset ID was accepted")
	}
}

func testReport(assetID string, generatedAt time.Time, status model.Status) model.Report {
	return model.Report{
		SchemaVersion: "1.4.0", ToolVersion: "test", GeneratedAt: generatedAt, Target: "/tmp/target",
		Asset:  model.Asset{ID: assetID, Name: "Test Asset", Type: "repository", Platform: "Go", LastScanned: generatedAt, Owner: &model.Owner{Name: "Owner", Email: "owner@example.com", Team: "Security"}},
		Status: status, Conclusion: "Test conclusion", Summary: map[model.Status]int{status: 1},
		Findings: []model.Finding{{ID: "finding-1", RuleID: "rsa", RuleVersion: "1", Scanner: "repository", Category: "asymmetric", Algorithm: "RSA", QuantumRisk: true, Status: model.Red, Confidence: "HIGH", Detector: "test", EvidenceKind: "code", Location: model.Location{File: "main.go"}}},
		CBOM:     []model.Component{{Name: "main.go", Type: "source-file", Path: "main.go", Algorithms: []string{"RSA"}}},
		Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1},
	}
}
