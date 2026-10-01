package scanquality

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
)

const qualityMiB = 1024 * 1024

func TestOversizedSourceLowersEngineCoverage(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "oversized.py")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 2*qualityMiB+1); err != nil {
		t.Fatal(err)
	}
	r := scanQualityResource(t, root)
	if r.Coverage.FilesFailed != 1 || r.Coverage.FilesScanned != 0 || r.Coverage.Complete() || len(r.Findings) != 0 || len(r.Errors) != 1 || r.Status == model.Green || r.Assessment == nil || r.Assessment.Status == model.Green {
		t.Fatalf("oversized source was not a closed incomplete scan: failed=%d scanned=%d findings=%d errors=%d status=%s", r.Coverage.FilesFailed, r.Coverage.FilesScanned, len(r.Findings), len(r.Errors), r.Status)
	}
	if !strings.Contains(r.Errors[0].Message, "file exceeds") {
		t.Fatal("per-file limit reason was not classified")
	}
}

func TestAggregateByteLimitWithOpaqueContainers(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 26; i++ {
		path := filepath.Join(root, fmt.Sprintf("marker-%02d.p12", i))
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		size := int64(2 * qualityMiB)
		if i == 25 {
			size = 1
		}
		if err := os.Truncate(path, size); err != nil {
			t.Fatal(err)
		}
	}
	r := scanQualityResource(t, root)
	if r.Coverage.FilesDiscovered != 26 || r.Coverage.FilesScanned != 25 || r.Coverage.FilesFailed != 1 || r.Coverage.Complete() || len(r.Findings) != 25 || len(r.Errors) != 1 || r.Status == model.Green || r.Assessment == nil || r.Assessment.Status == model.Green {
		t.Fatalf("aggregate byte limit did not close: discovered=%d scanned=%d failed=%d findings=%d errors=%d status=%s", r.Coverage.FilesDiscovered, r.Coverage.FilesScanned, r.Coverage.FilesFailed, len(r.Findings), len(r.Errors), r.Status)
	}
	if !strings.Contains(r.Errors[0].Message, "target exceeds") {
		t.Fatal("aggregate limit reason was not classified")
	}
	for _, finding := range r.Findings {
		if finding.RuleID != "private-key-container-marker" || finding.EvidenceKind != "marker" || len(finding.SemanticFacts) != 0 {
			t.Fatal("opaque container content was treated as source evidence")
		}
	}
	again := scanQualityResource(t, root)
	if again.Coverage.FilesScanned != r.Coverage.FilesScanned || again.Coverage.FilesFailed != r.Coverage.FilesFailed || len(again.Findings) != len(r.Findings) || len(again.Errors) != len(r.Errors) {
		t.Fatal("aggregate-limit coverage was not repeatable")
	}
	for i := range r.Findings {
		if again.Findings[i].ID != r.Findings[i].ID || again.Findings[i].Location.File != r.Findings[i].Location.File {
			t.Fatal("opaque marker ordering was not repeatable")
		}
	}
}

func TestCancelledRepositoryEngineEmitsNoReport(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "marker.p12"), []byte("synthetic-opaque-marker"), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r, err := e.ScanRepository(ctx, engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "cancelled", Name: "cancelled", Type: "repository"}})
	if err != context.Canceled || r.SchemaVersion != "" || len(r.Findings) != 0 {
		t.Fatalf("cancelled engine emitted a report: error=%v schema=%q findings=%d", err, r.SchemaVersion, len(r.Findings))
	}
}

func scanQualityResource(t *testing.T, root string) model.Report {
	t.Helper()
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "resource-test", Name: "resource-test", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}
