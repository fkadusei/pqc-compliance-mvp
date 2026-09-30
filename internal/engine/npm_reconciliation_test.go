package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestNPMRootPairProducerIsExplicitAndFailClosed(t *testing.T) {
	engine, err := NewDefault("test")
	if err != nil {
		t.Fatal(err)
	}
	asset := model.Asset{ID: "fixture", Name: "Fixture", Type: "repository"}
	fixture := "../../testdata/repositories/npm-lockfile-evidence"
	ordinary, err := engine.ScanRepository(t.Context(), RepositoryRequest{Target: fixture, Asset: asset})
	if err != nil || ordinary.SchemaVersion != ReportSchemaVersion || ordinary.NPMReconciliation != nil {
		t.Fatalf("ordinary scan unexpectedly emitted npm evidence: %v", err)
	}
	produced, err := engine.ScanRepository(t.Context(), RepositoryRequest{Target: fixture, Asset: asset, RequireNPMReconciliation: true})
	if err != nil || produced.SchemaVersion != "1.6.0" || produced.NPMReconciliation == nil || len(produced.NPMReconciliation.Claims) != 1 {
		t.Fatalf("required root pair not produced: %v", err)
	}
	claim := produced.NPMReconciliation.Claims[0]
	if claim.Name != "jose" || claim.State != "UNKNOWN" || claim.Reason != "REQUEST_RANGE_NOT_EVALUATED" || claim.TopLevelRecordedVersion != "6.0.0" || claim.AdditionalRecordedVersions != 1 || produced.NPMReconciliation.EvidenceTrust != "TARGET_CONTROLLED_RECORDS" || produced.Status != ordinary.Status || produced.Status == model.Green || len(produced.Errors) == 0 {
		t.Fatalf("wrong native comparison or posture drift: %+v", claim)
	}
	body, err := json.Marshal(produced)
	if err != nil || report.ValidateJSON(body) != nil || strings.Contains(string(body), "CANARY") {
		t.Fatalf("native report invalid or unsafe: %v", err)
	}
	missing := t.TempDir()
	if err := os.WriteFile(filepath.Join(missing, "package.json"), []byte(`{"name":"fixture","dependencies":{"jose":"6.0.0"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ScanRepository(t.Context(), RepositoryRequest{Target: missing, Asset: asset, RequireNPMReconciliation: true}); err == nil {
		t.Fatal("missing root lock silently fell back to 1.5")
	}
	if err := os.WriteFile(filepath.Join(missing, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{"name":"fixture","dependencies":{"jose":"6.0.0"}},"node_modules/jose":{"version":"6.0.0"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(missing, "package.json"), []byte(`{"name":"fixture","dependencies":{"jose":"6.0.0"},"note":"-----BEGIN PRIVATE KEY-----CANARY"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ScanRepository(t.Context(), RepositoryRequest{Target: missing, Asset: asset, RequireNPMReconciliation: true}); err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Fatal("private-marker root pair accepted or leaked")
	}
	if err := os.WriteFile(filepath.Join(missing, "package-source.json"), []byte(`{"name":"fixture","dependencies":{"jose":"6.0.0"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(missing, "package.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("package-source.json", filepath.Join(missing, "package.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ScanRepository(t.Context(), RepositoryRequest{Target: missing, Asset: asset, RequireNPMReconciliation: true}); err == nil {
		t.Fatal("symlink root manifest produced signed evidence")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := engine.ScanRepository(cancelled, RepositoryRequest{Target: fixture, Asset: asset, RequireNPMReconciliation: true}); err == nil {
		t.Fatal("cancelled required scan produced a result")
	}
}
