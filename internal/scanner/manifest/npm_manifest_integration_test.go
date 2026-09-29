package manifest_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
)

func TestAmbiguousNPMManifestCannotYieldCryptoOrGreen(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"dependencies":{"jose":"6.0.0","jose":"5.0.0"},"note":"MANIFEST-SECRET-CANARY"}`), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("manifest-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository"}})
	if err != nil || r.Status != model.Gray || len(r.Findings) != 0 || len(r.CBOM) != 0 || r.Coverage.ManifestsFailed != 1 || len(r.Errors) != 1 {
		t.Fatalf("ambiguous declaration became a successful inventory: status=%s findings=%d cbom=%d coverage=%+v errors=%d err=%v", r.Status, len(r.Findings), len(r.CBOM), r.Coverage, len(r.Errors), err)
	}
	body, err := json.Marshal(r)
	if err != nil || strings.Contains(string(body), "MANIFEST-SECRET-CANARY") || strings.Contains(string(body), "5.0.0") {
		t.Fatal("ambiguous source text entered report", err)
	}
}
