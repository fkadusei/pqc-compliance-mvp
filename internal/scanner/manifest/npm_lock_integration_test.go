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

func TestLockfileEvidenceCannotBecomeSourceCrypto(t *testing.T) {
	for _, bad := range []bool{false, true} {
		root := t.TempDir()
		lock := `{"lockfileVersion":3,"packages":{"node_modules/jose":{"version":"6.0.0","resolved":"https://LOCK-CANARY.invalid/rsa.generate_private_key"}}}`
		if bad {
			lock = `{"lockfileVersion":1,"packages":{},"secret":"LOCK-CANARY"}`
		}
		for name, body := range map[string]string{
			"sample.py":         "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\ncipher = AESGCM(key)\n",
			"package.json":      `{"dependencies":{"jose":"^6.0.0"}}`,
			"package-lock.json": lock,
		} {
			if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		e, err := engine.NewDefault("lock-test")
		if err != nil {
			t.Fatal(err)
		}
		r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository"}})
		if err != nil || len(r.Findings) == 0 {
			t.Fatal("lock metadata became algorithm evidence")
		}
		for _, f := range r.Findings {
			if f.RuleID != "aes-gcm" || f.Location.File != "sample.py" {
				t.Fatal("lock metadata became algorithm evidence")
			}
		}
		locked, direct := 0, 0
		for _, c := range r.CBOM {
			if c.Type == "crypto-library-lock-entry" {
				locked++
				if c.Version != "6.0.0" || len(c.Algorithms) != 0 {
					t.Fatal("invalid locked record")
				}
			}
			if c.Type == "crypto-library-dependency" {
				direct++
				if c.Version != "^6.0.0" {
					t.Fatal("requested version overwritten")
				}
			}
		}
		if direct != 1 {
			t.Fatal("direct declaration lost")
		}
		if bad {
			if locked != 0 || r.Status != model.Gray || r.Coverage.ManifestsFailed != 1 {
				t.Fatal("unsupported lockfile produced complete/green evidence")
			}
		} else {
			if locked != 1 || len(r.Errors) != 0 || r.Coverage.ManifestsAnalyzed != 2 {
				t.Fatal("valid lockfile inventory failed")
			}
		}
		out, _ := json.Marshal(r)
		if strings.Contains(string(out), "LOCK-CANARY") {
			t.Fatal("discarded metadata leaked")
		}
	}
}

func TestLockfileOnlyInventoryIsNotGreen(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/jose":{"version":"6.0.0"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("lock-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository"}})
	if err != nil || len(r.Errors) != 0 || len(r.Findings) != 0 || len(r.CBOM) != 1 || r.Status != model.Gray {
		t.Fatal("lockfile declaration gained algorithm assurance")
	}
}
