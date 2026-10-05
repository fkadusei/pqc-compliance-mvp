package scanquality

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
)

func TestGoSameLineAttributionThroughEngine(t *testing.T) {
	root := t.TempDir()
	source := "package p\nimport good \"crypto/rsa\"\nimport rsa \"example.invalid/notcrypto\"\nfunc f(){rsa.GenerateKey(r,1024);good.GenerateKey(r,3072)}\n"
	if err := os.WriteFile(filepath.Join(root, "sample.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "go-fixture", Name: "Fixture", Type: "repository"}})
	if err != nil || len(r.Errors) != 0 || len(r.Findings) != 1 {
		t.Fatalf("unexpected Go attribution result: error=%v collection-errors=%d findings=%d", err, len(r.Errors), len(r.Findings))
	}
	f := r.Findings[0]
	if f.RuleID != "rsa" || f.Detector != "go-ast-v4" || f.Parameters == nil || f.Parameters.KeySizeBits != 3072 || strings.Contains(f.Evidence, "1024") || r.Status != model.Red {
		t.Fatal("unrelated same-line call affected trusted RSA evidence")
	}
}

func TestGoAttributionPostureRemainsConservative(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		count        int
		status       model.Status
	}{
		{"lookalike", "package p\nimport rsa \"example.invalid/notcrypto\"\nfunc f(){rsa.GenerateKey(r,2048)}\n", 0, model.Gray},
		{"ecdsa", "package p\nimport \"crypto/ecdsa\"\nfunc f(){ecdsa.GenerateKey(c,r)}\n", 1, model.Red},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "sample.go"), []byte(tc.source), 0600); err != nil {
				t.Fatal(err)
			}
			e, err := engine.NewDefault("quality-test")
			if err != nil {
				t.Fatal(err)
			}
			r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "go-fixture", Name: "Fixture", Type: "repository"}})
			if err != nil || len(r.Errors) != 0 || len(r.Findings) != tc.count || r.Status != tc.status {
				t.Fatal("corrected attribution produced unexpected posture")
			}
		})
	}
}
