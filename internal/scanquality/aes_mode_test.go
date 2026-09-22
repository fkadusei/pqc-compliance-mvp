package scanquality

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
)

func TestGoAESModeEvidenceRemainsConservative(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		want         map[string]string
		shortTag     bool
	}{
		{"block-only", "package p\nimport \"crypto/aes\"\nfunc f(){aes.NewCipher(key)}\n", map[string]string{"aes-block": ""}, false},
		{"gcm-unresolved-block", "package p\nimport \"crypto/cipher\"\nfunc f(){cipher.NewGCM(block)}\n", map[string]string{"gcm-block": "GCM"}, false},
		{"both-without-dataflow", "package p\nimport (\"crypto/aes\";\"crypto/cipher\")\nfunc f(){block,_:=aes.NewCipher(key);cipher.NewGCM(block)}\n", map[string]string{"aes-block": "", "gcm-block": "GCM"}, false},
		{"aliases", "package p\nimport (a \"crypto/aes\";c \"crypto/cipher\")\nfunc f(){block,_:=a.NewCipher(key);c.NewGCMWithRandomNonce(block)}\n", map[string]string{"aes-block": "", "gcm-block": "GCM"}, false},
		{"short-tag", "package p\nimport \"crypto/cipher\"\nfunc f(){cipher.NewGCMWithTagSize(block,8)}\n", map[string]string{"gcm-block": "GCM"}, true},
		{"lookalike", "package p\nimport aes \"example.invalid/aes\"\nfunc f(){aes.NewCipher(key)}\n", map[string]string{}, false},
		{"shadow", "package p\nimport \"crypto/cipher\"\nfunc f(cipher Other){cipher.NewGCM(block)}\n", map[string]string{}, false},
		{"malformed-fallback", "aes.NewCipher(key)", map[string]string{"aes-block": ""}, false},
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
			r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "aes-fixture", Name: "Fixture", Type: "repository"}})
			if err != nil || len(r.Errors) != 0 || len(r.Findings) != len(tc.want) || r.Status != model.Gray {
				t.Fatalf("unexpected conservative result: findings=%d status=%s error=%v", len(r.Findings), r.Status, err)
			}
			for _, f := range r.Findings {
				mode, ok := tc.want[f.RuleID]
				if !ok || f.Status != model.Gray || f.Parameters == nil || f.Parameters.CipherMode != mode || f.Parameters.KeySizeBits != 0 || f.Classical == nil {
					t.Fatal("invented algorithm/mode/key-size or missing assessment")
				}
				if tc.shortTag {
					if f.Classical.Status != model.Red || f.Parameters.AuthenticationTagBits != 64 || len(f.Standards) != 1 || f.Standards[0].Status != model.ComplianceDisallowed {
						t.Fatal("short GCM tag disappeared")
					}
				} else if f.Classical.Status != model.Gray {
					t.Fatal("unresolved construction became classically accepted")
				}
				if len(f.Standards) != 1 || (!tc.shortTag && f.Standards[0].Status != model.ComplianceReviewRequired) {
					t.Fatal("unresolved construction gained standards approval")
				}
			}
		})
	}
}
