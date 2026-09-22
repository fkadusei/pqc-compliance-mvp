//go:build cgo

package scanquality

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
)

func TestPythonLocalWrapperLiteralBoundary(t *testing.T) {
	base := "from cryptography.hazmat.primitives.asymmetric import rsa\ndef make_key(bits):\n return rsa.generate_private_key(public_exponent=65537,key_size=bits)\n"
	for _, tc := range []struct {
		name, source string
		bits         int
	}{
		{"positional", base + "key=make_key(3072)\n", 3072},
		{"keyword", base + "key=make_key(bits=2048)\n", 2048},
		{"weak", base + "key=make_key(1024)\n", 1024},
		{"literal-docstring", strings.Replace(base, " return rsa", " \"\"\"A key_size=1024 example is documentation only.\"\"\"\n return rsa", 1) + "key=make_key(3072)\n", 3072},
		{"comment", strings.Replace(base, " return rsa", " # key_size=1024 is only a comment\n return rsa", 1) + "key=make_key(3072)\n", 3072},
		{"evaluated-string", strings.Replace(base, " return rsa", " f\"{bits}\"\n return rsa", 1) + "key=make_key(3072)\n", 0},
		{"direct-import", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as gen\ndef make_key(bits):\n return gen(public_exponent=65537,key_size=bits)\nkey=make_key(3072)\n", 3072},
		{"module-alias", strings.ReplaceAll(strings.ReplaceAll(base, "import rsa", "import rsa as r"), "rsa.generate_private_key", "r.generate_private_key") + "key=make_key(3072)\n", 3072},
		{"two-callers", base + "a=make_key(3072)\nb=make_key(1024)\n", 0},
		{"reassigned-wrapper", base + "make_key=other\nkey=make_key(3072)\n", 0},
		{"wrapper-alias", base + "factory=make_key\nkey=factory(3072)\n", 0},
		{"dynamic-expression", base + "key=make_key(1024*3)\n", 0},
		{"named-value", base + "bits=3072\nkey=make_key(bits)\n", 0},
		{"nested-caller", base + "def caller():\n return make_key(3072)\n", 0},
		{"recursive", base + "key=make_key(make_key(3072))\n", 0},
		{"recursive-body", strings.Replace(base, "key_size=bits", "key_size=make_key(bits)", 1) + "key=make_key(3072)\n", 0},
		{"no-caller", base, 0},
		{"decorated", strings.Replace(base, "def make_key", "@decorator\ndef make_key", 1) + "key=make_key(3072)\n", 0},
		{"async", strings.Replace(base, "def make_key", "async def make_key", 1) + "key=make_key(3072)\n", 0},
		{"parameter-write", strings.Replace(base, " return rsa", " bits=2048\n return rsa", 1) + "key=make_key(3072)\n", 0},
		{"module-write", base + "rsa.generate_private_key=other\nkey=make_key(3072)\n", 0},
		{"conditional-caller", base + "if condition:\n key=make_key(3072)\n", 0},
		{"before-definition", "key=make_key(3072)\n" + base, 0},
		{"splat", base + "key=make_key(*[3072])\n", 0},
		{"default-parameter", strings.Replace(base, "make_key(bits)", "make_key(bits=2048)", 1) + "key=make_key(3072)\n", 0},
		{"wrong-keyword", base + "key=make_key(size=3072)\n", 0},
		{"positional-only", strings.Replace(base, "make_key(bits)", "make_key(bits, /)", 1) + "key=make_key(bits=3072)\n", 0},
		{"keyword-only", strings.Replace(base, "make_key(bits)", "make_key(*, bits)", 1) + "key=make_key(bits=3072)\n", 0},
		{"untrusted-import", strings.Replace(base, "cryptography.hazmat.primitives.asymmetric", "other", 1) + "key=make_key(3072)\n", 0},
		{"wildcard", base + "from other import *\nkey=make_key(3072)\n", 0},
		{"dynamic-namespace", base + "globals()['make_key']=other\nkey=make_key(3072)\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "sample.py"), []byte(tc.source), 0600); err != nil {
				t.Fatal(err)
			}
			e, err := engine.NewDefault("quality-test")
			if err != nil {
				t.Fatal(err)
			}
			r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "wrapper", Name: "Fixture", Type: "repository"}})
			if err != nil || len(r.Errors) != 0 || len(r.Findings) != 1 || r.Status != model.Red {
				t.Fatalf("unexpected wrapper inventory count=%d error=%v", len(r.Findings), err)
			}
			f := r.Findings[0]
			proof := false
			for _, fact := range f.SemanticFacts {
				if fact == "parameter-provenance=single-local-wrapper-literal-v1" {
					proof = true
				}
			}
			if proof != (tc.bits > 0) {
				t.Fatal("wrapper provenance does not match supported trace")
			}
			if f.Parameters == nil || f.Parameters.KeySizeBits != tc.bits {
				t.Fatalf("wrapper size=%+v want=%d", f.Parameters, tc.bits)
			}
			want := model.Gray
			if tc.bits > 0 && tc.bits < 2048 {
				want = model.Red
			}
			if f.Classical == nil || f.Classical.Status != want {
				t.Fatal("wrapper gained unjustified assurance or hid weak size")
			}
		})
	}
}
