//go:build cgo

package scanquality

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
)

func TestPythonDirectImportParametersDoNotInventValues(t *testing.T) {
	for _, tc := range []struct {
		name, call string
		bits       int
	}{
		{"literal", "key=make(key_size=3072,public_exponent=65537)", 3072},
		{"hex-literal", "key=make(key_size=0xC00,public_exponent=65537)", 3072},
		{"unknown", "key=make(key_size=bits,public_exponent=65537)", 0},
		{"nested", "key=make(key_size=helper(key_size=1024),public_exponent=65537)", 0},
		{"string", "key=make(key_size='key_size=1024',public_exponent=65537)", 0},
		{"same-line", "other(key_size=1024);key=make(key_size=3072,public_exponent=65537)", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\n" + tc.call + "\n"
			if err := os.WriteFile(filepath.Join(root, "sample.py"), []byte(source), 0600); err != nil {
				t.Fatal(err)
			}
			e, err := engine.NewDefault("quality-test")
			if err != nil {
				t.Fatal(err)
			}
			r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "python-fixture", Name: "Fixture", Type: "repository"}})
			if err != nil || len(r.Errors) != 0 || len(r.Findings) != 1 || r.Status != model.Red {
				t.Fatal("unexpected direct alias inventory")
			}
			f := r.Findings[0]
			if f.RuleID != "rsa" || f.Parameters == nil || f.Parameters.KeySizeBits != tc.bits {
				t.Fatalf("missing or invented direct-call parameter: %+v", f.Parameters)
			}
			if tc.bits == 0 && (f.Classical == nil || f.Classical.Status != model.Gray) {
				t.Fatal("unknown size gained classical assurance")
			}
		})
	}
}

func TestPythonDirectECImportKeepsUnknownCurve(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "sample.py"), []byte("from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key as make\nkey=make(curve)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "ec-fixture", Name: "Fixture", Type: "repository"}})
	if err != nil || len(r.Errors) != 0 || len(r.Findings) != 1 || r.Status != model.Red {
		t.Fatal("EC alias inventory failed")
	}
	f := r.Findings[0]
	if f.RuleID != "ecc" || f.Classical == nil || f.Classical.Status != model.Gray || (f.Parameters != nil && f.Parameters.Curve != "") {
		t.Fatal("unknown EC curve gained assurance")
	}
}
