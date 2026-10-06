package scanquality

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestPythonQuotedMigrationTextCannotBecomeRSAEvidence(t *testing.T) {
	const canary = "PQC_PY_QUOTED_CANARY_7d41b690"
	root := t.TempDir()
	source := "from cryptography.hazmat.primitives.asymmetric import rsa\n" +
		"migration = \"rsa.generate_private_key(key_size=1024) " + canary + "\"\n" +
		"log(\"rsa.generate_private_key(key_size=1024) " + canary + "\")\n" +
		"key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("python-inert-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root,
		Asset: model.Asset{ID: "python-inert", Name: "Python inert string", Type: "repository"}})
	if err != nil || len(r.Errors) != 0 || !r.Coverage.Complete() || len(r.Findings) != 1 {
		t.Fatalf("unexpected Python scan outcome: err=%v errors=%d coverage=%+v findings=%d", err, len(r.Errors), r.Coverage, len(r.Findings))
	}
	f := r.Findings[0]
	if f.RuleID != "rsa" || f.Location.Line != 4 || f.Parameters == nil || f.Parameters.KeySizeBits != 2048 ||
		strings.Contains(strings.Join(f.SemanticFacts, " ")+f.Evidence, canary) || strings.Contains(strings.Join(f.SemanticFacts, " ")+f.Evidence, "1024") {
		t.Fatalf("inert string became evidence or real call lost: rule=%s line=%d parameters=%+v", f.RuleID, f.Location.Line, f.Parameters)
	}
	for _, name := range []string{"report.json", "report.html"} {
		path := filepath.Join(t.TempDir(), name)
		if name == "report.json" {
			err = report.JSON(path, r)
		} else {
			err = report.HTML(path, r)
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(path)
		if err != nil || bytes.Contains(body, []byte(canary)) || bytes.Contains(body, []byte("key_size=1024")) {
			t.Fatal("inert Python source leaked into report")
		}
	}
}

func TestPythonFStringCallAndMalformedStringCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, source string
	}{
		{"interpolated-call", "from cryptography.hazmat.primitives.asymmetric import rsa\nlabel = f\"{rsa.generate_private_key(public_exponent=65537, key_size=3072)}\"\n"},
		{"unterminated-quote", "note = \"rsa.generate_private_key(key_size=1024) PQC_PY_MALFORMED_CANARY\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "app.py"), []byte(tc.source), 0600); err != nil {
				t.Fatal(err)
			}
			e, err := engine.NewDefault("python-inert-test")
			if err != nil {
				t.Fatal(err)
			}
			r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root,
				Asset: model.Asset{ID: tc.name, Name: tc.name, Type: "repository"}})
			if err != nil || r.Status == model.Green {
				t.Fatalf("source ambiguity became GREEN or scan failed unexpectedly: err=%v status=%s", err, r.Status)
			}
			if tc.name == "interpolated-call" && parserBuildMode == "cgo-native" {
				if !r.Coverage.Complete() || len(r.Findings) != 1 || r.Findings[0].RuleID != "rsa" || r.Findings[0].Location.Line != 2 {
					t.Fatalf("native f-string expression call lost: coverage=%+v findings=%+v", r.Coverage, r.Findings)
				}
			} else if r.Coverage.Complete() || r.Coverage.FilesFailed != 1 || len(r.Findings) != 0 || len(r.Errors) != 1 || strings.Contains(r.Errors[0].Message, "PQC_PY_MALFORMED_CANARY") {
				t.Fatalf("unverifiable source became complete or leaked detail: coverage=%+v findings=%d errors=%d", r.Coverage, len(r.Findings), len(r.Errors))
			}
		})
	}
}
