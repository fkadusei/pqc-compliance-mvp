package scanquality

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestJavaFactoryReportIsolationAndSafety(t *testing.T) {
	root := t.TempDir()
	canary := "PQC_JAVA_FACTORY_SECRET_CANARY_03e91"
	source := "import javax.crypto.Mac;\nimport javax.crypto.KeyGenerator;\nclass S { Object f() {\n" +
		`Mac.getInstance("` + canary + `"); KeyGenerator.getInstance("` + canary + `"); java.security.MessageDigest.getInstance("MD5"); java.security.MessageDigest.getInstance("` + canary + `"); javax.crypto.SecretKeyFactory.getInstance("` + canary + `");` + "\n" +
		`Mac.getInstance("HmacSHA256");` + "\n" +
		"return null; } }"
	if err := os.WriteFile(filepath.Join(root, "S.java"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	// A marker-looking string in another language cannot mint a Java finding.
	if err := os.WriteFile(filepath.Join(root, "fake.conf"), []byte("Mac.getInstance(<unresolved>); factory-observation"), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "java-factory", Name: "Java factory", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.RuleID]++
		if strings.HasPrefix(f.RuleID, "java-") {
			want := model.CryptographicParameters{Operation: model.OperationUnknown, OperationConfidence: "LOW"}
			wantClassical := model.Gray
			if f.RuleID == "java-hash-factory" && f.Algorithm == "MD5 (hash factory)" {
				want.Digest = "MD5"
				wantClassical = model.Red
			}
			if f.RuleID == "java-hash-factory" && f.Algorithm == "Unresolved hash factory" {
				counts["unresolved-hash-factory"]++
			}
			if f.RuleID == "java-secret-key-factory" && f.Algorithm == "Unresolved secret-key factory" {
				counts["unresolved-secret-key-factory"]++
			}
			if f.Status != model.Gray || f.Classical.Status != wantClassical || f.Classical.Operation != model.OperationUnknown || f.Parameters == nil || *f.Parameters != want || f.Location.Line != 4 || f.Location.File != "S.java" {
				t.Fatalf("same-line factory contamination: %+v", f)
			}
		}
	}
	if counts["java-mac-factory"] != 1 || counts["java-key-generator-factory"] != 1 || counts["java-hash-factory"] != 2 || counts["java-secret-key-factory"] != 1 || counts["unresolved-hash-factory"] != 1 || counts["unresolved-secret-key-factory"] != 1 || counts["hmac"] != 1 || counts["md5"] != 0 || len(r.Findings) != 6 || r.Status == model.Green || r.Classical.Status != model.Red || r.Assessment == nil || r.Assessment.Status != model.Red {
		t.Fatalf("wrong inventory/policy counts: %v", counts)
	}
	out := t.TempDir()
	jsonPath, htmlPath := filepath.Join(out, "report.json"), filepath.Join(out, "report.html")
	if err := report.JSON(jsonPath, r); err != nil {
		t.Fatal(err)
	}
	if err := report.HTML(htmlPath, r); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{jsonPath, htmlPath} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), canary) {
			t.Fatal("factory argument leaked to report")
		}
		if strings.HasSuffix(file, ".json") && report.ValidateJSON(body) != nil {
			t.Fatal("invalid report schema")
		}
	}
}

func TestJavaFactoryUnsafeSyntaxFailsCoverage(t *testing.T) {
	for _, source := range []string{
		`class S { Object f() { return javax.crypto.Mac.getInstance(secret);`,
		`class S { String s="\u004d"; Object f() { return javax.crypto.Mac.getInstance(secret); } }`,
		"class S { void f() {" + strings.Repeat("log();", 1025) + "javax.crypto.Mac.getInstance(x); } }",
	} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "S.java"), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		e, err := engine.NewDefault("0.100.0")
		if err != nil {
			t.Fatal(err)
		}
		r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "java-unsafe", Name: "Java unsafe", Type: "repository"}})
		if err != nil || len(r.Findings) != 0 || r.Coverage.FilesFailed != 1 || r.Coverage.Complete() || len(r.Errors) == 0 || r.Status == model.Green {
			t.Fatalf("unsafe syntax did not close collection: %v", err)
		}
	}
}
