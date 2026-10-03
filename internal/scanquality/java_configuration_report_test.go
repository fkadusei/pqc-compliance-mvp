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

func TestJavaConfiguredFactoryPolicyAndReport(t *testing.T) {
	cases := []struct {
		algorithm, label string
		status           model.Status
	}{
		{"AES", "AES (key factory)", model.Gray},
		{"HmacSHA512", "HMAC-SHA-512 (key factory)", model.Gray},
		{"DES", "DES (key factory)", model.Red},
		{"DESede", "TDEA (key factory)", model.Red},
		{"HmacMD5", "HMAC-MD5 (key factory)", model.Red},
		{"HmacSHA1", "HMAC-SHA-1 (key factory)", model.Yellow},
	}
	for _, tc := range cases {
		t.Run(tc.algorithm, func(t *testing.T) {
			root := t.TempDir()
			canary := "PQC_JAVA_CONFIG_SECRET_CANARY_083d9"
			source := `import javax.crypto.KeyGenerator;
class S {
static final String ALG="` + tc.algorithm + `";
private static String select(){return ALG;}
Object f(){ String ignored="` + canary + `"; KeyGenerator key=KeyGenerator.getInstance(select()); key.init(256); return key.generateKey(); }
}`
			if err := os.WriteFile(filepath.Join(root, "S.java"), []byte(source), 0600); err != nil {
				t.Fatal(err)
			}
			e, err := engine.NewDefault("0.100.0")
			if err != nil {
				t.Fatal(err)
			}
			r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "java-config", Name: "Java config", Type: "repository"}})
			if err != nil || len(r.Findings) != 1 {
				t.Fatalf("scan: %v", err)
			}
			f := r.Findings[0]
			if f.Algorithm != tc.label || f.RuleID != "java-key-generator-factory" || f.Parameters.KeySizeBits != 256 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Parameters.Operation != model.OperationUnknown || f.Classical.Status != tc.status || r.Status == model.Green {
				t.Fatalf("configuration became key/strength proof: %+v", f)
			}
			out := t.TempDir()
			jp, hp := filepath.Join(out, "report.json"), filepath.Join(out, "report.html")
			if err := report.JSON(jp, r); err != nil {
				t.Fatal(err)
			}
			if err := report.HTML(hp, r); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{jp, hp} {
				body, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(body), canary) || strings.Contains(string(body), "select()") || strings.Contains(string(body), "static final") {
					t.Fatal("raw source/private argument escaped")
				}
				if path == hp && !strings.Contains(string(body), "Requested key size (configuration only): 256 bits") {
					t.Fatal("requested-size qualifier missing from HTML")
				}
			}
		})
	}
}

func TestCoLocatedJavaFactoriesPreserveFailuresWithoutParameterMixing(t *testing.T) {
	for _, body := range []string{`javax.crypto.KeyGenerator.getInstance("DES"); javax.crypto.KeyGenerator.getInstance("AES");`, `javax.crypto.Mac.getInstance("HmacMD5"); javax.crypto.Mac.getInstance("HmacSHA512");`} {
		root := t.TempDir()
		source := "class S {void f(){" + body + "}}"
		if err := os.WriteFile(filepath.Join(root, "S.java"), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		e, err := engine.NewDefault("0.100.0")
		if err != nil {
			t.Fatal(err)
		}
		r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "colocated", Name: "Co-located", Type: "repository"}})
		if err != nil || len(r.Findings) != 1 || r.Classical.Status != model.Red {
			t.Fatal("co-located good configuration hid a known failure")
		}
		f := r.Findings[0]
		if f.Parameters.KeySizeBits != 0 || f.Parameters.Digest != "" || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Parameters.Operation != model.OperationUnknown {
			t.Fatal("co-located factory parameters were mixed")
		}
	}
}
