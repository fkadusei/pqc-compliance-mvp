package scanquality

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestWebCryptoSourceOracle(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "repositories", "webcrypto-source")
	want := map[string]map[int][]string{
		"operations.js": {
			2:  {"key-generation-request|HMAC (WebCrypto SHA-256 source request)|SHA-256"},
			3:  {"key-import-request|HMAC (WebCrypto SHA-1 source request)|SHA-1"},
			4:  {"message-authentication-source|HMAC (WebCrypto source request)|"},
			5:  {"verification-source|HMAC (WebCrypto source request)|"},
			6:  {"key-generation-request|RSA-OAEP (WebCrypto SHA-256 source request)|SHA-256"},
			7:  {"encryption-source|RSA-OAEP (WebCrypto source request)|"},
			8:  {"decryption-source|RSA-OAEP (WebCrypto source request)|"},
			9:  {"encryption-source|Unresolved WebCrypto source call|"},
			10: {"key-import-request|RSA-OAEP (WebCrypto SHA-256 source request)|SHA-256"},
			11: {"message-authentication-source|HMAC (WebCrypto source request)|", "message-authentication-source|HMAC (WebCrypto source request)|"},
		},
		"typed.ts": {
			2: {"encryption-source|RSA-OAEP (WebCrypto source request)|"},
			4: {"message-authentication-source|HMAC (WebCrypto source request)|"},
		},
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "webcrypto-fixture", Name: "WebCrypto fixture", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]map[int][]string{}
	ids := map[string]bool{}
	for _, f := range r.Findings {
		if f.RuleID != "javascript-webcrypto-source" || f.Parameters == nil || f.Parameters.KeySizeBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Status == model.Green || ids[f.ID] {
			t.Fatalf("unexpected or strength-claiming finding: %+v", f)
		}
		ids[f.ID] = true
		name := filepath.Base(f.Location.File)
		if seen[name] == nil {
			seen[name] = map[int][]string{}
		}
		seen[name][f.Location.Line] = append(seen[name][f.Location.Line], f.Use+"|"+f.Algorithm+"|"+f.Parameters.Digest)
		if strings.HasPrefix(f.Algorithm, "RSA-OAEP (WebCrypto") && !f.QuantumRisk {
			t.Fatal("RSA-OAEP request lost quantum-risk flag")
		}
		if name == "operations.js" && f.Location.Line == 3 && (f.Classical == nil || f.Classical.Status != model.Yellow) {
			t.Fatal("declared SHA-1 HMAC did not retain review status")
		}
		pruned := f
		pruned.SemanticFacts, pruned.Evidence = nil, ""
		got := (classical.NISTBaseline{}).Evaluate([]model.Finding{pruned}, r.Coverage, 0).Findings[0]
		if !reflect.DeepEqual(got.Parameters, f.Parameters) || !reflect.DeepEqual(got.Classical, f.Classical) {
			t.Fatalf("metadata-only WebCrypto interpretation drift at %s:%d", name, f.Location.Line)
		}
	}
	if len(r.Findings) != 13 || r.Status == model.Green || r.Coverage.FilesFailed != 0 || len(r.Errors) != 0 {
		t.Fatalf("fixture findings=%d status=%s coverage=%+v errors=%+v", len(r.Findings), r.Status, r.Coverage, r.Errors)
	}
	for name, lines := range want {
		for line, requested := range lines {
			got := seen[name][line]
			if len(got) != len(requested) {
				t.Fatalf("%s:%d findings=%v want=%v", name, line, got, requested)
			}
			for i := range requested {
				if got[i] != requested[i] {
					t.Fatalf("%s:%d finding=%s want=%s", name, line, got[i], requested[i])
				}
			}
		}
	}
	if len(seen["negative.js"]) != 0 {
		t.Fatal("negative lookalike source produced a finding")
	}
	b, err := json.Marshal(r)
	if err != nil || report.ValidateJSON(b) != nil {
		t.Fatal("WebCrypto JSON contract")
	}
	if err := report.HTML(filepath.Join(t.TempDir(), "report.html"), r); err != nil {
		t.Fatal(err)
	}
}

func TestWebCryptoArgumentsRemainOpaqueInReports(t *testing.T) {
	root := t.TempDir()
	canary := "WEBCRYPTO_KEY_DATA_CANARY_2eb54"
	source := "crypto.subtle.sign('HMAC',KEY_" + canary + ",DATA_" + canary + ");\n" +
		"crypto.subtle.importKey('raw',KEY_" + canary + ",{name:'HMAC',hash:'SHA-256'},false,['sign']);\n"
	if err := os.WriteFile(filepath.Join(root, "opaque.js"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "opaque", Name: "Opaque", Type: "repository"}})
	if err != nil || len(r.Findings) != 2 {
		t.Fatalf("opaque scan err=%v findings=%d", err, len(r.Findings))
	}
	out := t.TempDir()
	for _, name := range []string{"report.json", "report.html"} {
		path := filepath.Join(out, name)
		if name == "report.json" {
			err = report.JSON(path, r)
		} else {
			err = report.HTML(path, r)
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(b), canary) {
			t.Fatalf("private argument entered %s", name)
		}
	}
}
