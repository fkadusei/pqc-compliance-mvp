package scanquality

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

// Desired source selectors/roles are authored from this original fixture,
// independently of a scan or generated checkpoint. Repeated calls remain two.
func TestJavaJCAFactorySourceOracleAndMetadata(t *testing.T) {
	want := map[int]struct {
		label, digest string
		status        model.Status
		count         int
	}{
		9:  {"SHA-1 (hash factory)", "SHA-1", model.Red, 1},
		10: {"MD5 (hash factory)", "MD5", model.Red, 1},
		11: {"SHA-256 (hash factory)", "SHA-256", model.Gray, 1},
		12: {"Unresolved hash factory", "", model.Gray, 1},
		13: {"SHA-384 (hash factory)", "SHA-384", model.Gray, 1},
		14: {"SHA-1 (hash factory)", "SHA-1", model.Red, 1},
		15: {"PBKDF2WithHmacSHA1 (secret-key factory)", "SHA-1", model.Yellow, 1},
		16: {"PBKDF2WithHmacSHA256 (secret-key factory)", "SHA-256", model.Gray, 1},
		17: {"Unresolved secret-key factory", "", model.Gray, 1},
		18: {"DES (secret-key factory)", "", model.Red, 1},
		19: {"DESede (secret-key factory)", "", model.Red, 1},
		20: {"PBEWithMD5AndDES (secret-key factory)", "MD5", model.Red, 1},
		21: {"SHA-256 (hash factory)", "SHA-256", model.Gray, 2},
		22: {"PBEWithSHA1AndDESede (secret-key factory)", "SHA-1", model.Red, 1},
		23: {"AES (secret-key factory)", "", model.Gray, 1},
		24: {"ARCFOUR (secret-key factory)", "", model.Red, 1},
		25: {"PBEWithHmacSHA256AndAES_128 (secret-key factory)", "SHA-256", model.Gray, 1},
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: "../../testdata/repositories/java-jca-factories", Asset: model.Asset{ID: "java-jca", Name: "Java source factory requests", Type: "repository"}})
	if err != nil || len(r.Findings) != 18 {
		t.Fatalf("eighteen source factories: error=%v count=%d", err, len(r.Findings))
	}
	seen, ids := map[int]int{}, map[string]bool{}
	for _, f := range r.Findings {
		w, ok := want[f.Location.Line]
		if !ok || f.Algorithm != w.label || f.Use != "factory-observation" || f.Classical.Status != w.status || f.Status == model.Green || ids[f.ID] || !strings.HasSuffix(f.Detector, "-v5") || f.Parameters == nil || *f.Parameters != (model.CryptographicParameters{Digest: w.digest, Operation: model.OperationUnknown, OperationConfidence: "LOW"}) {
			t.Fatalf("factory expectation failed at line %d", f.Location.Line)
		}
		seen[f.Location.Line]++
		ids[f.ID] = true
		pruned := f
		pruned.Evidence = ""
		pruned.SemanticFacts = nil
		after := (classical.NISTBaseline{}).Evaluate([]model.Finding{pruned}, r.Coverage, 0).Findings[0]
		if *after.Parameters != *f.Parameters || after.Classical.Status != w.status {
			t.Fatal("pruning changed factory role/selector/verdict")
		}
	}
	for line, w := range want {
		if seen[line] != w.count {
			t.Fatalf("source occurrence lost at %d", line)
		}
	}
	encoded, _ := json.Marshal(r)
	if report.ValidateJSON(encoded) != nil || r.Status == model.Green || r.Classical.Status != model.Red || r.Assessment == nil || r.Assessment.Status != model.Red {
		t.Fatal("schema/posture drift")
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if report.HTML(path, r) != nil {
		t.Fatal("report rendering")
	}
	body, _ := os.ReadFile(path)
	if !strings.Contains(string(body), "SHA-1 (hash factory)") || !strings.Contains(string(body), "PBKDF2WithHmacSHA1 (secret-key factory)") {
		t.Fatal("qualified factory labels missing")
	}
}

func TestJavaJCAFactoryCampaignAnchors(t *testing.T) {
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: filepath.Join(campaignRoot, "spring-crypto", "repo"), Asset: model.Asset{ID: "spring", Name: "Spring selected source", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[int]string{
		"CipherUtils.java":            {59: "java-secret-key-factory"},
		"Pbkdf2PasswordEncoder.java":  {174: "java-secret-key-factory", 228: "java-secret-key-factory"},
		"LdapShaPasswordEncoder.java": {113: "java-hash-factory"},
		"Digester.java":               {66: "java-hash-factory"},
	}
	for _, f := range r.Findings {
		name := filepath.Base(f.Location.File)
		if strings.HasSuffix(f.Detector, "-v5") {
			if rule := want[name][f.Location.Line]; rule == "" || f.RuleID != rule {
				t.Fatalf("unexpected Java v5 factory finding: %s:%d %s %s", name, f.Location.Line, f.RuleID, f.Algorithm)
			}
		} else if f.RuleID != "rsa" || name != "RsaKeyHelper.java" || f.Location.Line != 156 || !strings.HasSuffix(f.Detector, "-v4") {
			t.Fatalf("prior Java v4 observation changed or unreviewed finding appeared: %s:%d %s %s", name, f.Location.Line, f.RuleID, f.Algorithm)
		}
		if rule := want[name][f.Location.Line]; rule != "" {
			if f.RuleID != rule || f.Parameters.Operation != model.OperationUnknown || f.Parameters.KeySizeBits != 0 || f.Parameters.PBKDF2Iterations != 0 {
				t.Fatal("campaign configuration became actual-use proof")
			}
			if name == "LdapShaPasswordEncoder.java" {
				if f.Parameters.Digest != "SHA-1" || f.Classical.Status != model.Red {
					t.Fatal("SHA alias lost legacy hash failure")
				}
			} else if f.Parameters.Digest != "" || f.Classical.Status != model.Gray {
				t.Fatal("dynamic selector guessed")
			}
			delete(want[name], f.Location.Line)
		}
	}
	if len(r.Findings) != 6 {
		t.Fatalf("Spring source checkpoint has %d findings, want five v5 additions plus one conserved v4 finding", len(r.Findings))
	}
	for name, lines := range want {
		if len(lines) > 0 {
			t.Fatalf("campaign anchor absent: %s %v", name, lines)
		}
	}
}
