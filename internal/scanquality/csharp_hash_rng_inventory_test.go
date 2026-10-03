package scanquality

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestCSharpHashRNGPolicyMetadataAndReports(t *testing.T) {
	source := `using System.Security.Cryptography;
class C {
 object Weak() { return SHA1.Create(); }
 object Modern() { return SHA256.Create(); }
 void R(byte[] buffer) {
  using(var rng=RandomNumberGenerator.Create()) {
   rng.GetBytes(BUFFER_CANARY);
  }
  RandomNumberGenerator.Fill(new byte[512]);
 }
}`
	root := t.TempDir()
	if os.WriteFile(filepath.Join(root, "Inventory.cs"), []byte(source), 0600) != nil {
		t.Fatal("fixture failed")
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "c8b", Name: "c8b", Type: "repository"}})
	if err != nil || len(r.Findings) != 5 || r.Classical.Status != model.Red || r.Status == model.Green {
		t.Fatal("inventory/policy differs")
	}
	for _, f := range r.Findings {
		if f.Parameters == nil || f.Parameters.KeySizeBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Parameters.AuthenticationTagBits != 0 {
			t.Fatal("buffer length became strength")
		}
		if f.Use == "factory-observation" && (f.Parameters.Operation != model.OperationUnknown || f.Parameters.OperationConfidence != "LOW") {
			t.Fatal("construction became execution")
		}
	}
	// Metadata-only workers remove raw facts; safe declared selectors and Use
	// must retain the same policy result rather than silently upgrading SHA-1.
	pruned := append([]model.Finding(nil), r.Findings...)
	for i := range pruned {
		pruned[i].SemanticFacts = nil
		pruned[i].Evidence = ""
	}
	result := (classical.NISTBaseline{}).Evaluate(pruned, r.Coverage, 0)
	for i := range r.Findings {
		before, after := r.Findings[i], result.Findings[i]
		if before.Classical.Status != after.Classical.Status || before.Parameters.Digest != after.Parameters.Digest || before.Parameters.Operation != after.Parameters.Operation {
			t.Fatal("metadata pruning changed policy/selector/role")
		}
	}
	for _, format := range []string{"json", "html"} {
		p := filepath.Join(t.TempDir(), "report."+format)
		var err error
		if format == "json" {
			err = report.JSON(p, r)
		} else {
			err = report.HTML(p, r)
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := os.ReadFile(p)
		if strings.Contains(string(body), "BUFFER_CANARY") {
			t.Fatal("buffer identifier in report")
		}
	}
}
func TestCSharpCoLocatedHashWeaknessSurvivesPruning(t *testing.T) {
	root := t.TempDir()
	source := `using System.Security.Cryptography; class C { void F() { var a=MD5.Create();var b=SHA256.Create(); } }`
	if os.WriteFile(filepath.Join(root, "Mixed.cs"), []byte(source), 0600) != nil {
		t.Fatal("write failed")
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "mixed", Name: "mixed", Type: "repository"}})
	if err != nil || len(r.Findings) != 1 || r.Findings[0].Classical.Status != model.Red || r.Findings[0].Parameters.Digest != "" {
		t.Fatal("coherent mixed parameters or weak failure lost")
	}
	f := r.Findings[0]
	f.SemanticFacts = nil
	f.Evidence = ""
	result := (classical.NISTBaseline{}).Evaluate([]model.Finding{f}, r.Coverage, 0)
	if result.Findings[0].Classical.Status != model.Red || result.Findings[0].Parameters.Digest != "" {
		t.Fatal("pruning erased known weak selection")
	}
}

func TestCSharpNestedRNGArgumentsStayOutOfOtherRules(t *testing.T) {
	root := t.TempDir()
	source := `using System.Security.Cryptography; class C { void F() { RSA.SignData(RandomNumberGenerator.GetBytes(NESTED_BUFFER_CANARY),HashAlgorithmName.SHA256,RSASignaturePadding.Pss); } }`
	if os.WriteFile(filepath.Join(root, "Nested.cs"), []byte(source), 0600) != nil {
		t.Fatal("write failed")
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "nested", Name: "nested", Type: "repository"}})
	if err != nil || len(r.Findings) != 2 {
		t.Fatal("independent RSA/RNG observation lost")
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Evidence, "CANARY") || strings.Contains(strings.Join(f.SemanticFacts, " "), "CANARY") {
			t.Fatal("nested buffer argument entered unrelated rule")
		}
	}
}
