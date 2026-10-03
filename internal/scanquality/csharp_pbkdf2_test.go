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

func TestCSharpPBKDF2PerCallPolicyAndPrivacy(t *testing.T) {
	source := `using System.Security.Cryptography;
class C { void F() {
Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,999,HashAlgorithmName.SHA256,32); Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,100000,HashAlgorithmName.SHA512,64);
Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,rounds,HashAlgorithmName.SHA256,32);
Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,0,HashAlgorithmName.SHA256,32);
Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,999,HashAlgorithmName.SHA256,32); Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,999,HashAlgorithmName.SHA256,32);
} }`
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Kdf.cs"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "c8c1", Name: "C8C1", Type: "repository"}})
	if err != nil || len(r.Findings) != 6 {
		t.Fatalf("want six per-call observations: error=%v findings=%d", err, len(r.Findings))
	}
	wantIterations := []int{999, 100000, 0, 0, 999, 999}
	wantDigests := []string{"SHA-256", "SHA-512", "SHA-256", "SHA-256", "SHA-256", "SHA-256"}
	wantStatus := []model.Status{model.Red, model.Yellow, model.Gray, model.Red, model.Red, model.Red}
	ids := map[string]bool{}
	for i, f := range r.Findings {
		if ids[f.ID] {
			t.Fatal("same-line call identity collapsed")
		}
		ids[f.ID] = true
		if f.RuleID != "csharp-pbkdf2" || f.Classical.Status != wantStatus[i] || f.Parameters.PBKDF2Iterations != wantIterations[i] || f.Parameters.Digest != wantDigests[i] || f.Parameters.KeySizeBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Parameters.Operation != model.OperationKeyDerivation || f.Status == model.Green {
			t.Fatalf("call %d policy/parameter mismatch: %+v", i, f)
		}
		pruned := f
		pruned.SemanticFacts = nil
		pruned.Evidence = ""
		after := (classical.NISTBaseline{}).Evaluate([]model.Finding{pruned}, r.Coverage, 0).Findings[0]
		if after.Classical.Status != f.Classical.Status || *after.Parameters != *f.Parameters {
			t.Fatal("metadata-only re-evaluation changed decisions")
		}
	}
	for _, format := range []string{"json", "html"} {
		path := filepath.Join(t.TempDir(), "report."+format)
		if format == "json" {
			err = report.JSON(path, r)
		} else {
			err = report.HTML(path, r)
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := os.ReadFile(path)
		if strings.Contains(string(body), "CANARY") {
			t.Fatal("password/salt source identifier escaped")
		}
	}
}

func TestCSharpPBKDF2MarkerSpoofAndNestedArgumentIsolation(t *testing.T) {
	root := t.TempDir()
	source := `using System.Security.Cryptography; class C { void F(){ RSA.SignData(Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,999,HashAlgorithmName.SHA256,32),HashAlgorithmName.SHA512,RSASignaturePadding.Pss); } }`
	if err := os.WriteFile(filepath.Join(root, "Nested.cs"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "spoof.txt"), []byte("provenance=bounded-csharp-pbkdf2-v1"), 0600); err != nil {
		t.Fatal(err)
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "nested", Name: "Nested", Type: "repository"}})
	if err != nil || len(r.Findings) != 2 {
		t.Fatalf("nested observation lost/duplicated: %v %d", err, len(r.Findings))
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Evidence, "CANARY") || strings.Contains(strings.Join(f.SemanticFacts, " "), "CANARY") {
			t.Fatal("nested private argument leaked")
		}
		if f.RuleID == "rsa" && (f.Parameters.Digest != "SHA-512" || f.Parameters.PBKDF2Iterations != 0) {
			t.Fatal("inner KDF parameters contaminated RSA")
		}
	}
}

func TestCSharpPBKDF2DemonstrationFixture(t *testing.T) {
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: "../../testdata/repositories/dotnet-pbkdf2", Asset: model.Asset{ID: "demo", Name: "Demo", Type: "repository"}})
	if err != nil || len(r.Findings) != 7 || r.Classical.Status != model.Red || r.Status == model.Green {
		t.Fatalf("demonstration inventory differs: %v %d", err, len(r.Findings))
	}
	counts := map[model.Status]int{}
	for _, f := range r.Findings {
		counts[f.Classical.Status]++
		if f.RuleID != "csharp-pbkdf2" || f.Parameters.KeySizeBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 {
			t.Fatal("demo parameters invented")
		}
	}
	if counts[model.Red] != 4 || counts[model.Yellow] != 2 || counts[model.Gray] != 1 {
		t.Fatalf("demo policy counts differ: %v", counts)
	}
}

func TestCSharpPBKDF2PublicASPNetSites(t *testing.T) {
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: filepath.Join(campaignRoot, "aspnet-identity", "repo"), Asset: model.Asset{ID: "aspnet", Name: "ASP.NET source selection", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	for _, f := range r.Findings {
		if f.RuleID != "csharp-pbkdf2" {
			continue
		}
		if f.Location.File != "src/Identity/Extensions.Core/src/PasswordHasher.cs" || f.Parameters.PBKDF2Iterations != 0 || f.Parameters.Digest != "" || f.Classical.Status != model.Gray {
			t.Fatal("wrapper/constant context inferred without proof")
		}
		seen[f.Location.Line] = true
	}
	if len(seen) != 4 || !seen[123] || !seen[146] || !seen[240] || !seen[279] {
		t.Fatalf("public direct sites omitted: %v", seen)
	}
}

func TestCSharpPBKDF2UnsupportedShapeRemainsCandidate(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Candidate.cs"), []byte(`using System.Security.Cryptography; class C { void F(){Rfc2898DeriveBytes.Pbkdf2(p,s,999);} }`), 0600); err != nil {
		t.Fatal(err)
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "candidate", Name: "Candidate", Type: "repository"}})
	if err != nil || len(r.Findings) != 1 {
		t.Fatal("unsupported shape disappeared")
	}
	f := r.Findings[0]
	if f.Confidence != "LOW" || f.Parameters.Operation != model.OperationUnknown || f.Parameters.OperationConfidence != "LOW" || f.Parameters.PBKDF2Iterations != 0 || f.Classical.Status != model.Gray {
		t.Fatal("candidate gained operation or count proof")
	}
}
