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

func TestCSharpStaticMACAndSHA3PolicyMetadata(t *testing.T) {
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: "../../testdata/repositories/dotnet-static", Asset: model.Asset{ID: "c8c3", Name: "Static crypto", Type: "repository"}})
	if err != nil || len(r.Findings) != 13 {
		t.Fatalf("static inventory differs: %v %d", err, len(r.Findings))
	}
	ids := map[string]bool{}
	counts := map[model.Status]int{}
	for _, f := range r.Findings {
		if ids[f.ID] {
			t.Fatal("same-line calls merged")
		}
		ids[f.ID] = true
		counts[f.Classical.Status]++
		if f.Parameters == nil || f.Parameters.KeySizeBits != 0 || f.Parameters.AuthenticationTagBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Status == model.Green {
			t.Fatal("API/buffer length became assurance")
		}
		if f.Use == "unresolved-operation-observation" && (f.Parameters.Operation != model.OperationUnknown || f.Confidence != "LOW") {
			t.Fatal("candidate became operation")
		}
		if f.RuleID == "csharp-hash-factory" && f.Parameters.Operation != model.OperationUnknown {
			t.Fatal("SHA-3 factory became hashing")
		}
		pruned := f
		pruned.SemanticFacts = nil
		pruned.Evidence = ""
		after := (classical.NISTBaseline{}).Evaluate([]model.Finding{pruned}, r.Coverage, 0).Findings[0]
		if after.Classical.Status != f.Classical.Status || *after.Parameters != *f.Parameters {
			t.Fatal("pruning lost digest/role/verdict")
		}
	}
	if counts[model.Red] != 3 || counts[model.Yellow] != 1 || counts[model.Gray] != 9 {
		t.Fatalf("policy counts differ: %v", counts)
	}
}

func TestCSharpStaticPrivateArgumentsAndNestedIsolation(t *testing.T) {
	root := t.TempDir()
	source := `using System.Security.Cryptography; class C { void F(){HMACSHA3_256.HashData(KEY_CANARY,DATA_CANARY);HMACSHA256.TryHashData(KEY_CANARY,DATA_CANARY,DESTINATION_CANARY,out written);RSA.SignData(SHA3_512.HashData(NESTED_DATA_CANARY),HashAlgorithmName.SHA256,RSASignaturePadding.Pss);} }`
	if err := os.WriteFile(filepath.Join(root, "Private.cs"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "privacy", Name: "Privacy", Type: "repository"}})
	if err != nil || len(r.Findings) != 4 {
		t.Fatalf("nested static inventory differs: %v %d", err, len(r.Findings))
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Evidence, "CANARY") || strings.Contains(strings.Join(f.SemanticFacts, " "), "CANARY") {
			t.Fatal("private argument retained")
		}
		if f.RuleID == "rsa" && f.Parameters.Digest != "SHA-256" {
			t.Fatal("inner SHA-3 contaminated RSA digest")
		}
	}
	for _, format := range []string{"json", "html"} {
		p := filepath.Join(t.TempDir(), "report."+format)
		if format == "json" {
			err = report.JSON(p, r)
		} else {
			err = report.HTML(p, r)
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := os.ReadFile(p)
		if strings.Contains(string(body), "CANARY") {
			t.Fatal("private argument in report")
		}
	}
}
