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

func TestCSharpConstructionConfigurationAndOperationsStaySeparate(t *testing.T) {
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: "../../testdata/repositories/dotnet-construction", Asset: model.Asset{ID: "c8c2", Name: "Construction", Type: "repository"}})
	if err != nil || len(r.Findings) != 12 {
		t.Fatalf("construction sites differ: %v %d", err, len(r.Findings))
	}
	counts := map[string]int{}
	ids := map[string]bool{}
	for _, f := range r.Findings {
		if ids[f.ID] {
			t.Fatal("per-call identity collision")
		}
		ids[f.ID] = true
		counts[f.Use]++
		if f.Use == "factory-observation" || f.Use == "invalid-factory-observation" {
			if f.Parameters.Operation != model.OperationUnknown || f.Parameters.OperationConfidence != "LOW" || f.Parameters.EstimatedSecurityStrengthBits != 0 {
				t.Fatal("constructor became operation/strength proof")
			}
		}
		if f.Use == "key-generation-request" && (f.Parameters.Operation != model.OperationKeyGeneration || f.Parameters.EstimatedSecurityStrengthBits != 0) {
			t.Fatal("generation request became measured strength")
		}
		if f.Location.Line == 15 && f.Use != "key-generation-request" {
			if f.Parameters.Operation != model.OperationSigning || f.Parameters.Digest != "SHA-512" || f.Parameters.KeySizeBits != 0 {
				t.Fatal("factory request contaminated signing")
			}
		}
		pruned := f
		pruned.SemanticFacts = nil
		pruned.Evidence = ""
		after := (classical.NISTBaseline{}).Evaluate([]model.Finding{pruned}, r.Coverage, 0).Findings[0]
		if after.Classical.Status != f.Classical.Status || *after.Parameters != *f.Parameters {
			t.Fatalf("metadata-only interpretation changed: %s %d", f.RuleID, f.Location.Line)
		}
	}
	if counts["key-generation-request"] != 3 || counts["factory-observation"] != 7 || counts["invalid-factory-observation"] != 1 {
		t.Fatalf("role counts differ: %v", counts)
	}
}

func TestCSharpConstructionPrivateArgumentsAndUnknownOwnership(t *testing.T) {
	root := t.TempDir()
	source := `using System.Security.Cryptography; class C { void F(){new AesGcm(KEY_CANARY,16);new Rfc2898DeriveBytes(PASSWORD_CANARY,SALT_CANARY,999,HashAlgorithmName.SHA256);RSA.SignData(new Rfc2898DeriveBytes(NESTED_PASSWORD_CANARY,NESTED_SALT_CANARY,999),HashAlgorithmName.SHA512,RSASignaturePadding.Pss);} }`
	if err := os.WriteFile(filepath.Join(root, "Privacy.cs"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Unknown.cs"), []byte(`class C { void F(){RSA.Create(3072);new AesGcm(KEY_CANARY,16);} }`), 0600); err != nil {
		t.Fatal(err)
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "privacy", Name: "Privacy", Type: "repository"}})
	if err != nil || len(r.Findings) != 6 {
		t.Fatalf("privacy/unknown inventory differs: %v %d", err, len(r.Findings))
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Evidence, "CANARY") || strings.Contains(strings.Join(f.SemanticFacts, " "), "CANARY") {
			t.Fatal("private argument identifier retained")
		}
		if f.Location.File == "Unknown.cs" && (f.Confidence != "LOW" || f.Status != model.Gray || f.QuantumRisk || f.Parameters.KeySizeBits != 0 || f.Parameters.AuthenticationTagBits != 0 || f.Parameters.Operation != model.OperationUnknown) {
			t.Fatal("unowned candidate gained parameter or quantum proof")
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
			t.Fatal("private argument in report")
		}
	}
}
