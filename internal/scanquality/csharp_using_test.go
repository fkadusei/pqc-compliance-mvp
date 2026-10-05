package scanquality

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/dashboard"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestCSharpUsingContextEngineAndMetadata(t *testing.T) {
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: "../../testdata/repositories/dotnet-using", Asset: model.Asset{ID: "using", Name: "Using context", Type: "repository"}})
	if err != nil || len(r.Findings) != 4 || r.Classical.Status != model.Red || r.Status == model.Green {
		t.Fatalf("demonstration differs: %v %+v", err, r.Findings)
	}
	counts := map[model.Status]int{}
	for _, f := range r.Findings {
		counts[f.Classical.Status]++
		if f.Location.File == "Scope.cs" && (f.Parameters.Operation != model.OperationUnknown || f.Confidence != "LOW" || f.Parameters.Digest != "" || f.Classical.Status != model.Gray) {
			t.Fatal("sibling namespace gained crypto ownership")
		}
		pruned := f
		pruned.SemanticFacts = nil
		pruned.Evidence = ""
		for _, version := range []string{f.Detector, "csharp-tree-sitter-v7", "csharp-lexical-v7"} {
			pruned.Detector = version
			after := (classical.NISTBaseline{}).Evaluate([]model.Finding{pruned}, r.Coverage, 0).Findings[0]
			if after.Classical.Status != f.Classical.Status || *after.Parameters != *f.Parameters {
				t.Fatalf("versioned metadata compatibility changed: %s %s: before=%+v after=%+v", f.RuleID, version, f.Parameters, after.Parameters)
			}
		}
	}
	if counts[model.Red] != 2 || counts[model.Gray] != 2 {
		t.Fatalf("policy counts differ %v", counts)
	}
	inventory, err := dashboard.BuildAlgorithmInventory(r.Findings, r.CBOM)
	if err != nil || inventory.Total < 1 {
		t.Fatal("dashboard compatibility")
	}
	encoded, err := json.Marshal(r)
	if err != nil || report.ValidateJSON(encoded) != nil {
		t.Fatal("report contract")
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if err := report.HTML(path, r); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(body), "Global.cs:11") {
		t.Fatal("safe report context missing")
	}
}

func TestCSharpGlobalImportsDoNotCrossUnprovenProjects(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"Global.cs":      `global using S=System.Security.Cryptography.SHA256;`,
		"Other.cs":       `class C {void F(){S.HashData(data);SHA256.HashData(data);}}`,
		"service.csproj": `<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`,
	}
	for name, body := range files {
		if os.WriteFile(filepath.Join(root, name), []byte(body), 0600) != nil {
			t.Fatal("staging")
		}
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "separate", Name: "Separate", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Findings[0].RuleID != "csharp-static-hash" {
		t.Fatal("unresolved source candidate was erased or alias guessed")
	}
	for _, f := range r.Findings {
		if f.Parameters.Operation != model.OperationUnknown || f.Confidence != "LOW" || f.Status == model.Green {
			t.Fatal("cross-file global import became authority")
		}
	}
	if r.Status == model.Green {
		t.Fatal("unproven compilation became green")
	}
}

func TestCSharpCoLocatedFactoryFailuresSurvivePruning(t *testing.T) {
	for typ, want := range map[string]model.Status{"HMACMD5": model.Red, "HMACSHA1": model.Yellow} {
		root := t.TempDir()
		body := `global using M=System.Security.Cryptography.` + typ + `; global using S=System.Security.Cryptography.HMACSHA256; class C {void F(){new M(key);new S(key);}}`
		if os.WriteFile(filepath.Join(root, "F.cs"), []byte(body), 0600) != nil {
			t.Fatal("staging")
		}
		e, _ := engine.NewDefault("0.100.0")
		r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "group", Name: "Group", Type: "repository"}})
		if err != nil || len(r.Findings) != 1 || r.Findings[0].Classical.Status != want || r.Findings[0].Parameters.Digest != "" {
			t.Fatal("co-located selector invented scalar or lost failure")
		}
		f := r.Findings[0]
		f.SemanticFacts = nil
		f.Evidence = ""
		got := (classical.NISTBaseline{}).Evaluate([]model.Finding{f}, r.Coverage, 0).Findings[0]
		if got.Classical.Status != want || got.Parameters.Digest != "" {
			t.Fatal("co-located weak verdict lost after pruning")
		}
	}
}
