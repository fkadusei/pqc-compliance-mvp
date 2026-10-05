package scanquality

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestCSharpReceiverContextPolicyAndPruning(t *testing.T) {
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: "../../testdata/repositories/dotnet-receiver", Asset: model.Asset{ID: "receivers", Name: "Receiver context", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("findings=%d", len(r.Findings))
	uses := map[string]int{}
	for _, f := range r.Findings {
		uses[f.Use]++
		wantDigest := ""
		if f.Use == "factory-observation" && f.RuleID == "hmac" {
			wantDigest = "SHA-256"
		}
		if f.Classical.Status != model.Gray || f.Status != model.Gray || f.Parameters.KeySizeBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Parameters.Digest != wantDigest {
			t.Fatalf("receiver acquired approval/parameters: %+v", f)
		}
		if f.Use == "conditional-source-observation" && (f.Parameters.Operation != model.OperationUnknown || f.Parameters.OperationConfidence != "LOW") {
			t.Fatal("conditional became execution/non-null proof")
		}
		if f.Use == "field-source-observation" && f.Parameters.OperationConfidence != "MEDIUM" {
			t.Fatal("field operation became compiler/runtime proof")
		}
		copy := f
		copy.SemanticFacts = nil
		copy.Evidence = ""
		after := (classical.NISTBaseline{}).Evaluate([]model.Finding{copy}, r.Coverage, 0).Findings[0]
		if *after.Parameters != *f.Parameters || after.Classical.Status != f.Classical.Status {
			t.Fatal("receiver metadata lost role/verdict")
		}
	}
	if uses["conditional-source-observation"] != 1 || uses["field-source-observation"] != 2 || uses["unresolved-operation-observation"] < 1 || r.Status != model.Gray {
		t.Fatalf("receiver roles differ: %v", uses)
	}
	data, err := json.Marshal(r)
	if err != nil || report.ValidateJSON(data) != nil {
		t.Fatal("report schema")
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if report.HTML(path, r) != nil {
		t.Fatal("render")
	}
	body, _ := os.ReadFile(path)
	if !strings.Contains(string(body), "null-conditional source call") || !strings.Contains(string(body), "same-class declared field receiver") {
		t.Fatal("safe receiver roles hidden")
	}
}

func TestCSharpReceiverBudgetClosesCoverage(t *testing.T) {
	root := t.TempDir()
	var source strings.Builder
	source.WriteString("using System.Security.Cryptography; class C {\n")
	for i := 0; i < 129; i++ {
		fmt.Fprintf(&source, "private readonly HMAC mac%d=new HMACSHA256(key);\n", i)
	}
	source.WriteString("void F(byte[] data){mac0.ComputeHash(data);} }")
	if os.WriteFile(filepath.Join(root, "Budget.cs"), []byte(source.String()), 0600) != nil {
		t.Fatal("staging")
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "bounds", Name: "Bounds", Type: "repository"}})
	if err != nil || r.Coverage.FilesFailed != 1 || r.Coverage.Complete() || len(r.Findings) == 0 || len(r.Errors) != 1 || r.Status != model.Gray {
		t.Fatalf("semantic field overflow: coverage=%+v findings=%d errors=%v status=%s err=%v", r.Coverage, len(r.Findings), r.Errors, r.Status, err)
	}
}
