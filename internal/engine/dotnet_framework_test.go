package engine_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/dashboard"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestDeclaredFrameworkCannotApproveOrCreateAlgorithm(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "service.csproj"), []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "declared-framework", Name: "Declared framework", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.CBOM) != 2 || len(r.Findings) != 0 || r.Status == model.Green || r.Classical == nil || r.Classical.Status == model.Green {
		t.Fatal("declaration became approval or crypto finding")
	}
	inventory, err := dashboard.BuildAlgorithmInventory(r.Findings, r.CBOM)
	if err != nil || inventory.Total != 0 {
		t.Fatal("build context became dashboard algorithm")
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := report.ValidateJSON(encoded); err != nil {
		t.Fatal(err)
	}
	var decoded model.Report
	if err := json.Unmarshal(encoded, &decoded); err != nil || len(decoded.CBOM) != 2 {
		t.Fatal("report compatibility failed")
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if err := report.HTML(path, decoded); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"Declared framework:", "not an effective build", "net8.0", "declared:imports-unresolved", "No algorithm usage established"} {
		if !strings.Contains(string(body), label) {
			t.Fatalf("report omitted %s", label)
		}
	}
}
