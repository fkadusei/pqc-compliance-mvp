package report_test

import (
	"context"
	"encoding/json"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssessmentFlowsFromRealScanIntoJSONAndHTML(t *testing.T) {
	e, err := engine.NewDefault("test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(context.Background(), engine.RepositoryRequest{Target: "../../testdata/repositories/operation-aware", Asset: model.Asset{ID: "test", Name: "<script>attack()</script>", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Assessment == nil || r.Assessment.Status != model.Red || r.Status != model.Gray {
		t.Fatalf("wrong overall/PQC: %v/%s", r.Assessment, r.Status)
	}
	seen := map[string]bool{}
	for _, f := range r.Findings {
		seen[f.RuleID] = true
		if f.Status == model.Green || f.Assessment == nil {
			t.Fatalf("unjustified approval/missing assessment: %s", f.RuleID)
		}
	}
	for _, id := range []string{"pbkdf2", "sha1", "hmac", "insecure-rng"} {
		if !seen[id] {
			t.Fatalf("fixture did not exercise %s", id)
		}
	}
	dir := t.TempDir()
	if err := report.JSON(filepath.Join(dir, "report.json"), r); err != nil {
		t.Fatal(err)
	}
	if err := report.HTML(filepath.Join(dir, "report.html"), r); err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile(filepath.Join(dir, "report.html"))
	for _, want := range []string{"Overall assessment", "Action required", "Needs investigation", "Technical evidence and policy decisions", "PBKDF2 iterations: 999", "not established"} {
		if !strings.Contains(string(html), want) {
			t.Fatal(want)
		}
	}
	if strings.Contains(string(html), "<script>attack()</script>") {
		t.Fatal("target HTML was executable")
	}
	for _, mutate := range []func(*model.Report){
		func(r *model.Report) { r.SchemaVersion = "1.4.0" },
		func(r *model.Report) { delete(r.Summary, model.Green); r.Summary["UNKNOWN"] = 0 },
		func(r *model.Report) { r.Status = model.Green },
		func(r *model.Report) { r.Assessment.Status = model.Green },
		func(r *model.Report) { r.Assessment.Version = "unknown" },
		func(r *model.Report) { r.Findings[0].Assessment = nil },
		func(r *model.Report) { r.Findings[0].Status = model.Green },
		func(r *model.Report) { r.Summary[model.Green] = 1 },
	} {
		b, _ := json.Marshal(r)
		var bad model.Report
		json.Unmarshal(b, &bad)
		mutate(&bad)
		b, _ = json.Marshal(b)
		if report.ValidateJSON(b) == nil {
			t.Fatal("accepted inconsistent assessment")
		}
		if report.HTML(filepath.Join(dir, "bad.html"), bad) == nil {
			t.Fatal("rendered inconsistent assessment")
		}
	}
}
