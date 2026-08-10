package report

import (
	"encoding/json"
	"github.com/example/pqcscan/internal/model"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestReportSchemaValidation(t *testing.T) {
	report := model.Report{SchemaVersion: "1.4.0", ToolVersion: "test", GeneratedAt: time.Now().UTC(), Target: "/tmp/repo", Asset: model.Asset{ID: "repo", Name: "Repo", Type: "repository"}, Status: model.Gray, Summary: map[model.Status]int{model.Gray: 0}, Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1}}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON(b); err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON([]byte(`{"schema_version":"1.4.0"}`)); err == nil {
		t.Fatal("invalid report unexpectedly passed schema")
	}
}

func TestDocumentedSchemaMatchesEmbedded(t *testing.T) {
	docs, err := os.ReadFile("../../docs/schema/report.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	if json.Unmarshal(schemaBytes, &a) != nil || json.Unmarshal(docs, &b) != nil {
		t.Fatal("invalid schema JSON")
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("documented and embedded report schemas differ")
	}
}

func TestGroupedFindingLocationsValidate(t *testing.T) {
	report := model.Report{
		SchemaVersion: "1.4.0", ToolVersion: "test", GeneratedAt: time.Now().UTC(), Target: "/tmp/repo",
		Asset: model.Asset{ID: "repo", Name: "Repo", Type: "repository"}, Status: model.Red,
		Summary: map[model.Status]int{model.Red: 1}, Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1},
		Findings: []model.Finding{{ID: "f1", RuleID: "rsa", RuleVersion: "1", Scanner: "repository", Category: "asymmetric", Algorithm: "RSA", QuantumRisk: true, Status: model.Red, Confidence: "HIGH", Detector: "test", EvidenceKind: "code", Location: model.Location{File: "a.go", Line: 3}, Locations: []model.Location{{File: "a.go", Line: 3}, {File: "a.go", Line: 4}}}},
	}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON(b); err != nil {
		t.Fatal(err)
	}
}
