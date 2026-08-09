package report

import (
	"os"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/model"
)

func TestHTMLRendersGroupedLocations(t *testing.T) {
	path := t.TempDir() + "/report.html"
	report := model.Report{Findings: []model.Finding{{Location: model.Location{File: "Service.java", Line: 4}, Locations: []model.Location{{File: "Service.java", Line: 4}, {File: "Service.java", Line: 5}}}}}
	if err := HTML(path, report); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, location := range []string{"Service.java:4", "Service.java:5"} {
		if !strings.Contains(string(body), location) {
			t.Fatalf("HTML omitted grouped location %q", location)
		}
	}
}

func TestHTMLRendersSuppressionGovernance(t *testing.T) {
	path := t.TempDir() + "/report.html"
	r := model.Report{
		Findings:     []model.Finding{{RuleID: "rsa", Suppressed: true, SuppressionID: "metadata-rsa", Location: model.Location{File: "package.json", Line: 2}}},
		Suppressions: []model.Suppression{{ID: "metadata-rsa", RuleID: "rsa", Path: "package.json", Owner: "Security", Justification: "Description only", Expires: "2030-01-01", Used: true}},
	}
	if err := HTML(path, r); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"SUPPRESSED", "metadata-rsa", "Security", "Description only", "2030-01-01"} {
		if !strings.Contains(string(body), value) {
			t.Fatalf("HTML omitted suppression value %q", value)
		}
	}
}

func TestHTMLMakesIncompleteTLSScanExplicit(t *testing.T) {
	path := t.TempDir() + "/report.html"
	report := model.Report{
		Asset:  model.Asset{Name: "google.com:443", Type: "tls-endpoint", Owner: &model.Owner{Team: "Platform Security"}},
		Target: "google.com:443", Status: model.Gray,
		Coverage: model.Coverage{FilesDiscovered: 1, FilesFailed: 1},
		Errors:   []model.ScanError{{Scanner: "tls", Target: "google.com:443", Message: "connect timeout"}},
	}
	if err := HTML(path, report); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"Scan incomplete", "No readiness conclusion", "connect timeout", "Platform Security", "Endpoints attempted", "Handshakes completed", "No findings are shown because collection did not complete"} {
		if !strings.Contains(string(body), value) {
			t.Fatalf("HTML omitted incomplete-scan value %q", value)
		}
	}
	if strings.Contains(string(body), "No recognized cryptography was found") {
		t.Fatal("failed scan was presented as a successful no-findings scan")
	}
}
