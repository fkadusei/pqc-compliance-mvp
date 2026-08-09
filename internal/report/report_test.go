package report

import (
	"os"
	"strings"
	"testing"
	"time"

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
		Asset:      model.Asset{Name: "google.com:443", Type: "tls-endpoint", Platform: "Google Cloud", LastScanned: time.Date(2026, 8, 9, 21, 34, 26, 0, time.UTC), Owner: &model.Owner{Name: "Felix Adusei", Email: "felix@example.com", Team: "Platform Security"}},
		Target:     "google.com:443",
		Status:     model.Gray,
		Conclusion: "Scan incomplete. Collection errors prevent a readiness conclusion.",
		Coverage:   model.Coverage{FilesDiscovered: 1, FilesFailed: 1},
		Errors:     []model.ScanError{{Scanner: "tls", Target: "google.com:443", Message: "connect timeout"}},
	}
	if err := HTML(path, report); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"Scan incomplete", "No readiness conclusion", "connect timeout", "Felix Adusei", "felix@example.com", "Platform Security", "Google Cloud", "Last scanned", "2026-08-09 21:34:26 UTC", "Assessment", "Endpoints attempted", "Handshakes completed", "No findings are shown because collection did not complete"} {
		if !strings.Contains(string(body), value) {
			t.Fatalf("HTML omitted incomplete-scan value %q", value)
		}
	}
	if strings.Contains(string(body), "No recognized cryptography was found") {
		t.Fatal("failed scan was presented as a successful no-findings scan")
	}
}

func TestHTMLRendersTLSFactsAndRemediation(t *testing.T) {
	path := t.TempDir() + "/report.html"
	report := model.Report{Findings: []model.Finding{{
		RuleID: "tls-key-exchange", RuleVersion: "1.0.0", Algorithm: "X25519MLKEM768", Use: "key-establishment",
		Status: model.Green, Location: model.Location{File: "example.com:443"}, Evidence: "Negotiated group", SemanticFacts: []string{"negotiated-group=X25519MLKEM768"}, Remediation: "Retain hybrid key establishment.",
	}}}
	if err := HTML(path, report); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"negotiated-group=X25519MLKEM768", "Retain hybrid key establishment."} {
		if !strings.Contains(string(body), value) {
			t.Fatalf("HTML omitted TLS detail %q", value)
		}
	}
}

func TestHTMLIncludesOfflineDarkModeControl(t *testing.T) {
	path := t.TempDir() + "/report.html"
	if err := HTML(path, model.Report{}); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{`id="theme-toggle"`, `data-theme`, `prefers-color-scheme: dark`, `pqcscan-theme`, `aria-pressed`} {
		if !strings.Contains(string(body), value) {
			t.Fatalf("HTML omitted dark-mode control %q", value)
		}
	}
}
