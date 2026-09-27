package report

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
)

func TestReportArtifactsArePrivateAndAtomicFailurePreservesExisting(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode=%o, want 700", info.Mode().Perm())
	}
	path := filepath.Join(dir, "report.json")
	if err := JSON(path, model.Report{SchemaVersion: "1.4.0", ToolVersion: "test", GeneratedAt: time.Now().UTC(), Target: "target", Asset: model.Asset{ID: "a", Name: "A", Type: "repository"}, Status: model.Gray, Summary: map[model.Status]int{}, Coverage: model.Coverage{}}); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("report mode=%o, want 600", info.Mode().Perm())
	}
	original, _ := os.ReadFile(path)
	err = writeAtomic(path, func(io.Writer) error { return errors.New("render failed") })
	if err == nil {
		t.Fatal("expected atomic render failure")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(original, after) {
		t.Fatal("failed atomic write changed existing report")
	}
	if err := RefuseExisting(path); err == nil || !strings.Contains(err.Error(), "--overwrite") {
		t.Fatalf("expected overwrite guidance, got %v", err)
	}
}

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

func TestHTMLSeparatesDecisionGradeCoverageCategories(t *testing.T) {
	path := t.TempDir() + "/report.html"
	report := model.Report{Asset: model.Asset{Type: "repository"}, Coverage: model.Coverage{FilesDiscovered: 46, FilesScanned: 30, FilesSkipped: 16, FilesIgnored: 12, ManifestsDiscovered: 4, ManifestsAnalyzed: 4}}
	if err := HTML(path, report); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"Files discovered: 46", "Source files analyzed: 30", "Manifests analyzed: 4", "Certificates analyzed: 0", "Intentionally ignored: 12", "Source, dependency-manifest, and public-certificate analysis are reported separately"} {
		if !strings.Contains(string(body), value) {
			t.Fatalf("HTML omitted coverage wording %q", value)
		}
	}
	if strings.Contains(string(body), "Skipped: 16") {
		t.Fatal("ambiguous skipped wording remains in HTML")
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

func TestHTMLSeparatesPQCClassicalAndStandardsPosture(t *testing.T) {
	path := t.TempDir() + "/report.html"
	report := model.Report{
		Status:    model.Red,
		Classical: &model.ClassicalPosture{Status: model.Green, Conclusion: "Current classical minimum is met."},
		Standards: &model.StandardsPosture{Profile: "NIST", Version: "SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.1.0", Status: model.Green, Conclusion: "Acceptable under the selected profile."},
		Findings: []model.Finding{{
			RuleID: "rsa", RuleVersion: "1.4.0", Algorithm: "RSA", Status: model.Red,
			Parameters: &model.CryptographicParameters{KeySizeBits: 2048, EstimatedSecurityStrengthBits: 112, Padding: "PSS", Digest: "SHA-256", Operation: model.OperationVerification, OperationConfidence: "HIGH"},
			Classical:  &model.ClassicalAssessment{Status: model.Green, StrengthBits: 112, Reason: "RSA-2048 meets the classical minimum.", Operation: model.OperationVerification, OperationConfidence: "HIGH"},
			Standards:  []model.StandardAssessment{{Profile: "NIST", Version: "SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.1.0", Status: model.ComplianceAcceptable, Reference: "NIST FIPS 186-5", Reason: "Key size is acceptable."}},
			Location:   model.Location{File: "service.go", Line: 8},
		}},
	}
	if err := HTML(path, report); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"Cryptographic posture", "PQC readiness", "Classical security", "Selected policy assessment", "independent decisions", "112-bit strength", "Key size: 2048 bits", "Padding: PSS", "Digest: SHA-256", "Operation:", "verification", "HIGH confidence", "ACCEPTABLE", "NIST FIPS 186-5"} {
		if !strings.Contains(string(body), value) {
			t.Fatalf("HTML omitted multidimensional posture value %q", value)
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
