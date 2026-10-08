package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
)

func TestSQLiteHistoryRoundTrip(t *testing.T) {
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "main.py"), []byte("rsa.generate_private_key(key_size=2048)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(t.TempDir(), "history", "pqcscan.db")
	output := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	args := []string{"scan", "--database", database, "--output", output, "--asset-id", "payments-api", "--asset-name", "Payments API", "--platform", "Go", "--owner-name", "Alex Morgan", "--owner-email", "alex@example.com", "--owner-team", "Payments", target}
	if err := Run(context.Background(), args, &stdout, &stderr); err != nil {
		t.Fatalf("scan: %v (%s)", err, stderr.String())
	}
	marker := "History scan ID: "
	start := strings.Index(stdout.String(), marker)
	if start < 0 {
		t.Fatalf("missing scan ID: %s", stdout.String())
	}
	scanID := strings.TrimSpace(strings.SplitN(stdout.String()[start+len(marker):], "\n", 2)[0])

	stdout.Reset()
	if err := Run(context.Background(), []string{"history", "list", "--database", database, "--asset-id", "payments-api"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), `"scan_id": "`+scanID+`"`) || !strings.Contains(stdout.String(), `"owner_email": "alex@example.com"`) {
		t.Fatalf("unexpected history list: %s", stdout.String())
	}

	stdout.Reset()
	if err := Run(context.Background(), []string{"history", "show", "--database", database, "--scan-id", scanID}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var stored model.Report
	if err := json.Unmarshal(stdout.Bytes(), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Asset.ID != "payments-api" || stored.Asset.Owner == nil || stored.Asset.Owner.Email != "alex@example.com" || stored.Status != model.Red {
		t.Fatalf("unexpected stored report: %+v", stored)
	}
}

func TestHistoryPruneRequiresRetentionPolicy(t *testing.T) {
	var output bytes.Buffer
	err := Run(context.Background(), []string{"history", "prune", "--database", filepath.Join(t.TempDir(), "history.db")}, &output, &output)
	if err == nil || !strings.Contains(err.Error(), "provide --keep") {
		t.Fatalf("expected retention policy error, got %v", err)
	}
}

func TestHistoryCompareReportsAddedAndResolvedFindings(t *testing.T) {
	target := t.TempDir()
	source := filepath.Join(target, "main.py")
	if err := os.WriteFile(source, []byte("rsa.generate_private_key(key_size=2048)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(t.TempDir(), "history.db")
	var stdout, stderr bytes.Buffer
	scan := func(output string) string {
		stdout.Reset()
		args := []string{"scan", "--database", database, "--output", output, "--asset-id", "compare-api", "--platform", "Go", "--owner-name", "Test Owner", "--owner-email", "owner@example.com", target}
		if err := Run(context.Background(), args, &stdout, &stderr); err != nil {
			t.Fatalf("scan: %v (%s)", err, stderr.String())
		}
		const marker = "History scan ID: "
		start := strings.Index(stdout.String(), marker)
		if start < 0 {
			t.Fatalf("missing history ID: %s", stdout.String())
		}
		return strings.TrimSpace(strings.SplitN(stdout.String()[start+len(marker):], "\n", 2)[0])
	}
	baselineID := scan(filepath.Join(t.TempDir(), "baseline"))
	if err := os.WriteFile(source, []byte("AESGCM(key)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	currentID := scan(filepath.Join(t.TempDir(), "current"))
	stdout.Reset()
	if err := Run(context.Background(), []string{"history", "compare", "--database", database, "--baseline", baselineID, "--current", currentID}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Added    []model.Finding `json:"added_findings"`
		Resolved []model.Finding `json:"resolved_findings"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Added) != 1 || result.Added[0].RuleID != "aes-gcm" || len(result.Resolved) != 1 || result.Resolved[0].RuleID != "rsa" {
		t.Fatalf("unexpected comparison: %s", stdout.String())
	}
}

func TestAssetOwnerMetadata(t *testing.T) {
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "main.py"), []byte("rsa.generate_private_key(key_size=2048)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	err := Run(context.Background(), []string{"scan", "--output", output, "--asset-id", "payments-api", "--asset-name", "Payments API", "--owner-name", "Security Owner", "--owner-email", "owner@example.com", "--owner-team", "Platform", target}, &stdout, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(output, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report model.Report
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	if report.Asset.ID != "payments-api" || report.Asset.Owner == nil || report.Asset.Owner.Email != "owner@example.com" {
		t.Fatalf("unexpected asset: %+v", report.Asset)
	}
}

func TestRunIncludesPublicCertificateInventory(t *testing.T) {
	target := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	template := x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "cli.fixture"}, Issuer: pkix.Name{CommonName: "Fixture CA"}, NotBefore: now, NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "service.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"scan", "--output", output, target}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(output, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report model.Report
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	if report.Status != model.Red || len(report.Findings) != 1 || report.Findings[0].Scanner != "certificate" || len(report.CBOM) != 1 || report.CBOM[0].Type != "x509-certificate" || report.Coverage.FilesDiscovered != 1 || report.Coverage.FilesSkipped != 1 {
		t.Fatalf("certificate scanner not integrated: %+v", report)
	}
}

func TestInvalidOwnerEmail(t *testing.T) {
	var out bytes.Buffer
	err := Run(context.Background(), []string{"scan", "--owner-email", "not-an-email", t.TempDir()}, &out, &out)
	if err == nil {
		t.Fatal("expected invalid owner email error")
	}
}

func TestOwnerEmailMustNotContainDisplayName(t *testing.T) {
	var output bytes.Buffer
	err := Run(context.Background(), []string{"scan", "--owner-name", "Felix", "--owner-email", "Felix <felix@example.com>", t.TempDir()}, &output, &output)
	if err == nil || !strings.Contains(err.Error(), "plain email") {
		t.Fatalf("expected plain-email error, got %v", err)
	}
}

func TestPersistedRepositoryRequiresGovernedOwnerAndPlatform(t *testing.T) {
	var output bytes.Buffer
	database := filepath.Join(t.TempDir(), "history.db")
	err := Run(context.Background(), []string{"scan", "--database", database, t.TempDir()}, &output, &output)
	if err == nil || !strings.Contains(err.Error(), "asset owner is required") {
		t.Fatalf("expected governed owner error, got %v", err)
	}
	err = Run(context.Background(), []string{"scan", "--database", database, "--owner-name", "Owner", "--owner-email", "owner@example.com", t.TempDir()}, &output, &output)
	if err == nil || !strings.Contains(err.Error(), "platform is required") {
		t.Fatalf("expected platform error, got %v", err)
	}
}

func TestScanRefusesReportOverwriteUnlessExplicit(t *testing.T) {
	target, output := t.TempDir(), filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"scan", "--output", output, target}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := Run(context.Background(), []string{"scan", "--output", output, target}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "--overwrite") {
		t.Fatalf("expected overwrite refusal, got %v", err)
	}
	if err := Run(context.Background(), []string{"scan", "--overwrite", "--output", output, target}, &stdout, &stderr); err != nil {
		t.Fatalf("explicit overwrite failed: %v", err)
	}
}

func TestTLSRefusesExistingOutputBeforeCollection(t *testing.T) {
	output := filepath.Join(t.TempDir(), "out")
	if err := os.MkdirAll(output, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(output, "report.json"), []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	args := []string{"tls", "--endpoint", "127.0.0.1:443", "--allow-host", "127.0.0.1", "--platform", "test", "--owner-name", "Owner", "--owner-email", "owner@example.com", "--output", output}
	err := Run(context.Background(), args, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "--overwrite") {
		t.Fatalf("expected output preflight error, got %v", err)
	}
}

func TestManifestDependenciesEnterCBOMWithoutCreatingUsageFindings(t *testing.T) {
	target := t.TempDir()
	body := `{"description":"RSA ECDSA documentation only","dependencies":{"jose":"^6.0.0","express":"^5.0.0"}}`
	if err := os.WriteFile(filepath.Join(target, "package.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"scan", "--output", output, target}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	reportBody, err := os.ReadFile(filepath.Join(output, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report model.Report
	if err := json.Unmarshal(reportBody, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 || len(report.CBOM) != 1 || report.CBOM[0].Name != "jose" || report.CBOM[0].Ecosystem != "npm" || report.CBOM[0].Version != "^6.0.0" || report.Coverage.ManifestsDiscovered != 1 || report.Coverage.ManifestsAnalyzed != 1 || report.Coverage.FilesIgnored != 0 {
		t.Fatalf("unexpected manifest inventory: %+v", report)
	}
}

func TestTLSCommandRequiresExactAllowlistAndWritesAuditReport(t *testing.T) {
	output := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	err := Run(context.Background(), []string{"tls", "--endpoint", "example.com:443", "--allow-host", "other.example", "--platform", "Google Cloud", "--owner-name", "Felix Adusei", "--owner-email", "felix@example.com", "--output", output}, &stdout, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(output, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report model.Report
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	if report.Asset.Type != "tls-endpoint" || report.Asset.Platform != "Google Cloud" || report.Asset.Owner == nil || report.Asset.Owner.Name != "Felix Adusei" || report.Asset.Owner.Email != "felix@example.com" || report.Asset.LastScanned.IsZero() || report.Status != model.Gray || len(report.Errors) != 1 || report.Errors[0].Scanner != "tls" || report.Conclusion == "" {
		t.Fatalf("unexpected denied TLS report: %+v", report)
	}
	if !bytes.Contains(body, []byte(`"findings": []`)) || !bytes.Contains(body, []byte(`"cbom": []`)) {
		t.Fatalf("empty collections must serialize as arrays: %s", body)
	}
}

func TestTLSCommandRequiresPersonOwnerAndPlatform(t *testing.T) {
	var output bytes.Buffer
	err := Run(context.Background(), []string{"tls", "--endpoint", "example.com:443", "--allow-host", "example.com"}, &output, &output)
	if err == nil || !strings.Contains(err.Error(), "asset owner is required") {
		t.Fatalf("expected required owner error, got %v", err)
	}
	err = Run(context.Background(), []string{"tls", "--endpoint", "example.com:443", "--allow-host", "example.com", "--owner-name", "Felix", "--owner-email", "felix@example.com"}, &output, &output)
	if err == nil || !strings.Contains(err.Error(), "platform is required") {
		t.Fatalf("expected required platform error, got %v", err)
	}
}

func TestRepositorySuppressionFileCannotChangeDefaultPosture(t *testing.T) {
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "main.py"), []byte("rsa.generate_private_key(key_size=2048)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	suppressions := `{"version":1,"suppressions":[{"id":"accepted-test","rule_id":"rsa","path":"main.py","owner":"Security","justification":"Synthetic acceptance fixture","expires":"2030-01-01"}]}`
	if err := os.WriteFile(filepath.Join(target, ".pqcscan-suppressions.json"), []byte(suppressions), 0644); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"scan", "--output", output, target}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(output, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report model.Report
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	if report.Status != model.Red || len(report.Findings) != 1 || report.Findings[0].Suppressed || report.Findings[0].SuppressionID != "" || len(report.Suppressions) != 0 {
		t.Fatalf("target-owned suppression changed default posture: %+v", report)
	}
	if err := os.WriteFile(filepath.Join(target, ".pqcscan-suppressions.json"), []byte(`{"version":1,"suppressions":[],"forged_authority":"PRIVATE KEY CANARY"}`), 0644); err != nil {
		t.Fatal(err)
	}
	secondOutput := filepath.Join(t.TempDir(), "out")
	if err := Run(context.Background(), []string{"scan", "--output", secondOutput, target}, &stdout, &stderr); err != nil {
		t.Fatalf("untrusted malformed suppression file affected scan availability: %v", err)
	}
	secondBody, err := os.ReadFile(filepath.Join(secondOutput, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var second model.Report
	if err := json.Unmarshal(secondBody, &second); err != nil || second.Status != model.Red || len(second.Findings) != 1 || second.Findings[0].Suppressed || len(second.Suppressions) != 0 || bytes.Contains(secondBody, []byte("PRIVATE KEY CANARY")) {
		t.Fatal("malformed target-owned exception affected findings, posture, or output")
	}
}
