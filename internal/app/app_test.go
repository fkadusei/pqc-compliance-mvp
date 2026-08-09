package app

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/example/pqcscan/internal/model"
	"os"
	"path/filepath"
	"testing"
)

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

func TestInvalidOwnerEmail(t *testing.T) {
	var out bytes.Buffer
	err := Run(context.Background(), []string{"scan", "--owner-email", "not-an-email", t.TempDir()}, &out, &out)
	if err == nil {
		t.Fatal("expected invalid owner email error")
	}
}

func TestRepositorySuppressionChangesPolicyButRetainsFinding(t *testing.T) {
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
	if report.Status != model.Gray || len(report.Findings) != 1 || !report.Findings[0].Suppressed || len(report.Suppressions) != 1 || !report.Suppressions[0].Used {
		t.Fatalf("unexpected suppressed report: %+v", report)
	}
}
