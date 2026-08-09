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
