package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunRejectsMissingCommandAndDSN(t *testing.T) {
	if err := run(context.Background(), nil, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("expected usage error, got %v", err)
	}
	t.Setenv("PQC_POSTGRES_ADMIN_DSN", "")
	if err := run(context.Background(), []string{"migrate"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "PQC_POSTGRES_ADMIN_DSN") {
		t.Fatalf("expected DSN error, got %v", err)
	}
	if err := run(context.Background(), []string{"unknown"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("expected unknown-command usage error, got %v", err)
	}
	if err := run(context.Background(), []string{"provision-organization", "--id", "org-001"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("expected incomplete-provision usage error, got %v", err)
	}
	if err := run(context.Background(), []string{"provision-local-admin", "--organization-id", "org-001"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("expected incomplete-local-admin usage error, got %v", err)
	}
	if err := run(context.Background(), []string{"provision-local-platform-operator", "--organization-id", "org-001"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("expected incomplete local platform-operator usage error, got %v", err)
	}
	if err := run(context.Background(), []string{"retain-provider-history", "--organization-id", "org-001"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("expected incomplete retention usage error, got %v", err)
	}
	for _, args := range [][]string{{"local-admin-status", "--organization-id", "org-001"},
		{"local-identity-status", "--organization-id", "org-001"},
		{"begin-local-admin-recovery", "--organization-id", "org-001", "--account-id", "admin-001", "--expected-version", "2"},
		{"disable-local-admin", "--organization-id", "org-001", "--account-id", "admin-001"},
		{"remove-local-admin", "--organization-id", "org-001", "--account-id", "admin-001"}} {
		if err := run(context.Background(), args, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Fatalf("expected lifecycle usage error for %v, got %v", args, err)
		}
	}
}

func TestRecoveryFileUsesSamePrivateExclusiveBoundary(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "recovery")
	secret := "recovery-canary-value"
	if err := writeRecoveryFile(path, secret); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("info=%v error=%v", info, err)
	}
	body, _ := os.ReadFile(path)
	if string(body) != secret+"\n" {
		t.Fatal("recovery file content mismatch")
	}
	if err := writeRecoveryFile(path, "replacement"); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("exclusive error=%v", err)
	}
}

func TestActivationFileIsPrivateExclusiveAndSecretSafe(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "activation")
	secret := "activation-canary-value"
	if err := writeActivationFile(path, secret); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("info=%v error=%v", info, err)
	}
	body, _ := os.ReadFile(path)
	if string(body) != secret+"\n" {
		t.Fatal("activation file content mismatch")
	}
	if err := writeActivationFile(path, "replacement"); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("exclusive error=%v", err)
	}
	public := filepath.Join(directory, "public")
	if err := os.Mkdir(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeActivationFile(filepath.Join(public, "activation"), secret); err == nil {
		t.Fatal("public activation directory accepted")
	}
}
