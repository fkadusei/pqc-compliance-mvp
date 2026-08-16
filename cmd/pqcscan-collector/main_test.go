package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunVersionAndUsage(t *testing.T) {
	var output bytes.Buffer
	if err := run(t.Context(), []string{"version"}, &output, &bytes.Buffer{}); err != nil || strings.TrimSpace(output.String()) == "" {
		t.Fatalf("version output=%q error=%v", output.String(), err)
	}
	if err := run(t.Context(), nil, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("missing command accepted")
	}
}

func TestLoadConfigIsStrictAndPrivate(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join("..", "..", "config", "collector.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "collector.json")
	if err := os.WriteFile(path, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := loadConfig(path)
	if err != nil || config.SchemaVersion != "1.0.0" || config.ControlPlane.ExpectedOrganizationID != "example-org" {
		t.Fatalf("config=%+v error=%v", config, err)
	}
	unknown := bytes.Replace(valid, []byte(`"schema_version": "1.0.0"`),
		[]byte(`"schema_version": "1.0.0", "unknown": true`), 1)
	if err := os.WriteFile(path, unknown, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("unknown configuration accepted")
	}
	if err := os.Chmod(path, 0o622); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("group-writable configuration accepted")
	}
}

func TestCollectorMTLSExampleLoadsStrictly(t *testing.T) {
	path := filepath.Join("..", "..", "config", "collector.mtls.example.json")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(t.TempDir(), "collector-mtls.json")
	if err := os.WriteFile(private, body, 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := loadConfig(private)
	if err != nil || config.ControlPlane.Authentication != "mtls" || config.CredentialBroker.Authentication != "mtls" ||
		config.ControlPlane.TLS == nil || config.CredentialBroker.TLS == nil {
		t.Fatalf("config=%+v error=%v", config, err)
	}
}
