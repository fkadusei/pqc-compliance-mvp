package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadCredentialsRequiresPrivateRegularFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "credentials.json")
	body := `{"credentials":[{"token":"` + strings.Repeat("a", 32) + `","organization_id":"org-001","subject":"user-001","principal_type":"user","roles":["organization-admin"]}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	credentials, err := loadCredentials(path)
	if err != nil || len(credentials) != 1 || credentials[0].Principal.OrganizationID != "org-001" {
		t.Fatalf("valid credentials rejected: credentials=%+v err=%v", credentials, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCredentials(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("public credentials file accepted: %v", err)
	}
}

func TestLoadCredentialsRejectsUnknownFieldsAndWeakTokens(t *testing.T) {
	for _, body := range []string{
		`{"credentials":[{"token":"short","organization_id":"org-001","subject":"user-001","principal_type":"user","roles":["organization-admin"]}]}`,
		`{"credentials":[],"unexpected":true}`,
	} {
		path := filepath.Join(t.TempDir(), "credentials.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadCredentials(path); err == nil {
			t.Fatalf("invalid credentials accepted: %s", body)
		}
	}
}

func TestValidateListenAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8080", "[::1]:8080"} {
		if err := validateListenAddress(address, false); err != nil {
			t.Fatalf("loopback address %q rejected: %v", address, err)
		}
	}
	if err := validateListenAddress("0.0.0.0:8080", false); err == nil {
		t.Fatal("non-loopback plaintext binding accepted implicitly")
	}
	if err := validateListenAddress("0.0.0.0:8080", true); err != nil {
		t.Fatalf("explicit non-loopback binding rejected: %v", err)
	}
	if err := validateListenAddress("localhost:8080", false); err == nil {
		t.Fatal("hostname listener accepted without explicit trusted-boundary acknowledgement")
	}
}
