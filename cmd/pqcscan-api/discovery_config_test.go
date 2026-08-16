package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadGitHubDiscoveryHooksRequiresPrivateStrictConfiguration(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	body := `{"schema_version":"1.0.0","hooks":[{"route_id":"hook-main","organization_id":"org-a","integration_id":"github-app-a","secret_base64":"` + secret + `","repositories":[{"installation_id":42,"provider_repository_id":9001,"provider_repository_name":"acme/service","asset_id":"service-a","repository_id":"github:acme/service"}]}]}`
	directory := t.TempDir()
	path := filepath.Join(directory, "github-discovery.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	hooks, err := loadGitHubDiscoveryHooks(path)
	if err != nil || len(hooks) != 1 || len(hooks[0].Secret) != 32 || hooks[0].Repositories[0].AssetID != "service-a" {
		t.Fatalf("hooks=%+v error=%v", hooks, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadGitHubDiscoveryHooks(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("public discovery configuration accepted: %v", err)
	}
}

func TestLoadGitHubDiscoveryHooksRejectsUnknownWeakAndSymlinkConfiguration(t *testing.T) {
	directory := t.TempDir()
	validSecret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	for name, body := range map[string]string{
		"unknown":         `{"schema_version":"1.0.0","unexpected":true,"hooks":[]}`,
		"weak secret":     `{"schema_version":"1.0.0","hooks":[{"route_id":"hook-main","organization_id":"org-a","integration_id":"github-app-a","secret_base64":"` + base64.StdEncoding.EncodeToString([]byte("short")) + `","repositories":[]}]}`,
		"duplicate route": `{"schema_version":"1.0.0","hooks":[{"route_id":"hook-main","organization_id":"org-a","integration_id":"github-app-a","secret_base64":"` + validSecret + `","repositories":[{"installation_id":42,"provider_repository_id":9001,"provider_repository_name":"acme/service","asset_id":"service-a","repository_id":"github:acme/service"}]},{"route_id":"hook-main","organization_id":"org-b","integration_id":"github-app-b","secret_base64":"` + validSecret + `","repositories":[{"installation_id":43,"provider_repository_id":9002,"provider_repository_name":"acme/other","asset_id":"service-b","repository_id":"github:acme/other"}]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(directory, strings.ReplaceAll(name, " ", "-")+".json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadGitHubDiscoveryHooks(path); err == nil {
				t.Fatal("invalid discovery configuration was accepted")
			}
		})
	}
	target := filepath.Join(directory, "target.json")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadGitHubDiscoveryHooks(link); err == nil {
		t.Fatal("symlink discovery configuration was accepted")
	}
}
