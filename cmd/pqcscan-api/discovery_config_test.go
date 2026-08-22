package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/discovery"
)

const validHook = `{"route_id":"hook-main","organization_id":"org-a","integration_id":"github-app-a","repositories":[{"installation_id":42,"provider_repository_id":9001,"provider_repository_name":"acme/service","asset_id":"service-a","repository_id":"github:acme/service"}]}`

func TestLoadGitHubDiscoveryHooksRequiresPrivateStrictConfiguration(t *testing.T) {
	body := `{"schema_version":"3.0.0","hooks":[` + validHook + `]}`
	directory := t.TempDir()
	path := filepath.Join(directory, "github-discovery.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	hooks, err := loadGitHubDiscoveryHooks(path)
	if err != nil || len(hooks) != 1 || len(hooks[0].SecretReferences) != 0 || hooks[0].Repositories[0].AssetID != "service-a" {
		t.Fatalf("hooks=%+v error=%v", hooks, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadGitHubDiscoveryHooks(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("public discovery configuration accepted: %v", err)
	}
}

func TestLoadGitHubDiscoveryHooksRejectsLegacyInlineSecretAndSymlink(t *testing.T) {
	directory := t.TempDir()
	for name, body := range map[string]string{
		"legacy":                    `{"schema_version":"1.0.0","hooks":[{"route_id":"hook-main","organization_id":"org-a","integration_id":"github-app-a","secret_base64":"unsafe","repositories":[]}]}`,
		"schema 2 static authority": `{"schema_version":"2.0.0","hooks":[{"route_id":"hook-main","organization_id":"org-a","integration_id":"github-app-a","secret_references":[],"repositories":[]}]}`,
		"unknown":                   `{"schema_version":"3.0.0","unexpected":true,"hooks":[]}`,
		"duplicate":                 `{"schema_version":"3.0.0","hooks":[` + validHook + `,` + validHook + `]}`,
		"static secret authority":   `{"schema_version":"3.0.0","hooks":[{"route_id":"hook-main","organization_id":"org-a","integration_id":"github-app-a","secret_references":[],"repositories":[{"installation_id":42,"provider_repository_id":9001,"provider_repository_name":"acme/service","asset_id":"service-a","repository_id":"github:acme/service"}]}]}`,
	} {
		path := filepath.Join(directory, name+".json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		hooks, err := loadGitHubDiscoveryHooks(path)
		if err == nil {
			resolver, resolverErr := loadTestResolver(t, directory)
			if resolverErr == nil {
				_, err = discoveryAdapterForConfigTest(hooks, resolver)
			}
		}
		if err == nil {
			t.Fatalf("%s configuration accepted", name)
		}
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

func TestLoadDevelopmentWebhookSecretsIsStrictAndResolvable(t *testing.T) {
	directory := t.TempDir()
	resolver, err := loadTestResolver(t, directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resolver.Destroy)
	secret, err := resolver.ResolveWebhookSecret(t.Context(), "devfile://github/main/v2")
	if err != nil || string(secret) != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("secret resolution failed: %v", err)
	}
	zeroConfigBytes(secret)
}

func loadTestResolver(t *testing.T, directory string) (*discovery.DevelopmentWebhookSecretResolver, error) {
	t.Helper()
	encoded := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	body := `{"schema_version":"1.0.0","secrets":[{"reference":"devfile://github/main/v2","secret_base64":"` + encoded + `"}]}`
	path := filepath.Join(directory, "webhook-secrets.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return nil, err
	}
	return loadDevelopmentWebhookSecrets(path)
}

func discoveryAdapterForConfigTest(hooks []discovery.GitHubHook, resolver discovery.WebhookSecretResolver) (*discovery.GitHubAdapter, error) {
	return discovery.NewGitHubAdapter(hooks, resolver)
}
