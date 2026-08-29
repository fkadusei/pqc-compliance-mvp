package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/app"
)

func TestWebVersionAndUsage(t *testing.T) {
	var output bytes.Buffer
	if err := run(t.Context(), []string{"version"}, &output, &output); err != nil || strings.TrimSpace(output.String()) != app.Version {
		t.Fatalf("version output=%q error=%v", output.String(), err)
	}
	if err := run(t.Context(), nil, &output, &output); err == nil || !strings.Contains(err.Error(), "pqcscan-web run --config") {
		t.Fatalf("usage error=%v", err)
	}
}

func TestWebConfigLoadsStrictNonSecretEvaluationContract(t *testing.T) {
	config := validFileConfig(t)
	path := writeConfig(t, config)
	loaded, err := loadConfig(path)
	if err != nil || loaded.PublicOrigin != config.PublicOrigin {
		t.Fatalf("loaded=%+v error=%v", loaded, err)
	}
	body, _ := json.Marshal(config)
	var object map[string]any
	_ = json.Unmarshal(body, &object)
	object["client_secret"] = "forbidden"
	unknown, _ := json.Marshal(object)
	unknownPath := filepath.Join(t.TempDir(), "unknown.json")
	if err := os.WriteFile(unknownPath, unknown, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(unknownPath); err == nil {
		t.Fatal("secret/unknown field accepted")
	}
	config.Mode = "production"
	if _, err := loadConfig(writeConfig(t, config)); err == nil {
		t.Fatal("production selected evaluation composition")
	}
}

func TestWebConfigRejectsSubstitutedAuthorityAndUnsafeTransport(t *testing.T) {
	for name, mutate := range map[string]func(*fileConfig){
		"non-loopback listener":    func(value *fileConfig) { value.ListenAddress = "0.0.0.0:8443" },
		"redirect substitution":    func(value *fileConfig) { value.OIDC.RedirectURI = "https://127.0.0.1:8443/substituted" },
		"unsigned id token":        func(value *fileConfig) { value.OIDC.SupportedSigningAlgorithms = []string{"none"} },
		"unsorted roles":           func(value *fileConfig) { value.Governance.Roles = []string{"security-analyst", "organization-admin"} },
		"remote plaintext control": func(value *fileConfig) { value.ControlPlane.BaseURL = "http://control.example.test" },
	} {
		t.Run(name, func(t *testing.T) {
			config := validFileConfig(t)
			mutate(&config)
			if validateFileConfig(config) == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}

func TestWebConfigAcceptsOnlyClosedLocalIdentityProfile(t *testing.T) {
	config := validFileConfig(t)
	config.IdentityProfile = localIdentityProfile
	config.OIDC = oidcFileConfig{}
	config.Governance = governanceFileConfig{}
	config.LocalIdentity = localIdentityFileConfig{OrganizationID: config.ControlPlane.OrganizationID, FormTTLSeconds: 300, MaximumPendingForms: 32, MaximumConcurrent: 4}
	config.Session.IntentTTLSeconds = 0
	config.Session.MaximumPendingIntents = 0
	config.Session.MaximumCustodyEntries = 0
	if err := validateFileConfig(config); err != nil {
		t.Fatalf("local profile rejected: %v", err)
	}
	if loaded, err := loadConfig(writeConfig(t, config)); err != nil || loaded.IdentityProfile != localIdentityProfile {
		t.Fatalf("local profile did not round trip: loaded=%+v error=%v", loaded, err)
	}
	config.OIDC.ClientID = "mixed-provider"
	if err := validateFileConfig(config); err == nil {
		t.Fatal("local profile accepted OIDC configuration")
	}
	config.OIDC = oidcFileConfig{}
	config.LocalIdentity.OrganizationID = "substituted-org"
	if err := validateFileConfig(config); err == nil {
		t.Fatal("local profile accepted organization substitution")
	}
}

func TestLocalRuntimeSecretsDoNotRequireOrReadOIDCSecret(t *testing.T) {
	t.Setenv("PQC_WEB_POSTGRES_DSN", "postgres-evaluation-dsn")
	t.Setenv("PQC_WEB_CONTROL_PLANE_BEARER", strings.Repeat("c", 48))
	t.Setenv("PQC_WEB_PLATFORM_CONTROL_PLANE_BEARER", strings.Repeat("p", 48))
	t.Setenv("PQC_WEB_OIDC_CLIENT_SECRET", " should-not-be-read ")
	secrets, err := loadRuntimeSecrets(fileConfig{IdentityProfile: localIdentityProfile})
	if err != nil || secrets.OIDCClientSecret.Reveal() != "" || secrets.PostgresDSN == "" || secrets.PlatformControlPlaneToken.Reveal() == "" {
		t.Fatalf("local secrets=%+v error=%v", secrets, err)
	}
	t.Setenv("PQC_WEB_PLATFORM_CONTROL_PLANE_BEARER", strings.Repeat("c", 48))
	if _, err := loadRuntimeSecrets(fileConfig{IdentityProfile: localIdentityProfile}); err == nil {
		t.Fatal("organization and tenant-free readers accepted one shared credential")
	}
	t.Setenv("PQC_WEB_PLATFORM_CONTROL_PLANE_BEARER", strings.Repeat("p", 48))
	t.Setenv("PQC_WEB_OIDC_CLIENT_SECRET", "")
	if _, err := loadRuntimeSecrets(fileConfig{IdentityProfile: oidcIdentityProfile}); err == nil {
		t.Fatal("OIDC profile accepted missing client secret")
	}
}

func validFileConfig(t *testing.T) fileConfig {
	t.Helper()
	root, _ := filepath.EvalSymlinks(t.TempDir())
	return fileConfig{SchemaVersion: webConfigSchemaVersion, Mode: "evaluation", IdentityProfile: oidcIdentityProfile, ListenAddress: "127.0.0.1:8443", PublicOrigin: "https://127.0.0.1:8443",
		Static: staticFileConfig{Directory: root, MaximumFiles: 512, MaximumFileBytes: 4 << 20, MaximumTotalBytes: 16 << 20},
		TLS:    serverTLSFileConfig{CertificateFile: filepath.Join(root, "web.pem"), PrivateKeyFile: filepath.Join(root, "web-key.pem")},
		OIDC: oidcFileConfig{Issuer: "https://id.example.test", AuthorizationEndpoint: "https://id.example.test/authorize", TokenEndpoint: "https://id.example.test/token", JWKSURI: "https://id.example.test/jwks",
			ClientID: "pqcscan-local", RedirectURI: "https://127.0.0.1:8443/auth/callback", Scopes: []string{"openid", "profile"}, SupportedSigningAlgorithms: []string{"RS256"}, AuthenticationStrength: "AAL2",
			ServerCAFile: filepath.Join(root, "ca.pem"), ServerName: "id.example.test", RequestTimeoutSeconds: 5},
		ControlPlane: controlPlaneFileConfig{BaseURL: "http://127.0.0.1:8080", OrganizationID: "org-001", AllowPlaintextLoopback: true, RequestTimeoutSeconds: 5, MaximumBodyBytes: 2 << 20},
		Governance:   governanceFileConfig{ProviderSubject: "provider-user-001", ApplicationSubject: "user-001", Roles: []string{"security-analyst"}, RevocationVersion: 1},
		Session:      sessionFileConfig{IntentTTLSeconds: 300, IdleTTLSeconds: 1800, AbsoluteTTLSeconds: 28800, MaximumPendingIntents: 32, MaximumCustodyEntries: 32}}
}

func writeConfig(t *testing.T, config fileConfig) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "web.json")
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
