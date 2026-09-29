package manifest

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/example/pqcscan/internal/scanner"
)

func TestManifestReadLimitFailsClosed(t *testing.T) {
	root := t.TempDir()
	body := append([]byte(`{"dependencies":{"jose":"1"},"padding":"`), bytes.Repeat([]byte("x"), int(maxManifestBytes))...)
	if err := os.WriteFile(filepath.Join(root, "package.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	result := (Scanner{}).Scan(context.Background(), scanner.Target{Path: root})
	if len(result.Errors) != 1 || result.Coverage.ManifestsFailed != 1 || len(result.Components) != 0 {
		t.Fatalf("oversized manifest did not fail closed: %+v", result)
	}
}

func FuzzManifestParsers(f *testing.F) {
	names := []string{"package.json", "go.mod", "requirements.txt", "pyproject.toml", "pom.xml", "service.csproj", "Cargo.toml", "build.gradle"}
	f.Add(uint8(0), []byte(`{"dependencies":{"jose":"1"}}`))
	f.Add(uint8(0), []byte(`{"dependencies":{"jose":"6.0.0","jose":"5.0.0"}}`))
	f.Add(uint8(0), []byte(`{"Dependencies":{"jose":"https://user:CANARY@example.invalid/pkg"}}`))
	f.Add(uint8(2), []byte("cryptography==45\n"))
	f.Fuzz(func(t *testing.T, selector uint8, data []byte) {
		if len(data) > int(maxManifestBytes) {
			t.Skip()
		}
		dependencies, _ := parse(names[int(selector)%len(names)], bytes.NewReader(data))
		if len(dependencies) > len(data)+1 {
			t.Fatal("parser amplified input unexpectedly")
		}
	})
}

func TestScannerInventoriesRecognizedCryptoDependencies(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod": `module example.test
require (
  golang.org/x/crypto v0.40.0
  github.com/stretchr/testify v1.10.0
)
`,
		"package.json":     `{"dependencies":{"jose":"^6.0.0","express":"^5.0.0"},"devDependencies":{"crypto-js":"4.2.0"}}`,
		"requirements.txt": "cryptography==45.0.0\nrequests==2.0.0\n",
		"pyproject.toml":   "[project]\ndependencies = [\n  \"pqcrypto>=0.3\",\n  \"flask>=3\"\n]\n",
		"pom.xml":          `<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.81</version></dependency></dependencies></project>`,
		"service.csproj":   `<Project><ItemGroup><PackageReference Include="NSec.Cryptography" Version="25.4.0" /></ItemGroup></Project>`,
		"Cargo.toml":       "[dependencies]\nring = \"0.17\"\nserde = \"1\"\n",
		"build.gradle":     "implementation 'com.google.crypto.tink:tink:1.18.0'\nimplementation 'org.slf4j:slf4j-api:2.0.0'\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result := (Scanner{}).Scan(context.Background(), scanner.Target{Path: root})
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected errors: %+v", result.Errors)
	}
	if len(result.Findings) != 0 {
		t.Fatalf("manifest declarations must not create findings: %+v", result.Findings)
	}
	if len(result.Components) != 9 {
		t.Fatalf("components=%d, want 9: %+v", len(result.Components), result.Components)
	}
	if result.Coverage.ManifestsDiscovered != 8 || result.Coverage.ManifestsAnalyzed != 8 || result.Coverage.ManifestsFailed != 0 {
		t.Fatalf("unexpected manifest coverage: %+v", result.Coverage)
	}
	for _, component := range result.Components {
		if component.Type != "crypto-library-dependency" || component.Ecosystem == "" || component.Path == "" || component.Algorithms == nil {
			t.Fatalf("incomplete component: %+v", component)
		}
	}
}

func TestMalformedStructuredManifestProducesError(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"dependencies":`), 0o600); err != nil {
		t.Fatal(err)
	}
	result := (Scanner{}).Scan(context.Background(), scanner.Target{Path: root})
	if len(result.Errors) != 1 || len(result.Components) != 0 || result.Coverage.ManifestsDiscovered != 1 || result.Coverage.ManifestsFailed != 1 {
		t.Fatalf("expected fail-closed parse result: %+v", result)
	}
}

func TestCatalogUsesExactMatchingUnlessFamilyIsExplicit(t *testing.T) {
	if recognized("npm", "joseph") || recognized("pypi", "cryptography-helper") {
		t.Fatal("catalog accepted a prefix lookalike")
	}
	if !recognized("npm", "@noble/curves") || !recognized("maven", "org.bouncycastle:bcprov-jdk18on") || !recognized("cargo", "pqcrypto-kyber") {
		t.Fatal("catalog rejected an explicit library family")
	}
}

func TestManifestSymlinkCannotEscapeRoot(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	external := filepath.Join(outside, "package.json")
	if err := os.WriteFile(external, []byte(`{"dependencies":{"jose":"1"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(root, "package.json")); err != nil {
		t.Fatal(err)
	}
	result := (Scanner{}).Scan(context.Background(), scanner.Target{Path: root})
	if len(result.Errors) != 1 || len(result.Components) != 0 || result.Coverage.ManifestsDiscovered != 1 || result.Coverage.ManifestsFailed != 1 {
		t.Fatalf("escaping symlink accepted: %+v", result)
	}
}
