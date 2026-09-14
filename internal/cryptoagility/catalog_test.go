package cryptoagility

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestCurrentCatalogIsClosedAndDefensive(t *testing.T) {
	catalog := Current()
	if err := Validate(catalog); err != nil {
		t.Fatal(err)
	}
	want := []string{"browser-authentication-intent-custody", "browser-identity-protocol", "browser-session-correlation", "browser-session-token-custody", "browser-transport",
		"directory-authentication-source-correlation", "directory-identity-protocol",
		"github-app-authentication", "github-webhook-authentication", "git-object-integrity",
		"immutable-content-digest", "local-password-verification", "local-static-credential-digest", "production-local-password-verification", "provider-credential-fingerprint", "public-certificate-evidence",
		"release-artifact-trust", "runner-result-authentication", "saml-broker-identity-protocol", "secure-randomness", "vault-web-material-custody", "vault-webhook-secret-custody",
		"workload-enrollment-fingerprint", "workload-transport"}
	sort.Strings(want)
	got := make([]string, 0, len(catalog.UseCases))
	for _, useCase := range catalog.UseCases {
		got = append(got, useCase.ID)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("crypto agility use cases=%v want=%v", got, want)
	}
	catalog.UseCases[0].Algorithms[0].ID = "changed"
	catalog.UseCases[0].CryptoImports[0] = "crypto/md5"
	operationalIndex := -1
	for index := range catalog.UseCases {
		if len(catalog.UseCases[index].OperationalSources) != 0 {
			operationalIndex = index
			catalog.UseCases[index].OperationalSources[0] = "scripts/changed.sh"
			break
		}
	}
	if operationalIndex < 0 {
		t.Fatal("catalog has no operational cryptographic source")
	}
	if Current().UseCases[0].Algorithms[0].ID == "changed" {
		t.Fatal("catalog shares mutable algorithm state")
	}
	if Current().UseCases[0].CryptoImports[0] == "crypto/md5" {
		t.Fatal("catalog shares mutable import state")
	}
	if Current().UseCases[operationalIndex].OperationalSources[0] == "scripts/changed.sh" {
		t.Fatal("catalog shares mutable operational source state")
	}
}

func TestCatalogRejectsUnsafeAlgorithmGovernance(t *testing.T) {
	mutations := map[string]func(*Catalog){
		"tenant selection":  func(catalog *Catalog) { catalog.UseCases[0].TenantSelectable = true },
		"fallback":          func(catalog *Catalog) { catalog.UseCases[0].Fallback = "legacy" },
		"unknown behavior":  func(catalog *Catalog) { catalog.UseCases[0].UnknownBehavior = "accept" },
		"missing migration": func(catalog *Catalog) { catalog.UseCases[0].MigrationPlan = "" },
		"unknown authority": func(catalog *Catalog) { catalog.UseCases[0].Authority = "tenant" },
		"duplicate algorithm": func(catalog *Catalog) {
			catalog.UseCases[0].Algorithms = append(catalog.UseCases[0].Algorithms, catalog.UseCases[0].Algorithms[0])
		},
		"unsafe source":             func(catalog *Catalog) { catalog.UseCases[0].SourceFiles = []string{"../private.go"} },
		"unsafe operational source": func(catalog *Catalog) { catalog.UseCases[0].OperationalSources = []string{"../private.sh"} },
		"unsafe browser source type": func(catalog *Catalog) {
			catalog.UseCases[0].OperationalSources = []string{"web/apps/example/src/crypto.js"}
		},
		"unsafe browser source location": func(catalog *Catalog) {
			catalog.UseCases[0].OperationalSources = []string{"web/tooling/crypto.ts"}
		},
		"duplicate operational source": func(catalog *Catalog) {
			catalog.UseCases[0].OperationalSources = []string{"scripts/example.sh", "scripts/example.sh"}
		},
		"invalid import": func(catalog *Catalog) { catalog.UseCases[0].CryptoImports = []string{"net/http"} },
		"duplicate import": func(catalog *Catalog) {
			catalog.UseCases[0].CryptoImports = append(catalog.UseCases[0].CryptoImports, catalog.UseCases[0].CryptoImports[0])
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			catalog := Current()
			mutate(&catalog)
			if Validate(catalog) == nil {
				t.Fatal("unsafe crypto agility catalog accepted")
			}
		})
	}
}

func TestRegisteredOperationalCryptoSourcesExist(t *testing.T) {
	root := repositoryRoot(t)
	covered := CoveredOperationalSources(Current())
	if got := covered["scripts/start-local-web.sh"]; len(got) != 1 || got[0] != "browser-transport" {
		t.Fatalf("local web launcher operational profile=%v", got)
	}
	if got := covered["web/apps/provider-admin/src/api.ts"]; len(got) != 1 || got[0] != "secure-randomness" {
		t.Fatalf("provider administrator browser randomness profile=%v", got)
	}
	for source := range covered {
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(source)))
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("operational cryptographic source %q is unavailable or unsafe", source)
		}
	}
}

func TestEveryProductionCryptoImportIsRegistered(t *testing.T) {
	root := repositoryRoot(t)
	covered := CoveredSourceFiles(Current())
	allowed := AllowedCryptoImports(Current())
	var missing []string
	var unreviewed []string
	seenSources := map[string]struct{}{}
	for _, top := range []string{"cmd", "internal", "deploy"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				return nil
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			imports := cryptographicImports(parsed)
			if len(imports) == 0 {
				return nil
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relative = filepath.ToSlash(relative)
			seenSources[relative] = struct{}{}
			if len(covered[relative]) == 0 {
				missing = append(missing, relative)
			}
			for _, importPath := range imports {
				if _, ok := allowed[relative][importPath]; !ok {
					unreviewed = append(unreviewed, relative+":"+importPath)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(missing)
	if len(missing) != 0 {
		t.Fatalf("production files import cryptography without a registered use case: %v", missing)
	}
	sort.Strings(unreviewed)
	if len(unreviewed) != 0 {
		t.Fatalf("production files import unreviewed cryptographic dependencies: %v", unreviewed)
	}
	var staleMappings []string
	for source := range covered {
		if _, seen := seenSources[source]; !seen {
			staleMappings = append(staleMappings, source)
		}
	}
	sort.Strings(staleMappings)
	if len(staleMappings) != 0 {
		t.Fatalf("crypto agility catalog contains stale source mappings: %v", staleMappings)
	}
}

func cryptographicImports(file *ast.File) []string {
	var imports []string
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		if isCryptographicImport(path) {
			imports = append(imports, path)
		}
	}
	sort.Strings(imports)
	return imports
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve crypto agility test path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}
