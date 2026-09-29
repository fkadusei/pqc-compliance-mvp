package manifest

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/scanner"
)

func TestNPMLockRecordedVersionsAreSeparateAndMinimized(t *testing.T) {
	for _, version := range []int{2, 3} {
		body := fmt.Sprintf(`{"lockfileVersion":%d,"packages":{"":{"name":"fixture"},"node_modules/jose":{"version":"6.0.0","resolved":"https://user:LOCK-SECRET-CANARY@registry.invalid/pkg","integrity":"LOCK-SECRET-CANARY","hasInstallScript":true},"node_modules/parent/node_modules/jose":{"version":"5.9.0","dev":true},"node_modules/@noble/curves":{"version":"1.9.0-beta.1","optional":true},"node_modules/express":{"version":"5.0.0"}}}`, version)
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		r := (Scanner{}).Scan(t.Context(), scanner.Target{Path: root})
		if len(r.Errors) != 0 || len(r.Findings) != 0 || len(r.Components) != 3 || r.Coverage.ManifestsAnalyzed != 1 {
			t.Fatalf("lock inventory failed: %+v", r.Coverage)
		}
		out, _ := json.Marshal(r)
		if strings.Contains(string(out), "LOCK-SECRET-CANARY") || strings.Contains(string(out), "registry.invalid") {
			t.Fatal("discarded registry metadata leaked")
		}
		for _, c := range r.Components {
			if c.Type != "crypto-library-lock-entry" || len(c.Algorithms) != 0 || c.Path != "package-lock.json" || !strings.HasPrefix(c.DependencyType, "lockfile") {
				t.Fatal("lock declaration became usage evidence")
			}
		}
		for i := 0; i < 10; i++ {
			again := (Scanner{}).Scan(t.Context(), scanner.Target{Path: root})
			if !reflect.DeepEqual(r, again) {
				t.Fatal("nondeterministic lock inventory")
			}
		}
		if r.Components[1].Name != "jose" || r.Components[1].Version != "5.9.0" || r.Components[2].Version != "6.0.0" {
			t.Fatal("multiple locked versions were collapsed or reordered")
		}
	}
}

func TestNPMLockRejectsAmbiguityWithoutRawErrors(t *testing.T) {
	for _, body := range []string{
		string([]byte{0xff}),
		`{"lockfileVersion":1,"packages":{}}`,
		`{"lockfileVersion":4,"packages":{}}`,
		`{"lockfileVersion":3,"packages":null}`,
		`{"LockfileVersion":3,"packages":{}}`,
		`{"lockfileVersion":3,"packages":{"node_modules/jose":{"Version":"6.0.0"}}}`,
		`{"lockfileVersion":3,"packages":{"":{"link":true}}}`,
		`{"lockfileVersion":3,"packages":{},"packages":{}}`,
		`{"lockfileVersion":3,"packages":{"node_modules/jose":{"version":"6.0.0","version":"5.0.0"}}}`,
		`{"lockfileVersion":3,"packages":{"../node_modules/jose":{"version":"6.0.0"}}}`,
		`{"lockfileVersion":3,"packages":{"node_modules/jose":{"link":true,"resolved":"file:LOCK-SECRET-CANARY"}}}`,
		`{"lockfileVersion":3,"packages":{"packages/workspace":{"version":"6.0.0"}}}`,
		`{"lockfileVersion":3,"packages":{"node_modules/jose":{"version":"6.0.0"},"packages/workspace":{"version":"1.0.0"}}}`,
		`{"lockfileVersion":3,"packages":{"node_modules/jose":{"version":"https://LOCK-SECRET-CANARY"}}}`,
		`{"lockfileVersion":3,"packages":{"node_modules/jose":{"version":"6.0.0","dev":null}}}`,
		`{"lockfileVersion":3,"packages":{"node_modules/jose":{"name":"different","version":"6.0.0"}}}`,
		`{"lockfileVersion":3,"packages":{"node_modules/jose":{}}}`,
		`{"lockfileVersion":3,"packages":{}} {}`,
		`{"note":"-----BEGIN PRIVATE KEY----- LOCK-SECRET-CANARY","lockfileVersion":3,"packages":{}}`,
		`{"lockfileVersion":3,"packages":{},"deep":` + strings.Repeat("[", 65) + `0` + strings.Repeat("]", 65) + `}`,
	} {
		deps, err := parseNPMLock(t.Context(), strings.NewReader(body))
		if err != errNPMLock || len(deps) != 0 || strings.Contains(err.Error(), "CANARY") {
			t.Fatal("ambiguous lock data accepted or leaked")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := parseNPMLock(ctx, strings.NewReader(`{"lockfileVersion":3,"packages":{}}`)); err == nil {
		t.Fatal("cancellation ignored")
	}
	if _, err := parseNPMLock(t.Context(), strings.NewReader(strings.Repeat(" ", int(maxManifestBytes)+1))); err == nil {
		t.Fatal("byte limit ignored")
	}
}

func TestNPMLockVersionAndPathBoundaries(t *testing.T) {
	deps, err := parseNPMLock(t.Context(), strings.NewReader(`{"lockfileVersion":3,"packages":{"node_modules/jose":{"version":"6.0.0","Version":"1.0.0"}}}`))
	if err != nil || len(deps) != 1 || deps[0].Version != "6.0.0" {
		t.Fatal("noncanonical metadata overrode the exact npm field")
	}
	for _, v := range []string{"1.2.3", "0.0.1", "1.2.3-beta.1+build.001"} {
		if !validLockVersion(v) {
			t.Fatal("valid pinned version rejected")
		}
	}
	for _, v := range []string{"^1.2.3", "file:foo", "1.2", "01.2.3", "1.2.3-01", "1.2.3+", "1.2.3\nCANARY"} {
		if validLockVersion(v) {
			t.Fatal("unsupported version accepted")
		}
	}
	for _, p := range []string{"/node_modules/jose", "node_modules/../jose", "node_modules/@scope", "node_modules/jose/extra", "node_modules\\jose", "C:/node_modules/jose"} {
		if _, ok := lockPackageName(p); ok {
			t.Fatal("unsupported location accepted")
		}
	}
}

func TestDirectManifestOpaqueReferencesAndErrorsDoNotLeak(t *testing.T) {
	for name, body := range map[string]string{
		"package.json": `{"dependencies":{"jose":"https://user:MANIFEST-CANARY@registry.invalid/pkg"}}`,
		"package.JSON": `{"dependencies":{"@noble/https://MANIFEST-CANARY":"1.0.0"}}`,
		"PACKAGE.json": `{"dependencies":{"jose":"-----BEGIN PRIVATE KEY----- MANIFEST-CANARY"}}`,
		"pom.xml":      `<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>&MANIFEST-CANARY;</version></dependency></dependencies></project>`,
		"POM.xml":      `<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.81</version><scope>https://MANIFEST-CANARY</scope></dependency></dependencies></project>`,
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			r := (Scanner{}).Scan(t.Context(), scanner.Target{Path: root})
			out, _ := json.Marshal(r)
			if len(r.Components) != 0 || r.Coverage.ManifestsFailed != 1 || strings.Contains(string(out), "MANIFEST-CANARY") {
				t.Fatal("unsafe manifest reference/error escaped")
			}
		})
	}
}

func TestManifestWildcardNamesAndScopeCannotCarryReferences(t *testing.T) {
	for _, dep := range []dependency{
		{Name: "@noble/https://user:CANARY@host", Ecosystem: "npm", Version: "1.0.0", Scope: "runtime"},
		{Name: "org.bouncycastle:http://CANARY", Ecosystem: "maven", Version: "1.0.0", Scope: "compile"},
		{Name: "pqcrypto-https://CANARY", Ecosystem: "cargo", Version: "1.0.0", Scope: "runtime"},
		{Name: "org.bouncycastle:bcprov", Ecosystem: "maven", Version: "1.0.0", Scope: "https://CANARY"},
	} {
		if safeDeclaredName(dep.Ecosystem, dep.Name) && safeDependencyScope(dep) {
			t.Fatal("opaque reference admitted to metadata")
		}
	}
}

func TestNPMLockPackageAndParserBudgets(t *testing.T) {
	for _, count := range []int{maxLockCryptoRecords, maxLockCryptoRecords + 1} {
		var b strings.Builder
		b.WriteString(`{"lockfileVersion":3,"packages":{`)
		for i := 0; i < count; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"node_modules/p%d/node_modules/jose":{"version":"1.0.%d"}`, i, i)
		}
		b.WriteString(`}}`)
		deps, err := parseNPMLock(t.Context(), strings.NewReader(b.String()))
		if (err == nil) != (count == maxLockCryptoRecords) || (err != nil && len(deps) != 0) {
			t.Fatal("crypto-record budget did not fail atomically")
		}
	}
	for _, count := range []int{maxLockPackages, maxLockPackages + 1} {
		var b strings.Builder
		b.WriteString(`{"lockfileVersion":3,"packages":{`)
		for i := 0; i < count; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"node_modules/p%d":{}`, i)
		}
		b.WriteString(`}}`)
		_, err := parseNPMLock(t.Context(), strings.NewReader(b.String()))
		if (err == nil) != (count == maxLockPackages) {
			t.Fatal("package budget boundary changed")
		}
	}
	budget := 1
	if consumeUniqueJSON(t.Context(), json.NewDecoder(strings.NewReader(`{"a":1}`)), 0, &budget) == nil {
		t.Fatal("parser budget ignored")
	}
}

func FuzzNPMLockMetadata(f *testing.F) {
	f.Add([]byte(`{"lockfileVersion":3,"packages":{"node_modules/jose":{"version":"6.0.0"}}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 64*1024 {
			t.Skip()
		}
		_, err := parseNPMLock(t.Context(), strings.NewReader(string(body)))
		if err != nil && err != errNPMLock {
			t.Fatal("raw error escaped")
		}
	})
}
