package manifest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/scanner"
)

func TestPackageJSONProjectsOnlyExactSafeDirectClaims(t *testing.T) {
	body := `{"name":"fixture","homepage":"https://user:MANIFEST-CANARY@example.invalid/","dependencies":{"jose":" ^6.0.0 ","express":"https://user:MANIFEST-CANARY@example.invalid/pkg"},"devDependencies":{"crypto-js":"4.2.0"},"optionalDependencies":{"@noble/curves":"~1.9.0"}}`
	got, err := parsePackageJSON(t.Context(), strings.NewReader(body))
	if err != nil || len(got) != 3 || got[0].Name != "@noble/curves" || got[0].Scope != "optional" || got[1].Name != "crypto-js" || got[1].Scope != "development" || got[2].Name != "jose" || got[2].Version != "^6.0.0" || got[2].Scope != "runtime" {
		t.Fatalf("unsafe or unordered direct projection: %+v error=%v", got, err)
	}
	encoded, _ := json.Marshal(got)
	if strings.Contains(string(encoded), "MANIFEST-CANARY") || strings.Contains(string(encoded), "https://") {
		t.Fatal("ignored metadata or unrelated URL escaped into CBOM")
	}
}

func TestPackageJSONRejectsAmbiguityWithoutPartialRecords(t *testing.T) {
	cases := map[string]string{
		"duplicate top-level":      `{"dependencies":{"jose":"6.0.0"},"dependencies":{"jose":"5.0.0"}}`,
		"duplicate package name":   `{"dependencies":{"jose":"6.0.0","jose":"5.0.0"}}`,
		"duplicate ignored object": `{"dependencies":{"jose":"6.0.0"},"scripts":{"build":"safe","build":"MANIFEST-CANARY"}}`,
		"casefold section":         `{"Dependencies":{"jose":"6.0.0"}}`,
		"casefold collision":       `{"dependencies":{"jose":"6.0.0"},"Dependencies":{"jose":"5.0.0"}}`,
		"mixed-case crypto name":   `{"dependencies":{"JOSE":"6.0.0"}}`,
		"overlapping scope":        `{"dependencies":{"jose":"6.0.0"},"optionalDependencies":{"jose":"6.0.0"}}`,
		"null section":             `{"dependencies":null}`,
		"array section":            `{"dependencies":["jose"]}`,
		"null value":               `{"dependencies":{"jose":null}}`,
		"object value":             `{"dependencies":{"jose":{"version":"6.0.0"}}}`,
		"credential URL":           `{"dependencies":{"jose":"https://user:MANIFEST-CANARY@example.invalid/pkg"}}`,
		"path reference":           `{"dependencies":{"jose":"file:../private/pkg"}}`,
		"npm alias":                `{"dependencies":{"jose":"npm:other@6.0.0"}}`,
		"template reference":       `{"dependencies":{"jose":"${MANIFEST-CANARY}"}}`,
		"unsafe whitespace":        "{\"dependencies\":{\"jose\":\"6.0.0\\nMANIFEST-CANARY\"}}",
		"private marker":           `{"dependencies":{"jose":"-----BEGIN PRIVATE KEY----- MANIFEST-CANARY"}}`,
		"trailing JSON":            `{"dependencies":{"jose":"6.0.0"}} {}`,
		"non-object":               `[1,2,3]`,
		"invalid UTF-8":            string([]byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}),
		"deep ignored value":       `{"dependencies":{"jose":"6.0.0"},"extra":` + strings.Repeat("[", 65) + `0` + strings.Repeat("]", 65) + `}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := parsePackageJSON(t.Context(), strings.NewReader(body))
			if !errors.Is(err, errNPMManifest) || len(got) != 0 || strings.Contains(err.Error(), "MANIFEST-CANARY") {
				t.Fatalf("ambiguous input escaped: %+v error=%v", got, err)
			}
		})
	}
}

func TestPackageJSONLimitsAndCancellation(t *testing.T) {
	var body strings.Builder
	body.WriteString(`{"dependencies":{`)
	for i := 0; i <= maxNPMManifestDependencies; i++ {
		if i > 0 {
			body.WriteByte(',')
		}
		fmt.Fprintf(&body, `"pkg%d":"1.0.0"`, i)
	}
	body.WriteString(`}}`)
	if _, err := parsePackageJSON(t.Context(), strings.NewReader(body.String())); !errors.Is(err, errNPMManifest) {
		t.Fatal("dependency entry budget ignored", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := parsePackageJSON(ctx, strings.NewReader(`{"dependencies":{"jose":"6.0.0"}}`)); !errors.Is(err, errNPMManifest) {
		t.Fatal("cancelled projection accepted", err)
	}
	if _, err := parsePackageJSON(t.Context(), strings.NewReader(`{"dependencies":{"jose":"6.0.0"},"padding":"`+strings.Repeat("X", int(maxManifestBytes))+`"}`)); !errors.Is(err, errNPMManifest) {
		t.Fatal("oversized direct manifest accepted", err)
	}
}

func TestScannerPackageJSONFailurePreservesCoverageAndNoClaims(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"dependencies":{"jose":"6.0.0","jose":"5.0.0"},"private_note":"MANIFEST-CANARY"}`), 0600); err != nil {
		t.Fatal(err)
	}
	result := (Scanner{}).Scan(t.Context(), scanner.Target{Path: root})
	if len(result.Components) != 0 || len(result.Findings) != 0 || len(result.Errors) != 1 || result.Coverage.ManifestsDiscovered != 1 || result.Coverage.ManifestsAnalyzed != 0 || result.Coverage.ManifestsFailed != 1 || result.Coverage.Complete() || result.Errors[0].Message != errNPMManifest.Error() {
		t.Fatalf("ambiguous manifest yielded claims: %+v", result)
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), "MANIFEST-CANARY") || strings.Contains(string(encoded), "5.0.0") {
		t.Fatal("ambiguous manifest or private metadata escaped")
	}
}
