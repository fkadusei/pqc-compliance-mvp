//go:build cgo

package detector

import (
	"strings"
	"testing"
)

func TestNativePythonPortableMultilineAndComments(t *testing.T) {
	source := "\"\"\"rsa.generate_private_key(key_size=1024)\"\"\"\n# ignored\nfrom cryptography.hazmat.primitives.asymmetric import rsa as r\nkey = r.generate_private_key(\n  public_exponent=65537, # key_size=1024\n  key_size=3072,\n)\n"
	a := ForSource("fixture.py", []byte(source))
	lines := strings.Split(source, "\n")
	call := a.Analyze(4, lines[3])
	if call.Detector != "python-tree-sitter-v3" || !containsFact(call.Facts, "rsa.generate_private_key", "key_size=3072") {
		t.Fatalf("native Python unavailable or multiline facts lost: %+v", call)
	}
	if a.Analyze(1, lines[0]).Searchable != "" || a.Analyze(2, lines[1]).Searchable != "" || strings.Contains(strings.Join(call.Facts, " "), "1024") {
		t.Fatal("comments or standalone documentation entered native evidence")
	}
}

func TestNativePythonInvalidAndBudgetFallback(t *testing.T) {
	for _, source := range []string{"def broken(:\n", strings.Repeat("f()\n", maxPythonCallFacts+1), "f(" + strings.Repeat("1,", maxNativeCallBytes) + ")\n"} {
		if _, ok := newNativePythonAnalyzer([]byte(source)); ok {
			t.Fatal("invalid or over-budget source accepted by native adapter")
		}
		if got := ForSource("fixture.py", []byte(source)).Analyze(1, "# comment"); got.Detector != "python-lexical-v1" {
			t.Fatalf("fallback detector=%s", got.Detector)
		}
	}
}
