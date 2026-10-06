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
	if call.Detector != "python-tree-sitter-v4" || !containsFact(call.Facts, "rsa.generate_private_key", "key_size=3072") {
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
		if got := ForSource("fixture.py", []byte(source)).Analyze(1, "# comment"); got.Detector != "python-lexical-v2" {
			t.Fatalf("fallback detector=%s", got.Detector)
		}
	}
}

func TestNativePythonInertStringsAndFStringExpression(t *testing.T) {
	source := "from cryptography.hazmat.primitives.asymmetric import rsa\n" +
		"note = \"rsa.generate_private_key(key_size=1024) PQC_PY_STRING_CANARY_5198\"\n" +
		"display = f\"migration: rsa.generate_private_key(key_size=1024)\"\n" +
		"key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n" +
		"label = f\"{rsa.generate_private_key(public_exponent=65537, key_size=3072)}\"\n" +
		"log(\"rsa.generate_private_key(key_size=1024) PQC_PY_STRING_CANARY_5198\")\n"
	a, ok := newNativePythonAnalyzer([]byte(source))
	if !ok {
		t.Fatal("valid native Python source rejected")
	}
	for _, line := range []int{2, 3, 6} {
		got := a.Analyze(line, "")
		if strings.Contains(got.Searchable, "rsa.generate_private_key") || strings.Contains(strings.Join(got.Facts, " "), "PQC_PY_STRING_CANARY_5198") {
			t.Fatalf("inert quoted source entered native evidence on line %d: %+v", line, got)
		}
	}
	for line, size := range map[int]string{4: "2048", 5: "3072"} {
		got := a.Analyze(line, "")
		if !containsFact(got.Facts, "rsa.generate_private_key", "key_size="+size) {
			t.Fatalf("real native call lost at line %d: %+v", line, got)
		}
	}
}
