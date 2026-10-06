package detector

import (
	"strings"
	"testing"
)

func TestPythonAnalyzer(t *testing.T) {
	a := ForPath("service.py")
	cases := []struct{ raw, kind, searchable string }{
		{"\"\"\"RSA documentation", "docstring", ""},
		{"still ECDSA documentation", "docstring", ""},
		{"ends here\"\"\"", "docstring", ""},
		{"# rsa.generate_private_key()", "comment", ""},
		{"key = rsa.generate_private_key(key_size=2048) # RSA", "code", "key = rsa.generate_private_key(key_size=2048) "},
		{"algorithm = \"RS256#not-comment\"", "code", "algorithm = " + strings.Repeat(" ", len(`"RS256#not-comment"`))},
	}
	for i, tc := range cases {
		got := a.Analyze(i+1, tc.raw)
		if got.Kind != tc.kind || got.Searchable != tc.searchable {
			t.Fatalf("line %d: got kind=%q searchable=%q", i+1, got.Kind, got.Searchable)
		}
	}
}

func TestFallback(t *testing.T) {
	got := ForPath("main.go").Analyze(1, "// rsa.GenerateKey")
	if got.Detector != "pattern-fallback" || got.Confidence != "MEDIUM" {
		t.Fatalf("unexpected fallback: %+v", got)
	}
}

func TestTreeSitterPython(t *testing.T) {
	source := []byte("\"\"\"RSA docstring\"\"\"\n# ec.ECDSA comment\nfrom cryptography.hazmat.primitives.asymmetric import rsa as r\nkey = r.generate_private_key(\n    key_size=2048,\n)\n")
	a := ForSource("service.py", source)
	first := a.Analyze(1, "\"\"\"RSA docstring\"\"\"")
	call := a.Analyze(4, "key = r.generate_private_key(")
	if call.Detector != "python-tree-sitter-v4" {
		t.Skip("Tree-sitter unavailable in this build; lexical fallback active")
	}
	if first.Searchable != "" || call.Searchable == "" || len(call.Facts) < 1 || !containsFact(call.Facts, "rsa.generate_private_key", "key_size=2048") {
		t.Fatalf("unexpected tree-sitter analysis: first=%+v call=%+v", first, call)
	}
}

func containsFact(facts []string, parts ...string) bool {
	for _, f := range facts {
		ok := true
		for _, p := range parts {
			if !strings.Contains(f, p) {
				ok = false
			}
		}
		if ok {
			return true
		}
	}
	return false
}
