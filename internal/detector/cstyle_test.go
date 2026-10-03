package detector

import "testing"

func TestJavaLexicalAnalyzerFiltersCommentsAndExtractsCalls(t *testing.T) {
	source := []byte(`import java.security.KeyPairGenerator;
// KeyPairGenerator.getInstance("RSA")
class Service {
  Object key() throws Exception {
    return KeyPairGenerator.getInstance(
      "RSA"
    );
  }
}`)
	a := ForSource("Service.java", source)
	comment := a.Analyze(2, `// KeyPairGenerator.getInstance("RSA")`)
	call := a.Analyze(5, `    return KeyPairGenerator.getInstance(`)
	if comment.Searchable != "" || comment.Kind != "syntax-filtered" {
		t.Fatalf("comment was searchable: %+v", comment)
	}
	if !isJavaDetector(call.Detector) || !containsFact(call.Facts, `KeyPairGenerator.getInstance("RSA")`) {
		t.Fatalf("missing Java call fact: %+v", call)
	}
}

func TestJavaScriptAliasAndMultilineCall(t *testing.T) {
	source := []byte(`import { generateKeyPairSync as makePair } from "node:crypto";
/* makePair("ec") */
const pair = makePair(
  "rsa",
  { modulusLength: 2048 }
);`)
	a := ForSource("service.js", source)
	comment := a.Analyze(2, `/* makePair("ec") */`)
	call := a.Analyze(3, `const pair = makePair(`)
	if comment.Searchable != "" {
		t.Fatalf("comment was searchable: %+v", comment)
	}
	if !isJavaScriptDetector(call.Detector) || !containsFact(call.Facts, `crypto.generateKeyPairSync("rsa"`, "modulusLength") {
		t.Fatalf("missing JavaScript canonical call fact: %+v", call)
	}
}

func isJavaDetector(value string) bool {
	return value == "java-tree-sitter-v4" || value == "java-lexical-v4"
}

func isJavaScriptDetector(value string) bool {
	return value == "javascript-tree-sitter-v2" || value == "javascript-lexical-v2"
}

func TestInvalidCStyleSourceFallsBack(t *testing.T) {
	a := ForSource("broken.js", []byte("crypto.generateKeyPairSync(\"rsa"))
	got := a.Analyze(1, "crypto.generateKeyPairSync(\"rsa")
	if got.Detector != "pattern-fallback" {
		t.Fatalf("expected fallback for unterminated source: %+v", got)
	}
}

func TestCAndCSharpDetectorsHavePortableFallbacks(t *testing.T) {
	tests := []struct {
		path      string
		source    string
		detectors map[string]bool
	}{
		{"keys.c", "int main(void) { return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL); }\n", map[string]bool{"c-tree-sitter-v1": true, "c-family-lexical-v1": true}},
		{"keys.cpp", "auto key() { return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr); }\n", map[string]bool{"cpp-tree-sitter-v1": true, "c-family-lexical-v1": true}},
		{"Service.cs", "class S { object Key() { return RSA.Create(); } }\n", map[string]bool{"csharp-tree-sitter-v4": true, "csharp-lexical-v4": true}},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			a := ForSource(tc.path, []byte(tc.source))
			got := a.Analyze(1, tc.source)
			if !tc.detectors[got.Detector] || len(got.Facts) == 0 {
				t.Fatalf("unexpected detector or missing portable fact: %+v", got)
			}
		})
	}
}

func TestInvalidCSharpSyntaxUsesLexicalFallback(t *testing.T) {
	source := []byte("class S { object Key() { return RSA.Create();\n")
	a := ForSource("Service.cs", source)
	got := a.Analyze(1, string(source))
	if got.Detector != "csharp-lexical-v4" || len(got.Facts) == 0 {
		t.Fatalf("expected C# lexical fallback for incomplete syntax: %+v", got)
	}
}
