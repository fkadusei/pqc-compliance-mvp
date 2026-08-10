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
	return value == "java-tree-sitter-v1" || value == "java-lexical-v1"
}

func isJavaScriptDetector(value string) bool {
	return value == "javascript-tree-sitter-v1" || value == "javascript-lexical-v1"
}

func TestInvalidCStyleSourceFallsBack(t *testing.T) {
	a := ForSource("broken.js", []byte("crypto.generateKeyPairSync(\"rsa"))
	got := a.Analyze(1, "crypto.generateKeyPairSync(\"rsa")
	if got.Detector != "pattern-fallback" {
		t.Fatalf("expected fallback for unterminated source: %+v", got)
	}
}
