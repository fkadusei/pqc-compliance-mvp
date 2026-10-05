package detector

import "testing"

func TestGoASTAnalyzerAliasAndComments(t *testing.T) {
	source := []byte("package fixture\nimport crsa \"crypto/rsa\"\n// crsa.GenerateKey(fake)\nfunc f(){ crsa.GenerateKey(reader, 2048) }\n")
	a := ForSource("main.go", source)
	comment := a.Analyze(3, "// crsa.GenerateKey(fake)")
	call := a.Analyze(4, "func f(){ crsa.GenerateKey(reader, 2048) }")
	if call.Detector != "go-ast-v4" || comment.Searchable != "" || !containsFact(call.Facts, "rsa.GenerateKey", "2048") {
		t.Fatalf("unexpected Go AST analysis: comment=%+v call=%+v", comment, call)
	}
}

func TestGoASTAnalyzerPreservesCryptoAndGeneralPurposeRandIdentity(t *testing.T) {
	source := []byte("package fixture\nimport crand \"crypto/rand\"\nimport mrand \"math/rand\"\nfunc f(b []byte){ crand.Read(b); _ = mrand.Int63() }\n")
	analyzer := ForSource("main.go", source)
	line := analyzer.Analyze(4, "func f(b []byte){ crand.Read(b); _ = mrand.Int63() }")
	if !containsFact(line.Facts, "crypto/rand.Read") || !containsFact(line.Facts, "math/rand.Int63") {
		t.Fatalf("random-source identity was lost: %+v", line.Facts)
	}
}
