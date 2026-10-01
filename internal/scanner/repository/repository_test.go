package repository

import (
	"context"
	"encoding/json"
	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOperationAwareFixtureCollectsOnlyBoundedSecurityContexts(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("..", "..", "..", "testdata", "repositories", "operation-aware")
	result := (Scanner{DB: db}).Scan(context.Background(), scanner.Target{Path: root})
	if len(result.Errors) != 0 || len(result.Findings) != 6 {
		t.Fatalf("operation-aware fixture result=%+v", result)
	}
	counts := map[string]int{}
	for _, finding := range result.Findings {
		counts[finding.RuleID]++
		if strings.Contains(finding.Evidence, "simulationValue") {
			t.Fatal("unrelated simulation PRNG use became a security finding")
		}
	}
	want := map[string]int{"sha1": 1, "pbkdf2": 2, "insecure-rng": 1, "static-nonce": 1, "hmac": 1}
	for ruleID, count := range want {
		if counts[ruleID] != count {
			t.Errorf("rule %s count=%d, want %d; all=%v", ruleID, counts[ruleID], count, counts)
		}
	}
	evaluated := (classical.NISTBaseline{}).Evaluate(result.Findings, result.Coverage, len(result.Errors))
	if evaluated.Classical.Status != model.Red || evaluated.Standards.Status != model.Red {
		t.Fatalf("weak operation fixture posture=%+v %+v", evaluated.Classical, evaluated.Standards)
	}
}

func TestPrivateKeyContainersAreMarkerOnly(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	canary := "PQC-CONTAINER-CANARY-RSA-PRIVATE-CONTENT"
	for _, name := range []string{"identity.p12", "signing.pfx", "service.pkcs12", "trust.jks", "legacy.keystore"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(canary+"\x00\xff"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	if len(r.Errors) != 0 || len(r.Findings) != 5 || r.Coverage.FilesScanned != 5 {
		t.Fatalf("unexpected container result: %+v", r)
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), canary) {
		t.Fatal("private-key container content leaked into result")
	}
	for _, finding := range r.Findings {
		if finding.Detector != "key-container-extension-v1" || finding.EvidenceKind != "marker" || finding.Location.Line != 0 {
			t.Fatalf("unexpected container finding: %+v", finding)
		}
		if finding.Algorithm != "Cryptographic key container (content not inspected)" {
			t.Fatalf("container finding did not explain its inspection boundary: %+v", finding)
		}
		if finding.Evidence != "Cryptographic key container detected by file type. Its content was deliberately not opened, decrypted, or collected." {
			t.Fatalf("container evidence did not explain its inspection boundary: %+v", finding)
		}
	}
}

func TestFixtures(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("..", "..", "..", "testdata", "repositories")
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	want := map[string]bool{"RSA": false, "ECC/ECDSA/ECDH/X25519": false, "AES-GCM": false, "ML-KEM": false, "ML-DSA": false, "DES": false, "MD5": false, "SHA-1": false, "AES-ECB": false}
	for _, f := range r.Findings {
		want[f.Algorithm] = true
		if strings.Contains(strings.ToUpper(f.Evidence), "PRIVATE KEY") {
			t.Fatal("private-key marker leaked into evidence")
		}
		if f.Detector == "" || f.EvidenceKind == "" {
			t.Fatalf("finding lacks detector provenance: %+v", f)
		}
	}
	for a, found := range want {
		if !found {
			t.Errorf("missing %s fixture detection", a)
		}
	}
}

func TestEscapingSymlinkIsRejected(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside.py")
	if err := os.WriteFile(outside, []byte("rsa.generate_private_key(key_size=2048)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape.py")); err != nil {
		t.Fatal(err)
	}
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	if len(r.Findings) != 0 {
		t.Fatalf("escape produced findings: %+v", r.Findings)
	}
	if len(r.Errors) != 1 || !strings.Contains(r.Errors[0].Message, "escapes authorized") {
		t.Fatalf("expected escape error, got %+v", r.Errors)
	}
}

func TestAliasedPythonCallProducesSemanticFinding(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	source := "from cryptography.hazmat.primitives.asymmetric import rsa as r\nkey = r.generate_private_key(key_size=2048)\n"
	if err := os.WriteFile(filepath.Join(root, "alias.py"), []byte(source), 0644); err != nil {
		t.Fatal(err)
	}
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	if len(r.Findings) != 1 || r.Findings[0].Algorithm != "RSA" {
		t.Fatalf("expected one RSA finding, got %+v", r.Findings)
	}
	wantEvidence := "key = r.generate_private_key(key_size=2048)"
	if r.Findings[0].Detector == "python-tree-sitter-v3" {
		wantEvidence = "rsa.generate_private_key(key_size=2048)"
	}
	if r.Findings[0].Evidence != wantEvidence || r.Findings[0].Location.File != "alias.py" || r.Findings[0].Location.Line != 2 {
		t.Fatalf("unexpected evidence/provenance: %q", r.Findings[0].Evidence)
	}
	if !sliceContains(r.Findings[0].SemanticFacts, "rsa.generate_private_key") {
		t.Fatalf("missing canonical fact: %+v", r.Findings[0])
	}
}

func TestJavaAndJavaScriptSemanticFindings(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	java := "import java.security.KeyPairGenerator;\nclass A { Object k() throws Exception { return KeyPairGenerator.getInstance(\n\"RSA\"); } }\n"
	javascript := "import { generateKeyPairSync as makePair } from \"node:crypto\";\nconst pair = makePair(\n\"rsa\", { modulusLength: 2048 });\n"
	if err := os.WriteFile(filepath.Join(root, "Service.java"), []byte(java), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "service.js"), []byte(javascript), 0644); err != nil {
		t.Fatal(err)
	}
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	want := map[string]bool{"java": false, "javascript": false}
	for _, finding := range r.Findings {
		if finding.Algorithm != "RSA" {
			continue
		}
		switch finding.Detector {
		case "java-tree-sitter-v2", "java-lexical-v2":
			want["java"] = true
		case "javascript-tree-sitter-v1", "javascript-lexical-v1":
			want["javascript"] = true
		}
	}
	for detector, found := range want {
		if !found {
			t.Fatalf("missing RSA finding from %s: %+v", detector, r.Findings)
		}
	}
}

func TestCAndCppOpenSSLSemanticFindings(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	cSource := `#include <openssl/evp.h>
EVP_PKEY_CTX *ctx(void) { return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL); }
`
	cppSource := `#include <openssl/evp.h>
EVP_CIPHER *cipher() { return EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr); }
`
	if err := os.WriteFile(filepath.Join(root, "keys.c"), []byte(cSource), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cipher.cpp"), []byte(cppSource), 0644); err != nil {
		t.Fatal(err)
	}
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	want := map[string]bool{"RSA": false, "AES-GCM": false}
	for _, finding := range r.Findings {
		if _, tracked := want[finding.Algorithm]; tracked {
			want[finding.Algorithm] = true
			native := finding.Confidence == "HIGH" && (finding.Detector == "c-tree-sitter-v1" || finding.Detector == "cpp-tree-sitter-v1")
			fallback := finding.Confidence == "MEDIUM" && finding.Detector == "c-family-lexical-v1"
			if !native && !fallback {
				t.Fatalf("OpenSSL finding has unexpected detector provenance: %+v", finding)
			}
		}
	}
	for algorithm, found := range want {
		if !found {
			t.Fatalf("missing %s OpenSSL finding: %+v", algorithm, r.Findings)
		}
	}
}

func TestCSharpSemanticFindings(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	source := `using System.Security.Cryptography;
class Service {
  byte[] Sign(byte[] data) {
    using var rsa = RSA.Create();
    return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
  }
  object Cipher(byte[] key) { return new AesGcm(key); }
}
`
	if err := os.WriteFile(filepath.Join(root, "Service.cs"), []byte(source), 0644); err != nil {
		t.Fatal(err)
	}
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	want := map[string]bool{"RSA": false, "AES-GCM": false}
	for _, finding := range r.Findings {
		if _, tracked := want[finding.Algorithm]; tracked {
			want[finding.Algorithm] = true
			native := finding.Detector == "csharp-tree-sitter-v2" && finding.Confidence == "HIGH"
			fallback := finding.Detector == "csharp-lexical-v2" && finding.Confidence == "MEDIUM"
			if !native && !fallback {
				t.Fatalf("C# finding has unexpected detector provenance: %+v", finding)
			}
		}
	}
	for algorithm, found := range want {
		if !found {
			t.Fatalf("missing %s C# finding: %+v", algorithm, r.Findings)
		}
	}
}

func TestCommentOnlyCryptoProducesNoFindings(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	files := map[string]string{
		"openssl.cnf": "# X25519MLKEM768 is planned, not configured\n",
		"legacy.c":    "/* EVP_PKEY_RSA migration note */\nint main(void) { return 0; }\n",
		"Service.cs":  "// RSA.Create() example only\nclass Service {}\n",
		"future.rs":   "// Kyber and Dilithium are roadmap notes\nfn main() {}\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	if len(r.Findings) != 0 {
		t.Fatalf("comment-only crypto produced findings: %+v", r.Findings)
	}
}

func TestMultilineSemanticCallDeduplicatesLiteralObservation(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	source := "import javax.crypto.Cipher;\nclass Service { Object cipher() throws Exception { return Cipher.getInstance(\n\"AES/GCM/NoPadding\"\n); } }\n"
	if err := os.WriteFile(filepath.Join(root, "Service.java"), []byte(source), 0644); err != nil {
		t.Fatal(err)
	}
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	if len(r.Findings) != 1 {
		t.Fatalf("expected one distinct crypto use, got %+v", r.Findings)
	}
	finding := r.Findings[0]
	if finding.Location.Line != 2 {
		t.Fatalf("expected semantic call as the primary observation, got %+v", finding)
	}
	if finding.Detector == "java-tree-sitter-v2" && len(finding.Locations) != 0 {
		t.Fatalf("native semantic parsing should not emit a duplicate literal observation: %+v", finding)
	}
	if finding.Detector == "java-lexical-v2" && (len(finding.Locations) != 2 || finding.Locations[0].Line != 2 || finding.Locations[1].Line != 3) {
		t.Fatalf("lexical fallback should retain both grouped locations: %+v", finding)
	}
	if len(finding.SemanticFacts) == 0 || finding.EvidenceKind != "code" {
		t.Fatalf("semantic evidence was not preferred: %+v", finding)
	}
}

func TestSeparateSemanticCallsRemainSeparate(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	source := "import javax.crypto.Cipher;\nclass Service { void c() throws Exception {\nCipher.getInstance(\"AES/GCM/NoPadding\");\nCipher.getInstance(\"AES/GCM/NoPadding\");\n} }\n"
	if err := os.WriteFile(filepath.Join(root, "Service.java"), []byte(source), 0644); err != nil {
		t.Fatal(err)
	}
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	if len(r.Findings) != 2 || r.Findings[0].Location.Line == r.Findings[1].Location.Line {
		t.Fatalf("separate calls were collapsed: %+v", r.Findings)
	}
}

func TestDeduplicationStableAcrossInputOrder(t *testing.T) {
	semantic := model.Finding{ID: "semantic", RuleID: "aes-gcm", Use: "encryption", Location: model.Location{File: "a.java", Line: 4}, Evidence: "Cipher.getInstance(", SemanticFacts: []string{`Cipher.getInstance("AES/GCM/NoPadding")`}}
	literal := model.Finding{ID: "literal", RuleID: "aes-gcm", Use: "encryption", Location: model.Location{File: "a.java", Line: 5}, Evidence: `"AES/GCM/NoPadding"`}
	forward := deduplicateFindings([]model.Finding{semantic, literal})
	reverse := deduplicateFindings([]model.Finding{literal, semantic})
	if len(forward) != 1 || len(reverse) != 1 || forward[0].ID != reverse[0].ID || forward[0].Location != reverse[0].Location {
		t.Fatalf("deduplication depends on input order: forward=%+v reverse=%+v", forward, reverse)
	}
}

func sliceContains(values []string, part string) bool {
	for _, v := range values {
		if strings.Contains(v, part) {
			return true
		}
	}
	return false
}

func TestBinaryAndOversizedFilesFailClosed(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "binary.py"), []byte{'r', 's', 'a', 0, 'x'}, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "large.py"), make([]byte, maxFileBytes+1), 0644); err != nil {
		t.Fatal(err)
	}
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	if len(r.Findings) != 0 || r.Coverage.FilesFailed != 2 || len(r.Errors) != 2 {
		t.Fatalf("unexpected bounded scan result: %+v", r)
	}
	joined := r.Errors[0].Message + " " + r.Errors[1].Message
	if !strings.Contains(joined, "binary content") || !strings.Contains(joined, "exceeds") {
		t.Fatalf("missing limit errors: %+v", r.Errors)
	}
}

func TestScanFileAllocationBudget(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	source := strings.Repeat("value = 1\n", 4096)
	allocs := testing.AllocsPerRun(5, func() {
		findings, scanErr := (Scanner{DB: db}).scanFile(".", "fixture.py", strings.NewReader(source), false)
		if scanErr != nil || len(findings) != 0 {
			panic("unexpected allocation-budget scan result")
		}
	})
	if allocs > 100000 {
		t.Fatalf("scan allocation budget exceeded: %.0f allocations", allocs)
	}
}

func BenchmarkScanFileMemory(b *testing.B) {
	db, err := cryptodb.Load()
	if err != nil {
		b.Fatal(err)
	}
	source := strings.Repeat("value = 1\n", 4096)
	b.ReportAllocs()
	b.SetBytes(int64(len(source)))
	for i := 0; i < b.N; i++ {
		if _, err := (Scanner{DB: db}).scanFile(".", "fixture.py", strings.NewReader(source), false); err != nil {
			b.Fatal(err)
		}
	}
}
