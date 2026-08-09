package repository

import (
	"context"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/scanner"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFixtures(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("..", "..", "..", "testdata", "repositories")
	r := Scanner{DB: db}.Scan(context.Background(), scanner.Target{Path: root})
	want := map[string]bool{"RSA": false, "ECC/ECDSA/ECDH/X25519": false, "AES-GCM": false, "ML-KEM": false, "ML-DSA": false}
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
	if r.Findings[0].Evidence != "key = r.generate_private_key(key_size=2048)" {
		t.Fatalf("evidence was rewritten: %q", r.Findings[0].Evidence)
	}
	if !sliceContains(r.Findings[0].SemanticFacts, "rsa.generate_private_key") {
		t.Fatalf("missing canonical fact: %+v", r.Findings[0])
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
