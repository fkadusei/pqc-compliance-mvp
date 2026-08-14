package worker

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
)

func TestFileTokenSourceLoadsAndRotatesPrivateToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	first := strings.Repeat("a", 40)
	if err := os.WriteFile(path, []byte(first+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := NewFileTokenSource(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := source(context.Background())
	if err != nil || got != first {
		t.Fatalf("first token length=%d error=%v", len(got), err)
	}
	second := strings.Repeat("b", 48)
	if err := os.WriteFile(path, []byte(second), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = source(context.Background())
	if err != nil || got != second {
		t.Fatalf("rotated token length=%d error=%v", len(got), err)
	}
}

func TestFileTokenSourceRejectsUnsafeOrMalformedFiles(t *testing.T) {
	directory := t.TempDir()
	public := filepath.Join(directory, "public-token")
	if err := os.WriteFile(public, []byte(strings.Repeat("x", 40)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileTokenSource(public); err == nil {
		t.Fatal("public token file accepted")
	}
	short := filepath.Join(directory, "short-token")
	if err := os.WriteFile(short, []byte("too-short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileTokenSource(short); err == nil {
		t.Fatal("short token accepted")
	}
	spaced := filepath.Join(directory, "spaced-token")
	if err := os.WriteFile(spaced, []byte(strings.Repeat("x", 32)+" y"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileTokenSource(spaced); err == nil {
		t.Fatal("token containing whitespace accepted")
	}
}

func TestDevelopmentFileHybridSignerLoadsExactSeeds(t *testing.T) {
	path := writeDevelopmentSigningFile(t, false)
	signer, err := NewDevelopmentFileHybridSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	refs := signer.Signers()
	if refs != execution.HybridSignatureKeyRefs("ml-dev-001", "ed-dev-001") {
		t.Fatalf("signers=%+v", refs)
	}
}

func TestDevelopmentFileHybridSignerFailsClosedWithoutLeakingSeed(t *testing.T) {
	path := writeDevelopmentSigningFile(t, true)
	_, err := NewDevelopmentFileHybridSigner(path)
	if err == nil {
		t.Fatal("unknown signing field accepted")
	}
	if strings.Contains(err.Error(), "AQEBAQ") {
		t.Fatalf("error leaked seed material: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDevelopmentFileHybridSigner(path); err == nil {
		t.Fatal("public signing file accepted")
	}
}

func writeDevelopmentSigningFile(t *testing.T, unknown bool) string {
	t.Helper()
	mlSeed := make([]byte, mldsa65.SeedSize)
	edSeed := make([]byte, ed25519.SeedSize)
	for index := range mlSeed {
		mlSeed[index] = 1
	}
	for index := range edSeed {
		edSeed[index] = 2
	}
	extra := ""
	if unknown {
		extra = `,"unexpected":true`
	}
	body := fmt.Sprintf(`{"schema_version":"1.0.0","ml_dsa_65":{"key_id":"ml-dev-001","seed_base64":%q},"ed25519":{"key_id":"ed-dev-001","seed_base64":%q}%s}`,
		base64.StdEncoding.EncodeToString(mlSeed), base64.StdEncoding.EncodeToString(edSeed), extra)
	path := filepath.Join(t.TempDir(), "signer.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
