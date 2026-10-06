package repository

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
)

func TestGoCTRSourceRolesAndOpaqueEvidence(t *testing.T) {
	root := t.TempDir()
	source := `package sample
import c "crypto/cipher"
func f(block c.Block, iv, b []byte) {
  stream := c.NewCTR(block, []byte("IV_CANARY"))
  stream.XORKeyStream(b, []byte("DATA_CANARY"))
  _ = c.NewCTR(block, iv)
}
`
	if err := os.WriteFile(filepath.Join(root, "source.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := (Scanner{DB: db}).Scan(context.Background(), scanner.Target{Path: root})
	if len(r.Errors) != 0 || len(r.Findings) != 2 || r.Coverage.FilesScanned != 1 || r.Coverage.FilesFailed != 0 {
		t.Fatalf("CTR source observation incomplete: findings=%d coverage=%+v errors=%d", len(r.Findings), r.Coverage, len(r.Errors))
	}
	want := []struct {
		line int
		role string
	}{{4, "ctr-stream-transform-source"}, {6, "ctr-stream-construction-source"}}
	for i, f := range r.Findings {
		if f.RuleID != cryptodb.GoCTRSourceRule || f.Location.File != "source.go" || f.Location.Line != want[i].line || f.Use != want[i].role ||
			f.Detector != "go-ast-v6" || f.Algorithm != "CTR (block algorithm unresolved)" || f.Status != model.Gray || f.QuantumRisk ||
			len(f.SemanticFacts) != 1 || strings.Contains(f.Evidence+f.SemanticFacts[0], "CANARY") || !strings.Contains(f.Evidence, "direction=unknown") {
			t.Fatalf("CTR role, privacy or uncertainty changed: %+v", f)
		}
	}
	encoded, err := json.Marshal(r)
	if err != nil || strings.Contains(string(encoded), "IV_CANARY") || strings.Contains(string(encoded), "DATA_CANARY") {
		t.Fatal("CTR argument entered scanner JSON")
	}
}

func TestMalformedGoCannotLaunderCTRThroughFallback(t *testing.T) {
	root := t.TempDir()
	source := "package sample\nimport c \"crypto/cipher\"\nfunc f(b c.Block, iv []byte) { c.NewCTR(b, iv)\n"
	if err := os.WriteFile(filepath.Join(root, "broken.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := (Scanner{DB: db}).Scan(context.Background(), scanner.Target{Path: root})
	for _, f := range r.Findings {
		if f.RuleID == cryptodb.GoCTRSourceRule {
			t.Fatal("CTR rule accepted unverified lexical fallback")
		}
	}
}

func TestGoCTRSourceBudgetOverflowFailsCoverage(t *testing.T) {
	root := t.TempDir()
	source := "package sample\nimport c \"crypto/cipher\"\nfunc f(b c.Block, iv []byte) {" + strings.Repeat("c.NewCTR(b,iv);", 1025) + "}\n"
	if err := os.WriteFile(filepath.Join(root, "source.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := (Scanner{DB: db}).Scan(context.Background(), scanner.Target{Path: root})
	if r.Coverage.FilesFailed != 1 || r.Coverage.Complete() || len(r.Errors) != 1 || !strings.Contains(r.Errors[0].Message, "bounded source receiver analysis") {
		t.Fatalf("CTR overflow claimed complete coverage: %+v errors=%d", r.Coverage, len(r.Errors))
	}
}

func TestGoCTRSameLineConstructorsKeepDistinctIdentities(t *testing.T) {
	root := t.TempDir()
	source := "package sample\nimport c \"crypto/cipher\"\nfunc f(b c.Block, iv []byte) { _ = c.NewCTR(b, iv); _ = c.NewCTR(b, iv) }\n"
	if err := os.WriteFile(filepath.Join(root, "same.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := (Scanner{DB: db}).Scan(context.Background(), scanner.Target{Path: root})
	if len(r.Errors) != 0 || len(r.Findings) != 2 || r.Findings[0].ID == r.Findings[1].ID {
		t.Fatalf("same-line CTR calls were merged: findings=%d errors=%d", len(r.Findings), len(r.Errors))
	}
	for _, f := range r.Findings {
		if f.RuleID != cryptodb.GoCTRSourceRule || f.Location.Line != 3 || f.Use != "ctr-stream-construction-source" {
			t.Fatal("same-line CTR constructor gained an unsupported role")
		}
	}
}
