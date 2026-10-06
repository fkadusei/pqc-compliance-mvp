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

func TestGoRandomAndSubtleSourceFindingsAreDistinctAndSecretFree(t *testing.T) {
	root := t.TempDir()
	source := `package sample
import (r "crypto/rand"; s "crypto/subtle"; io2 "io"; m "math/rand"; "fmt")
func good(b []byte) { io2.ReadFull(r.Reader,b); r.Read(b); r.Reader.Read(b); s.ConstantTimeCompare(b,b); s.ConstantTimeCompare(b,b); fmt.Println(r.Read([]byte("KEY_CANARY")), fmt.Sprint("SECRET_CANARY")) }
func bad(b []byte) { _ = m.Int63(); r := struct{Read func([]byte)}{}; r.Read(b); s := struct{ConstantTimeCompare func([]byte,[]byte)}{}; s.ConstantTimeCompare(b,b) }
`
	if err := os.WriteFile(filepath.Join(root, "source.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := (Scanner{DB: db}).Scan(context.Background(), scanner.Target{Path: root})
	if len(r.Errors) != 0 || len(r.Findings) != 6 || r.Coverage.FilesScanned != 1 || r.Coverage.FilesFailed != 0 {
		var observed []string
		for _, f := range r.Findings {
			observed = append(observed, f.RuleID)
		}
		t.Fatalf("Go source inventory incomplete: rules=%v coverage=%+v errors=%d", observed, r.Coverage, len(r.Errors))
	}
	ids := map[string]bool{}
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.RuleID]++
		if f.Location.File != "source.go" || f.Location.Line != 3 || f.Detector != "go-ast-v5" || f.Status != model.Gray || f.QuantumRisk || f.Confidence != "HIGH" || len(f.SemanticFacts) != 1 ||
			strings.Contains(f.Evidence+f.SemanticFacts[0], "CANARY") || ids[f.ID] {
			t.Fatalf("unsafe or merged Go source finding: %+v", f)
		}
		ids[f.ID] = true
	}
	if counts[cryptodb.GoRandomReadRule] != 4 || counts[cryptodb.GoConstantTimeCompareRule] != 2 {
		t.Fatalf("wrong admitted Go source calls: %+v", counts)
	}
	encoded, err := json.Marshal(r)
	if err != nil || strings.Contains(string(encoded), "KEY_CANARY") || strings.Contains(string(encoded), "SECRET_CANARY") {
		t.Fatal("opaque Go source argument escaped into scanner output")
	}
}

func TestGoSourceBudgetOverflowFailsFileCoverage(t *testing.T) {
	root := t.TempDir()
	source := "package sample\nimport r \"crypto/rand\"\nfunc f(b []byte) {" + strings.Repeat("r.Read(b);", 1025) + "}\n"
	if err := os.WriteFile(filepath.Join(root, "source.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := (Scanner{DB: db}).Scan(context.Background(), scanner.Target{Path: root})
	if r.Coverage.FilesFailed != 1 || r.Coverage.Complete() || len(r.Errors) != 1 || !strings.Contains(r.Errors[0].Message, "bounded source receiver analysis") {
		t.Fatalf("over-budget source claimed complete coverage: %+v errors=%d", r.Coverage, len(r.Errors))
	}
}

func TestMalformedGoCannotLaunderRandomOrSubtleRulesThroughFallback(t *testing.T) {
	root := t.TempDir()
	source := "package sample\nimport (\"crypto/rand\"; \"crypto/subtle\")\nfunc f(b []byte) { rand.Read(b); subtle.ConstantTimeCompare(b,b)\n"
	if err := os.WriteFile(filepath.Join(root, "broken.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := (Scanner{DB: db}).Scan(context.Background(), scanner.Target{Path: root})
	for _, f := range r.Findings {
		if f.RuleID == cryptodb.GoRandomReadRule || f.RuleID == cryptodb.GoConstantTimeCompareRule {
			t.Fatal("new Go source rule accepted unverified lexical fallback")
		}
	}
}
