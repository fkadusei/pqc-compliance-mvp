package scanquality

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestGoResticSourceSafetyAcrossEngineAndReports(t *testing.T) {
	root := t.TempDir()
	source := `package sample
import (k "golang.org/x/crypto/scrypt"; m "golang.org/x/crypto/poly1305"; h "crypto/sha256"; v "golang.org/x/crypto/openpgp"; "fmt")
func f(){
fmt.Println(k.Key([]byte("PQC_RESTIC_ARGUMENT_CANARY"),s,1,2,3,4),fmt.Sprint("PQC_RESTIC_ARGUMENT_CANARY"))
m.Sum(out,[]byte("PQC_RESTIC_ARGUMENT_CANARY"),key); m.Verify(tag,data,key)
h.New(); h.Sum256([]byte("PQC_RESTIC_ARGUMENT_CANARY"))
v.CheckArmoredDetachedSignature(keyring,reader,"PQC_RESTIC_ARGUMENT_CANARY")
}
`
	if os.WriteFile(filepath.Join(root, "source.go"), []byte(source), 0600) != nil {
		t.Fatal("fixture write failed")
	}
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "safe-source", Name: "safe source", Type: "repository"}})
	if err != nil || len(r.Findings) != 6 || r.Status != model.Gray || r.Classical.Status != model.Gray || r.Standards.Status != model.Gray {
		t.Fatal("four-family engine safety result invalid")
	}
	for _, f := range r.Findings {
		if !cryptodb.IsGoResticSourceRule(f.RuleID) || f.Detector != "go-ast-v7" || f.Status != model.Gray || f.QuantumRisk || strings.Contains(f.Evidence+strings.Join(f.SemanticFacts, ""), "PQC_RESTIC_ARGUMENT_CANARY") {
			t.Fatal("source argument leaked or authority expanded")
		}
	}
	for _, out := range []struct {
		name  string
		write func(string, model.Report) error
	}{{"report.json", report.JSON}, {"report.html", report.HTML}} {
		path := filepath.Join(t.TempDir(), out.name)
		if out.write(path, r) != nil {
			t.Fatal("report write failed")
		}
		body, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(body), "PQC_RESTIC_ARGUMENT_CANARY") {
			t.Fatal("canary escaped report boundary")
		}
	}
}

func TestGoResticOverflowIsPartialCoverageAndCancelledScanIsTerminal(t *testing.T) {
	root := t.TempDir()
	source := "package sample\nimport h \"crypto/sha256\"\nfunc f(){" + strings.Repeat("h.New();", 1025) + "}\n"
	if os.WriteFile(filepath.Join(root, "source.go"), []byte(source), 0600) != nil {
		t.Fatal("fixture write failed")
	}
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "bounded-source", Name: "bounded source", Type: "repository"}})
	if err != nil || len(r.Findings) != 1024 || r.Coverage.FilesFailed != 1 || len(r.Errors) != 1 || r.Status != model.Gray {
		t.Fatal("source budget failed to close coverage")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.ScanRepository(ctx, engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "cancelled", Name: "cancelled", Type: "repository"}}); err == nil {
		t.Fatal("cancelled scan published success")
	}
}
