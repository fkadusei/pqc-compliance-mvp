package scanquality

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestGoRandomAndSubtleEvidenceRemainsOpaqueInReports(t *testing.T) {
	root := t.TempDir()
	const canary = "PQC_GO_SOURCE_ARGUMENT_CANARY"
	source := `package sample
import (r "crypto/rand"; s "crypto/subtle"; c "crypto/cipher")
func f(b []byte) { r.Read([]byte("PQC_GO_SOURCE_ARGUMENT_CANARY")); s.ConstantTimeCompare(b, []byte("PQC_GO_SOURCE_ARGUMENT_CANARY")) }
func ctr(block c.Block, b []byte) { stream := c.NewCTR(block, []byte("PQC_GO_SOURCE_ARGUMENT_CANARY")); stream.XORKeyStream(b, []byte("PQC_GO_SOURCE_ARGUMENT_CANARY")) }
`
	if err := os.WriteFile(filepath.Join(root, "source.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "go-source-canary", Name: "Go source canary", Type: "repository"}})
	if err != nil || len(r.Findings) != 3 || r.Status != model.Gray || r.Classical == nil || r.Classical.Status != model.Gray || r.Standards == nil || r.Standards.Status != model.Gray {
		t.Fatalf("Go source report overclaimed or omitted facts: err=%v findings=%d status=%s", err, len(r.Findings), r.Status)
	}
	for _, f := range r.Findings {
		if f.Detector != "go-ast-v5" && f.Detector != "go-ast-v6" || f.Status != model.Gray || f.QuantumRisk || len(f.SemanticFacts) != 1 || strings.Contains(f.Evidence+f.SemanticFacts[0], canary) {
			t.Fatal("Go source finding leaked an argument or gained posture authority")
		}
	}
	for _, output := range []struct {
		name  string
		write func(string, model.Report) error
	}{{"report.json", report.JSON}, {"report.html", report.HTML}} {
		path := filepath.Join(t.TempDir(), output.name)
		if err := output.write(path, r); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(body), canary) || strings.Contains(string(body), "PRIVATE KEY") {
			t.Fatal("Go source argument escaped into JSON/HTML")
		}
	}
}
