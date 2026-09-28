package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/quantumevidence"
)

func TestQuantumEvidenceCommandUsesRealRepositoryScanWithoutApproval(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "scan")
	var scanOutput, errorsOutput bytes.Buffer
	if err := Run(t.Context(), []string{"scan", "--output", dir, "../../testdata/repositories/rsa"}, &scanOutput, &errorsOutput); err != nil {
		t.Fatal("real repository scan failed", err)
	}
	path := filepath.Join(dir, "report.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Run(t.Context(), []string{"quantum-evidence", "--report", path}, &out, &errorsOutput); err != nil {
		t.Fatal("quantum evidence command failed", err)
	}
	var result quantumevidence.Result
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.WholeAssetApproval != "NOT_GRANTED" || result.ReportedPQCStatus != "RED" || result.Obligations[0].State != "UNKNOWN" || result.EvidenceTrust != "LOCAL_REPORT_NOT_SIGNATURE_VERIFIED" {
		t.Fatal("real source scan gained unsupported approval", err, out.String())
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("local input was modified", err)
	}
	if strings.Contains(out.String(), "PRIVATE KEY") || strings.Contains(out.String(), "testdata/") {
		t.Fatal("preview copied private material or a local path")
	}
	if err := Run(context.Background(), []string{"quantum-evidence", "--report", filepath.Join(dir, "missing.json")}, &out, &errorsOutput); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatal("missing input path leaked or succeeded", err)
	}
	link := filepath.Join(t.TempDir(), "report-link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), []string{"quantum-evidence", "--report", link}, &out, &errorsOutput); err == nil {
		t.Fatal("symlinked report was accepted")
	}
}
