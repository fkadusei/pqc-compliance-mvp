package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
	"github.com/example/pqcscan/internal/sourcecontext"
)

func TestResticCLILocalRolesDoNotChangePostureOrSignedReport(t *testing.T) {
	root := "../../testdata/public_repositories/restic-v0.19.0-source/repo"
	output := filepath.Join(t.TempDir(), "report")
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"scan", "--source-roles", "--coverage-paths", "--output", output, root}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var detail model.LocalSourceRoles
	roleJSON, err := os.ReadFile(filepath.Join(output, "source-roles.json"))
	if err != nil || json.Unmarshal(roleJSON, &detail) != nil || detail.FindingCount != 36 ||
		detail.GoTestSourceCount != 18 || detail.UnresolvedCount != 18 || detail.Withheld != 0 || len(detail.Entries) != 36 {
		t.Fatal("reviewed restic source-role preview changed")
	}
	var testMD5, runtimeMD5, debugUnresolved int
	for _, entry := range detail.Entries {
		if entry.File == "internal/backend/rewind_reader_test.go" && entry.Role == model.LocalRoleGoTestSource {
			testMD5++
		}
		if entry.File == "internal/backend/azure/azure.go" && entry.Role == model.LocalRoleUnresolved {
			runtimeMD5++ // Source role is unresolved; runtime is not inferred.
		}
		if entry.File == "cmd/restic/cmd_debug.go" && entry.Role == model.LocalRoleUnresolved {
			debugUnresolved++
		}
	}
	if testMD5 != 3 || runtimeMD5 != 2 || debugUnresolved != 2 {
		t.Fatal("test/debug/application evidence was conflated")
	}
	reportJSON, err := os.ReadFile(filepath.Join(output, "report.json"))
	if err != nil || bytes.Contains(reportJSON, []byte("GO_TEST_SOURCE")) || bytes.Contains(reportJSON, []byte("source-roles.json")) {
		t.Fatal("local role data entered report JSON")
	}
	var r model.Report
	if json.Unmarshal(reportJSON, &r) != nil || r.Status != model.Gray || r.Classical == nil || r.Classical.Status != model.Red ||
		r.Classical.Summary[model.Red] != 7 || len(r.Findings) != 36 || r.LocalSourceRoles != nil ||
		!r.GeneratedAt.Equal(detail.ReportGeneratedAt) {
		t.Fatal("source-role preview altered deterministic posture or report identity")
	}
	candidate := r
	candidate.SchemaVersion = "1.7.0"
	sourceDetails, err := sourcecontext.BuildCandidate(candidate)
	if err != nil || sourceDetails.FindingCount != 36 || sourceDetails.GoTestSourceCount != 18 || sourceDetails.UnresolvedCount != 18 ||
		sourceDetails.Withheld != 0 || len(sourceDetails.Entries) != 18 {
		t.Fatal("receiver-first context changed reviewed restic source-role accounting")
	}
	candidate.SourceContext = &sourceDetails
	candidateJSON, err := json.Marshal(candidate)
	if err != nil || report.ValidateJSON(candidateJSON) != nil || r.SourceContext != nil ||
		!bytes.Contains(candidateJSON, []byte(`"source_context"`)) || bytes.Contains(reportJSON, []byte(`"source_context"`)) ||
		candidate.Status != r.Status || candidate.Classical.Summary[model.Red] != 7 {
		t.Fatal("candidate report context changed ordinary signed report or posture")
	}
	html, err := os.ReadFile(filepath.Join(output, "report.html"))
	if err != nil || !bytes.Contains(html, []byte(`href="source-roles.json"`)) ||
		!bytes.Contains(html, []byte("18 Go test-source findings")) ||
		!bytes.Contains(html, []byte("This is not a policy exemption")) {
		t.Fatal("local HTML omitted source-role scope warning")
	}
	if err := Run(context.Background(), []string{"scan", "--overwrite", "--output", output, root}, &stdout, &stderr); err == nil {
		t.Fatal("ordinary overwrite accepted stale local role sidecar")
	}
	if err := Run(context.Background(), []string{"scan", "--source-roles", "--coverage-paths", "--overwrite", "--output", output, root}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
}
