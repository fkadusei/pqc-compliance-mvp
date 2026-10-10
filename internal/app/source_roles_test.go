package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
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
	if err != nil || json.Unmarshal(roleJSON, &detail) != nil || detail.FindingCount != 59 ||
		detail.GoTestSourceCount != 28 || detail.UnresolvedCount != 31 || detail.Withheld != 0 || len(detail.Entries) != 59 {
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
	// Preserve the original 18-ID checkpoint separately from ten new SHA-256
	// test-file observations. This remains filename context, not action authority.
	var interim model.Report
	reportBody, err := os.ReadFile(filepath.Join(output, "report.json"))
	if err != nil || json.Unmarshal(reportBody, &interim) != nil {
		t.Fatal("report unavailable")
	}
	oldIDs := map[string]bool{}
	for _, f := range interim.Findings {
		if (f.RuleID == "md5" || f.RuleID == "go-crypto-rng-read") && strings.HasSuffix(f.Location.File, "_test.go") {
			oldIDs[f.ID] = true
		}
	}
	ids := make([]string, 0, detail.GoTestSourceCount)
	var baselineIDs []string
	for _, entry := range detail.Entries {
		if entry.Role == model.LocalRoleGoTestSource {
			ids = append(ids, entry.FindingID)
			if oldIDs[entry.FindingID] {
				baselineIDs = append(baselineIDs, entry.FindingID)
			}
		}
	}
	sort.Strings(ids)
	sort.Strings(baselineIDs)
	idDigest := sha256.Sum256([]byte(strings.Join(baselineIDs, "\n") + "\n"))
	if len(ids) != 28 || len(baselineIDs) != 18 || fmt.Sprintf("%x", idDigest) != "852abf8d6c3681bbe863213f65e64f7061ff92b393bc55c32a0be3ba81deddd6" {
		t.Fatal("pinned restic test-source identity checkpoint changed")
	}
	coverageJSON, err := os.ReadFile(filepath.Join(output, "coverage-paths.json"))
	if err != nil {
		t.Fatal(err)
	}
	var coverage model.LocalCoveragePaths
	if json.Unmarshal(coverageJSON, &coverage) != nil || coverage.TotalSkipped != 4 || coverage.TotalIgnored != 3 ||
		coverage.Withheld != 0 || !reflect.DeepEqual(coverage.Entries, []model.LocalCoveragePath{
		{Path: "LICENSE", Kind: model.LocalCoverageIgnored},
		{Path: "README.md", Kind: model.LocalCoverageIgnored},
		{Path: "docker/README.md", Kind: model.LocalCoverageIgnored},
		{Path: "go.mod", Kind: model.LocalCoverageManifestCandidate},
	}) {
		t.Fatal("pinned restic coverage identities changed")
	}
	reportJSON, err := os.ReadFile(filepath.Join(output, "report.json"))
	if err != nil || bytes.Contains(reportJSON, []byte("GO_TEST_SOURCE")) || bytes.Contains(reportJSON, []byte("source-roles.json")) ||
		bytes.Contains(reportJSON, []byte("coverage-paths.json")) {
		t.Fatal("local role data entered report JSON")
	}
	var r model.Report
	if json.Unmarshal(reportJSON, &r) != nil || r.Status != model.Gray || r.Classical == nil || r.Classical.Status != model.Red ||
		r.Classical.Summary[model.Red] != 7 || len(r.Findings) != 59 || r.LocalSourceRoles != nil ||
		!r.GeneratedAt.Equal(detail.ReportGeneratedAt) {
		t.Fatal("source-role preview altered deterministic posture or report identity")
	}
	candidate := r
	candidate.SchemaVersion = "1.7.0"
	sourceDetails, err := sourcecontext.BuildCandidate(candidate)
	if err != nil || sourceDetails.FindingCount != 59 || sourceDetails.GoTestSourceCount != 28 || sourceDetails.UnresolvedCount != 31 ||
		sourceDetails.Withheld != 0 || len(sourceDetails.Entries) != 28 ||
		sourceDetails.BuildSelection != model.FindingSourceContextUnverified || sourceDetails.Purpose != model.FindingSourceContextUnverified {
		t.Fatal("receiver-first context changed reviewed restic source-role accounting")
	}
	for i, entry := range sourceDetails.Entries {
		if entry.FindingID != ids[i] || entry.SourceRole != model.LocalRoleGoTestSource || entry.Basis != model.LocalRoleBasisGoTestSuffix {
			t.Fatal("receiver-first context disagrees with pinned local test-source identities")
		}
	}
	contextJSON, err := json.Marshal(sourceDetails)
	if err != nil || bytes.Contains(contextJSON, []byte("rewind_reader_test.go")) ||
		bytes.Contains(contextJSON, []byte("PRIVATE KEY")) || bytes.Contains(contextJSON, []byte("cmd_debug.go")) {
		t.Fatal("receiver-first context disclosed source paths or private material")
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
		!bytes.Contains(html, []byte(`href="coverage-paths.json"`)) ||
		!bytes.Contains(html, []byte("28 Go test-source findings")) ||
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
