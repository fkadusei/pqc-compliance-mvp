package dashboard

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
)

func npmProjectionFixture(t *testing.T) model.Report {
	t.Helper()
	scanner, err := engine.NewDefault("test")
	if err != nil {
		t.Fatal(err)
	}
	value, err := scanner.ScanRepository(t.Context(), engine.RepositoryRequest{Target: "../../testdata/repositories/npm-lockfile-evidence", Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository"}, RequireNPMReconciliation: true})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestNativeNPMProjectionPreservesUncertaintyWithoutRawMetadata(t *testing.T) {
	value := npmProjectionFixture(t)
	got, err := ProjectNativeNPM(value, "1.2.0", "1.1.0", "1.6.0")
	if err != nil || got.State != NPMRecordedComparison || got.Comparison == nil || got.Comparison.EvidenceBasis != "TARGET_CONTROLLED_RECORDS" || got.Comparison.Total != 1 || got.Comparison.Truncated || got.Comparison.Counts.Unknown != 1 || len(got.Comparison.Items) != 1 || got.Comparison.Items[0].Name != "jose" || got.Comparison.Items[0].State != "UNKNOWN" || got.Comparison.Items[0].Reason != "REQUEST_RANGE_NOT_EVALUATED" {
		t.Fatalf("unexpected minimized comparison: %+v %v", got, err)
	}
	body, _ := json.Marshal(got)
	if strings.Contains(string(body), "node_modules/") || strings.Contains(string(body), "../../") || strings.Contains(string(body), "integrity") || strings.Contains(string(body), "PRIVATE KEY") {
		t.Fatal("raw location or metadata escaped projection")
	}
	for _, change := range []struct {
		name                string
		job, result, report string
	}{
		{"wrong job", "1.1.0", "1.1.0", "1.6.0"},
		{"wrong result", "1.2.0", "1.0.0", "1.6.0"},
		{"stored report mismatch", "1.2.0", "1.1.0", "1.5.0"},
	} {
		t.Run(change.name, func(t *testing.T) {
			if _, err := ProjectNativeNPM(value, change.job, change.result, change.report); err == nil {
				t.Fatal("substituted accepted-result identity projected")
			}
		})
	}
	bad := value
	copy := *value.NPMReconciliation
	copy.Claims = append([]model.NPMReconciliationClaim(nil), copy.Claims...)
	copy.Claims[0].Name = "different"
	bad.NPMReconciliation = &copy
	if _, err := ProjectNativeNPM(bad, "1.2.0", "1.1.0", "1.6.0"); err != ErrInvalidNPMProjection {
		t.Fatal("tampered accepted report projected")
	}
	legacy := value
	legacy.SchemaVersion, legacy.NPMReconciliation = "1.5.0", nil
	if previous, err := ProjectNativeNPM(legacy, "1.1.0", "1.1.0", "1.5.0"); err != nil || previous.State != NPMLegacyNotRecorded || previous.Comparison != nil {
		t.Fatal("historical native report gained comparison")
	}
	if imported := ImportedNPM(); imported.State != NPMImportNotApplicable || imported.Comparison != nil {
		t.Fatal("imported evidence gained native comparison")
	}
}

func TestNativeNPMProjectionBoundedTruncationAndConservation(t *testing.T) {
	value := npmProjectionFixture(t)
	value.Errors = nil
	assessment := policy.Overall(value.Findings, value.Coverage, 0)
	value.Assessment = &assessment
	value.Status = policy.Evaluate(value.Findings, value.Coverage, 0)
	value.NPMReconciliation.Claims = make([]model.NPMReconciliationClaim, 0, 101)
	value.CBOM = make([]model.Component, 0, 202)
	for i := range 101 {
		name := fmt.Sprintf("pkg%03d", i)
		value.NPMReconciliation.Claims = append(value.NPMReconciliation.Claims, model.NPMReconciliationClaim{Name: name, Scope: "runtime", RequestedVersion: "1.0.0", RootRequestedVersion: "1.0.0", TopLevelRecordedVersion: "1.0.0", TopLevelSlot: "node_modules/" + name, State: "MATCHED_ROOT_RECORD", Reason: "EXACT_ROOT_AND_TOP_LEVEL_RECORD_MATCH"})
		value.CBOM = append(value.CBOM, model.Component{Name: name, Type: "crypto-library-dependency", Path: "package.json", Ecosystem: "npm", Version: "1.0.0", DependencyType: "runtime", Algorithms: []string{}},
			model.Component{Name: name, Type: "crypto-library-lock-entry", Path: "package-lock.json", Ecosystem: "npm", Version: "1.0.0", DependencyType: "lockfile", Algorithms: []string{}})
	}
	got, err := ProjectNativeNPM(value, "1.2.0", "1.1.0", "1.6.0")
	if err != nil || got.Comparison == nil || got.Comparison.Total != 101 || !got.Comparison.Truncated || len(got.Comparison.Items) != 100 || got.Comparison.Counts.Matched != 101 || got.Comparison.Counts.Unknown != 0 || got.Comparison.Items[99].Name != "pkg099" {
		t.Fatalf("truncated comparison lost conservation: %+v %v", got, err)
	}
}
