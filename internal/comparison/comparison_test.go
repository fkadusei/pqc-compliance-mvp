package comparison

import (
	"testing"

	"github.com/example/pqcscan/internal/model"
)

func TestReportsClassifiesFindingAndMetadataChanges(t *testing.T) {
	unchanged := model.Finding{ID: "same", RuleID: "rsa", Status: model.Red}
	changedBefore := model.Finding{ID: "changed", RuleID: "ecc", Status: model.Red}
	changedAfter := changedBefore
	changedAfter.Suppressed = true
	baseline := model.Report{Asset: model.Asset{ID: "asset-1", Name: "API", Platform: "VM", Owner: &model.Owner{Name: "Old Owner"}}, Status: model.Red, Findings: []model.Finding{unchanged, changedBefore, {ID: "resolved", RuleID: "rsa"}}}
	current := model.Report{Asset: model.Asset{ID: "asset-1", Name: "API", Platform: "Kubernetes", Owner: &model.Owner{Name: "New Owner"}}, Status: model.Yellow, Findings: []model.Finding{unchanged, changedAfter, {ID: "added", RuleID: "ml-kem"}}}

	result, err := Reports("base", baseline, "current", current)
	if err != nil {
		t.Fatal(err)
	}
	if !result.HasChanges || !result.StatusChanged || result.UnchangedCount != 1 || len(result.Added) != 1 || result.Added[0].ID != "added" || len(result.Resolved) != 1 || result.Resolved[0].ID != "resolved" || len(result.Changed) != 1 || len(result.MetadataChanges) != 2 {
		t.Fatalf("unexpected comparison: %+v", result)
	}
}

func TestReportsRejectsDifferentAssets(t *testing.T) {
	_, err := Reports("base", model.Report{Asset: model.Asset{ID: "one"}}, "current", model.Report{Asset: model.Asset{ID: "two"}})
	if err == nil {
		t.Fatal("expected different-asset error")
	}
}
