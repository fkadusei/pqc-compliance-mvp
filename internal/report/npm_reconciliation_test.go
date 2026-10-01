package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
)

func npmReportFixture() model.Report {
	at := time.Date(2026, 9, 29, 12, 0, 0, 0, time.UTC)
	coverage := model.Coverage{FilesDiscovered: 2, FilesScanned: 2, ManifestsDiscovered: 2, ManifestsAnalyzed: 2}
	assessment := policy.Overall(nil, coverage, 0)
	return model.Report{
		SchemaVersion: "1.6.0", ToolVersion: "test", GeneratedAt: at, Target: "fixture", Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository", LastScanned: at},
		Status: policy.Evaluate(nil, coverage, 0), Assessment: &assessment, Summary: map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 0}, Coverage: coverage,
		CBOM: []model.Component{
			{Name: "jose", Type: "crypto-library-dependency", Path: "package.json", Ecosystem: "npm", Version: "6.0.0", DependencyType: "runtime", Algorithms: []string{}},
			{Name: "jose", Type: "crypto-library-lock-entry", Path: "package-lock.json", Ecosystem: "npm", Version: "6.0.0", DependencyType: "lockfile", Algorithms: []string{}},
			{Name: "jose", Type: "crypto-library-lock-entry", Path: "package-lock.json", Ecosystem: "npm", Version: "5.9.0", DependencyType: "lockfile:dev", Algorithms: []string{}},
		},
		NPMReconciliation: &model.NPMReconciliationEvidence{SchemaVersion: "1.0.0", Mode: "NATIVE_REPOSITORY_ROOT_PAIR", EvidenceTrust: "TARGET_CONTROLLED_RECORDS", ManifestSource: "package.json", LockSource: "package-lock.json", Claims: []model.NPMReconciliationClaim{{Name: "jose", Scope: "runtime", RequestedVersion: "6.0.0", RootRequestedVersion: "6.0.0", TopLevelRecordedVersion: "6.0.0", TopLevelSlot: "node_modules/jose", AdditionalRecordedVersions: 1, State: "MATCHED_ROOT_RECORD", Reason: "EXACT_ROOT_AND_TOP_LEVEL_RECORD_MATCH"}}},
	}
}

func validateNPMFixture(t *testing.T, value model.Report) error {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return ValidateJSON(body)
}

func TestNPMReportReceiverFirstVersionAndCorroboration(t *testing.T) {
	valid := npmReportFixture()
	if err := validateNPMFixture(t, valid); err != nil {
		t.Fatalf("valid 1.6 report rejected: %v", err)
	}
	old := valid
	old.SchemaVersion = "1.5.0"
	if validateNPMFixture(t, old) == nil {
		t.Fatal("old report schema accepted new evidence")
	}
	missing := valid
	missing.NPMReconciliation = nil
	if validateNPMFixture(t, missing) == nil {
		t.Fatal("1.6 report omitted required evidence")
	}
	bad := valid
	bad.CBOM = append([]model.Component(nil), valid.CBOM[:1]...)
	if validateNPMFixture(t, bad) == nil {
		t.Fatal("top-level version lacking CBOM corroboration accepted")
	}
	bad = valid
	bad.CBOM = append([]model.Component(nil), valid.CBOM...)
	bad.CBOM[0].Version = "5.0.0"
	if validateNPMFixture(t, bad) == nil {
		t.Fatal("direct request lacking CBOM corroboration accepted")
	}
}

func TestNPMReportRejectsForgeryWithoutLeakingSource(t *testing.T) {
	base := npmReportFixture()
	for _, tc := range []struct {
		name   string
		mutate func(*model.Report)
	}{
		{"scope", func(r *model.Report) { r.NPMReconciliation.Claims[0].Scope = "development" }},
		{"slot", func(r *model.Report) { r.NPMReconciliation.Claims[0].TopLevelSlot = "node_modules/other" }},
		{"version", func(r *model.Report) { r.NPMReconciliation.Claims[0].TopLevelRecordedVersion = "5.9.0" }},
		{"invalid prerelease", func(r *model.Report) {
			r.NPMReconciliation.Claims[0].RequestedVersion = "6.0.0-01"
			r.NPMReconciliation.Claims[0].RootRequestedVersion = "6.0.0-01"
			r.NPMReconciliation.Claims[0].TopLevelRecordedVersion = "6.0.0-01"
			r.CBOM[0].Version = "6.0.0-01"
			r.CBOM[1].Version = "6.0.0-01"
		}},
		{"nested count", func(r *model.Report) { r.NPMReconciliation.Claims[0].AdditionalRecordedVersions = 0 }},
		{"range match", func(r *model.Report) {
			r.NPMReconciliation.Claims[0].RequestedVersion = "^6.0.0"
			r.CBOM[0].Version = "^6.0.0"
		}},
		{"private marker", func(r *model.Report) {
			r.NPMReconciliation.Claims[0].RequestedVersion = "PRIVATE KEY CANARY"
			r.CBOM[0].Version = "PRIVATE KEY CANARY"
		}},
		{"reason", func(r *model.Report) { r.NPMReconciliation.Claims[0].Reason = "ROOT_REQUEST_MISMATCH" }},
		{"source", func(r *model.Report) { r.NPMReconciliation.ManifestSource = "../secret/package.json" }},
		{"trust", func(r *model.Report) { r.NPMReconciliation.EvidenceTrust = "INSTALLED_AND_VERIFIED" }},
		{"asset type", func(r *model.Report) { r.Asset.Type = "tls-endpoint" }},
		{"partial manifests", func(r *model.Report) { r.Coverage.ManifestsFailed = 1 }},
		{"missing pair coverage", func(r *model.Report) { r.Coverage.ManifestsAnalyzed = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := base
			value.CBOM = append([]model.Component(nil), base.CBOM...)
			copy := *base.NPMReconciliation
			copy.Claims = append([]model.NPMReconciliationClaim(nil), base.NPMReconciliation.Claims...)
			value.NPMReconciliation = &copy
			tc.mutate(&value)
			if err := validateNPMFixture(t, value); err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "CANARY") {
				t.Fatalf("forged claim accepted or leaked: %v", err)
			}
		})
	}
	body, _ := json.Marshal(base)
	corrupt := bytes.Replace(body, []byte(`"mode":"NATIVE_REPOSITORY_ROOT_PAIR"`), []byte(`"mode":"PRIVATE_KEY_CANARY","extra":"PRIVATE_KEY_CANARY"`), 1)
	if err := ValidateJSON(corrupt); err == nil || strings.Contains(err.Error(), "PRIVATE_KEY_CANARY") {
		t.Fatal("unreviewed evidence escaped or leaked")
	}
}

func TestNPMUnknownRequiresExactlyOneIncompleteEvidenceMarker(t *testing.T) {
	value := npmReportFixture()
	value.NPMReconciliation.Claims[0].RequestedVersion = "^6.0.0"
	value.NPMReconciliation.Claims[0].RootRequestedVersion = "^6.0.0"
	value.NPMReconciliation.Claims[0].State = "UNKNOWN"
	value.NPMReconciliation.Claims[0].Reason = "REQUEST_RANGE_NOT_EVALUATED"
	value.CBOM[0].Version = "^6.0.0"
	if validateNPMFixture(t, value) == nil {
		t.Fatal("unresolved npm evidence without incomplete marker was accepted")
	}
	marker := model.ScanError{Scanner: model.NPMReconciliationScanner, Target: model.NPMReconciliationTarget, Message: model.NPMReconciliationUnresolvedMessage}
	value.Errors = []model.ScanError{marker}
	assessment := policy.Overall(value.Findings, value.Coverage, len(value.Errors))
	value.Assessment = &assessment
	value.Status = policy.Evaluate(value.Findings, value.Coverage, len(value.Errors))
	if value.Status == model.Green || validateNPMFixture(t, value) != nil {
		t.Fatal("one correctly marked unknown comparison was rejected or became GREEN")
	}
	value.Errors = append(value.Errors, marker)
	assessment = policy.Overall(value.Findings, value.Coverage, len(value.Errors))
	value.Assessment = &assessment
	if validateNPMFixture(t, value) == nil {
		t.Fatal("duplicated incomplete marker was accepted")
	}
	matched := npmReportFixture()
	matched.Errors = []model.ScanError{marker}
	assessment = policy.Overall(matched.Findings, matched.Coverage, 1)
	matched.Assessment = &assessment
	matched.Status = policy.Evaluate(matched.Findings, matched.Coverage, 1)
	if validateNPMFixture(t, matched) == nil {
		t.Fatal("matching comparison with contradictory incomplete marker was accepted")
	}
}
