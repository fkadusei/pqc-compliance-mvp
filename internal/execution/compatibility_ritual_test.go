package execution

import (
	"strings"
	"testing"
	"time"
)

func currentCompatibilityFixture() CompatibilityPolicy {
	return CompatibilityPolicy{
		ResultSchemaVersions: []string{PolicyResultSchemaVersion, ResultSchemaVersion},
		ReportSchemaVersions: []string{"1.5.0", "1.4.0"},
		RunnerVersions:       []string{"0.100.0"},
		MaxClockSkew:         30 * time.Second,
	}
}

func TestCurrentCompatibilityIsExplicitAndKeepsReport17Closed(t *testing.T) {
	if err := ValidateCurrentCompatibility(currentCompatibilityFixture()); err != nil {
		t.Fatalf("current default was rejected: %v", err)
	}
	npm := currentCompatibilityFixture()
	npm.ReportSchemaVersions = append(npm.ReportSchemaVersions, "1.6.0")
	if err := ValidateCurrentCompatibility(npm); err != nil {
		t.Fatalf("reviewed npm receiver opt-in was rejected: %v", err)
	}
	for name, mutate := range map[string]func(*CompatibilityPolicy){
		"report 1.7 premature": func(p *CompatibilityPolicy) { p.ReportSchemaVersions = append(p.ReportSchemaVersions, "1.7.0") },
		"unknown result":       func(p *CompatibilityPolicy) { p.ResultSchemaVersions = []string{"2.0.0"} },
		"unknown report":       func(p *CompatibilityPolicy) { p.ReportSchemaVersions = []string{"2.0.0"} },
		"duplicate report":     func(p *CompatibilityPolicy) { p.ReportSchemaVersions = append(p.ReportSchemaVersions, "1.5.0") },
		"duplicate runner":     func(p *CompatibilityPolicy) { p.RunnerVersions = append(p.RunnerVersions, "0.100.0") },
		"empty result":         func(p *CompatibilityPolicy) { p.ResultSchemaVersions = []string{""} },
		"empty report":         func(p *CompatibilityPolicy) { p.ReportSchemaVersions = []string{""} },
		"empty runner":         func(p *CompatibilityPolicy) { p.RunnerVersions = []string{""} },
		"wildcard runner":      func(p *CompatibilityPolicy) { p.RunnerVersions = []string{"*"} },
		"unreleased runner":    func(p *CompatibilityPolicy) { p.RunnerVersions = []string{"next"} },
		"too many runners": func(p *CompatibilityPolicy) {
			p.RunnerVersions = []string{"0.1.0", "0.2.0", "0.3.0", "0.4.0", "0.5.0", "0.6.0", "0.7.0", "0.8.0", "0.9.0"}
		},
		"npm missing policy result": func(p *CompatibilityPolicy) {
			p.ReportSchemaVersions = append(p.ReportSchemaVersions, "1.6.0")
			p.ResultSchemaVersions = []string{ResultSchemaVersion}
		},
		"negative skew": func(p *CompatibilityPolicy) { p.MaxClockSkew = -time.Second },
		"excess skew":   func(p *CompatibilityPolicy) { p.MaxClockSkew = 6 * time.Minute },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := currentCompatibilityFixture()
			mutate(&candidate)
			if err := ValidateCurrentCompatibility(candidate); err == nil {
				t.Fatal("unsupported operator compatibility was admitted")
			}
		})
	}
}

func TestCompatibilityRollbackRejectsNewNPMButPreservesExactReceipt(t *testing.T) {
	input, submission, ml, ed := npmSignedAcceptanceFixture(t)
	first, err := AcceptHybridResultSubmission(input, submission)
	if err != nil || first.Status != AcceptanceNew {
		t.Fatalf("new result was not accepted before rollback: %v", err)
	}
	rolled := input
	rolled.Compatibility.ReportSchemaVersions = []string{"1.5.0"}
	rolled.ExistingReceipt = &first.Receipt
	retry, err := AcceptHybridResultSubmission(rolled, submission)
	if err != nil || retry.Status != AcceptanceDuplicate {
		t.Fatalf("exact historical retry did not preserve its receipt: %v", err)
	}
	rolled.ExistingReceipt = nil
	newSubmission, err := SignHybridResultSubmission(ml, ed, submission.LeaseID, submission.LeaseAttempt,
		strings.Repeat("q", 32), submission.Signatures[0].KeyID, submission.Signatures[1].KeyID,
		submission.SignedAt, submission.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptHybridResultSubmission(rolled, newSubmission); err == nil || !strings.Contains(err.Error(), "incompatible") {
		t.Fatalf("rollback accepted a new report-1.6 result: %v", err)
	}
	listed17 := input
	listed17.Compatibility.ReportSchemaVersions = []string{"1.7.0"}
	if ValidateCurrentCompatibility(listed17.Compatibility) == nil {
		t.Fatal("operator list admitted dormant report 1.7")
	}
}
