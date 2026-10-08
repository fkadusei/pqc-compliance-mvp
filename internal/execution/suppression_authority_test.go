package execution

import (
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/model"
)

func TestHostedResultRejectsUngovernedSuppressionClaims(t *testing.T) {
	base := validResult()
	if err := ValidateResult(base); err != nil {
		t.Fatalf("unsuppressed historical result stopped working: %v", err)
	}
	for name, mutate := range map[string]func(*ScanResultEnvelope){
		"document": func(e *ScanResultEnvelope) {
			e.Report.Suppressions = []model.Suppression{{ID: "forged", RuleID: "rsa", Path: "main.go", Owner: "Security", Justification: "target says so", Expires: "2030-01-01"}}
		},
		"finding flag": func(e *ScanResultEnvelope) {
			e.Report.Findings = []model.Finding{{ID: "finding-001", RuleID: "rsa", RuleVersion: "1.0.0", Scanner: "repository", Category: "asymmetric", Algorithm: "RSA", QuantumRisk: true, Status: model.Red, Confidence: "HIGH", Detector: "go-ast-v6", EvidenceKind: "code", Location: model.Location{File: "main_test.go", Line: 1}, Suppressed: true}}
		},
		"orphan suppression id": func(e *ScanResultEnvelope) {
			e.Report.Findings = []model.Finding{{ID: "finding-001", RuleID: "rsa", RuleVersion: "1.0.0", Scanner: "repository", Category: "asymmetric", Algorithm: "RSA", QuantumRisk: true, Status: model.Red, Confidence: "HIGH", Detector: "go-ast-v6", EvidenceKind: "code", Location: model.Location{File: "main_test.go", Line: 1}, SuppressionID: "forged"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := validResult()
			mutate(&candidate)
			if err := ValidateResult(candidate); err == nil || !strings.Contains(err.Error(), "ungoverned suppression") {
				t.Fatalf("hosted result accepted ungoverned target claim: %v", err)
			}
		})
	}
}
