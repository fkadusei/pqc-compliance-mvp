package worker

import (
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"testing"
)

func TestFactoryRequestedSizeSurvivesMetadataOnlyWithoutProofPromotion(t *testing.T) {
	r := model.Report{Findings: []model.Finding{{RuleID: "java-key-generator-factory", Algorithm: "Unknown symmetric-key algorithm", Use: "factory-observation", Evidence: "CANARY", SemanticFacts: []string{"CANARY"}, Status: model.Gray, Parameters: &model.CryptographicParameters{KeySizeBits: 512, Operation: model.OperationUnknown, OperationConfidence: "LOW"}}}}
	applyEvidencePolicy(&r, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	f := r.Findings[0]
	if f.Evidence != "" || len(f.SemanticFacts) != 0 || f.Use != "factory-observation" || f.Parameters.KeySizeBits != 512 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Parameters.Operation != model.OperationUnknown || f.Status != model.Gray {
		t.Fatal("metadata pruning lost the factory/request distinction")
	}
}
