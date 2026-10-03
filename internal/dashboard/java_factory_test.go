package dashboard

import (
	"github.com/example/pqcscan/internal/model"
	"testing"
)

func TestFactoryInventoryKeepsUseAndUnknownStrength(t *testing.T) {
	f := model.Finding{RuleID: "java-key-generator-factory", Algorithm: "AES (key factory)", Category: "unresolved-factory", Use: "factory-observation", Status: model.Gray, Parameters: &model.CryptographicParameters{KeySizeBits: 256, Operation: model.OperationUnknown, OperationConfidence: "LOW"}}
	r, err := BuildAlgorithmInventory([]model.Finding{f}, nil)
	if err != nil || len(r.Items) != 1 {
		t.Fatalf("factory projection: %v", err)
	}
	i := r.Items[0]
	if i.Algorithm != f.Algorithm || len(i.Parameters.KeySizesBits) != 1 || i.Parameters.KeySizesBits[0] != 256 || len(i.Parameters.EstimatedSecurityStrengthsBits) != 0 || i.PQC.Gray != 1 {
		t.Fatal("factory projection manufactured assurance")
	}
	if len(i.Uses) != 1 || i.Uses[0] != "factory-observation" {
		t.Fatal("factory/request context lost")
	}
}
