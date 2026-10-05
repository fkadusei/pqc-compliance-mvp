package dashboard

import (
	"github.com/example/pqcscan/internal/model"
	"testing"
)

func TestCSharpConstructionRequestsDoNotMixWithActualParameters(t *testing.T) {
	f := model.Finding{Algorithm: "RSA", RuleID: "rsa", Use: "key-generation-request", Detector: "csharp-tree-sitter-v7", Status: model.Red, Parameters: &model.CryptographicParameters{KeySizeBits: 1024, Operation: model.OperationKeyGeneration, OperationConfidence: "HIGH"}}
	actual := model.Finding{Algorithm: "RSA", RuleID: "rsa", Use: "signing", Status: model.Red, Parameters: &model.CryptographicParameters{KeySizeBits: 3072, Operation: model.OperationSigning, OperationConfidence: "HIGH"}}
	for _, detector := range []string{"csharp-tree-sitter-v9", "csharp-lexical-v9", "csharp-tree-sitter-v8", "csharp-lexical-v8", "csharp-tree-sitter-v7", "csharp-lexical-v7", "csharp-tree-sitter-v6"} {
		f.Detector = detector
		r, err := BuildAlgorithmInventory([]model.Finding{f, actual}, nil)
		if err != nil || len(r.Items) != 1 || len(r.Items[0].Parameters.KeySizesBits) != 1 || r.Items[0].Parameters.KeySizesBits[0] != 3072 || len(r.Items[0].Uses) != 2 {
			t.Fatal("requested numeric properties became actual dashboard parameters")
		}
	}
}
