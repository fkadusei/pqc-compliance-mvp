package classical

import (
	"testing"

	"github.com/example/pqcscan/internal/model"
)

func TestPrunedCSharpHMACFactorySelectorClosed(t *testing.T) {
	f := model.Finding{RuleID: "hmac", Use: "factory-observation", Detector: "csharp-tree-sitter-v8", Parameters: &model.CryptographicParameters{Digest: "MD5", Operation: model.OperationUnknown, OperationConfidence: "LOW"}}
	if csharpPrunedHMACFactoryDigest(f) != "MD5" {
		t.Fatal("known weak selection lost")
	}
	for _, change := range []func(*model.Finding){
		func(f *model.Finding) { f.Detector = "csharp-tree-sitter-v10" },
		func(f *model.Finding) { f.Use = "message-authentication" },
		func(f *model.Finding) { f.RuleID = "csharp-unresolved-hmac-call" },
		func(f *model.Finding) { f.Parameters.KeySizeBits = 2048 },
		func(f *model.Finding) { f.Parameters.EstimatedSecurityStrengthBits = 128 },
		func(f *model.Finding) { f.Parameters.Operation = model.OperationMessageAuthentication },
		func(f *model.Finding) { f.Parameters.OperationConfidence = "HIGH" },
		func(f *model.Finding) { f.Parameters.Digest = "unapproved" },
		func(f *model.Finding) { f.SemanticFacts = []string{"opaque"} },
		func(f *model.Finding) { f.Evidence = "opaque" },
	} {
		copy := f
		p := *f.Parameters
		copy.Parameters = &p
		change(&copy)
		if csharpPrunedHMACFactoryDigest(copy) != "" {
			t.Fatal("untrusted metadata gained selector authority")
		}
	}
}

func TestPrunedCSharpHMACFactoryVerdicts(t *testing.T) {
	for digest, want := range map[string]model.Status{"MD5": model.Red, "SHA-1": model.Yellow, "SHA-256": model.Gray, "SHA3-256": model.Gray, "": model.Gray} {
		for _, detector := range []string{"csharp-tree-sitter-v9", "csharp-lexical-v9", "csharp-tree-sitter-v8", "csharp-lexical-v8", "csharp-tree-sitter-v7", "csharp-lexical-v7"} {
			f := model.Finding{Algorithm: "HMAC", RuleID: "hmac", Use: "factory-observation", Detector: detector, Parameters: &model.CryptographicParameters{Digest: digest, Operation: model.OperationUnknown, OperationConfidence: "LOW"}}
			got := (NISTBaseline{}).Evaluate([]model.Finding{f}, model.Coverage{}, 0).Findings[0]
			if got.Classical.Status != want || got.Parameters.Operation != model.OperationUnknown || got.Parameters.EstimatedSecurityStrengthBits != 0 || got.Parameters.Digest != digest {
				t.Fatal("factory selector lost verdict or gained assurance")
			}
		}
	}
}
