package policyeval

import (
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"testing"
)

func TestCSharpRequestedParametersCannotPassActualRequirements(t *testing.T) {
	for _, use := range []string{"factory-observation", "invalid-factory-observation", "unresolved-operation-observation", "key-generation-request"} {
		f := model.Finding{RuleID: "rsa", Use: use, Parameters: &model.CryptographicParameters{KeySizeBits: 3072, AuthenticationTagBits: 128, PBKDF2Iterations: 100000, Operation: model.OperationKeyGeneration, OperationConfidence: "HIGH"}}
		for _, q := range []policyprofile.Requirement{{Kind: policyprofile.RequirementMinimumKeyBits, Minimum: 2048}, {Kind: policyprofile.RequirementMinimumTagBits, Minimum: 96}, {Kind: policyprofile.RequirementMinimumKDFIterations, Minimum: 1000}} {
			if out, _, _, _ := check(q, f); out != Unknown {
				t.Fatal("requested construction property satisfied actual requirement")
			}
		}
	}
	f := model.Finding{RuleID: "csharp-pbkdf2", Use: "password-based-key-derivation", Parameters: &model.CryptographicParameters{PBKDF2Iterations: 999, Operation: model.OperationKeyDerivation, OperationConfidence: "HIGH"}}
	q := policyprofile.Requirement{Kind: policyprofile.RequirementMinimumKDFIterations, Minimum: 100000}
	if out, _, _, _ := check(q, f); out != Fail {
		t.Fatal("direct C8C1 iteration requirement was not evaluated")
	}
}
