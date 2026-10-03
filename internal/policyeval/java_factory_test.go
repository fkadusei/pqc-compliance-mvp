package policyeval

import (
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"testing"
)

func TestFactoryConfigurationCannotPassActualKeyRequirement(t *testing.T) {
	f := model.Finding{RuleID: "java-key-generator-factory", Algorithm: "AES (key factory)", Use: "factory-observation", Parameters: &model.CryptographicParameters{KeySizeBits: 512, Operation: model.OperationUnknown, OperationConfidence: "LOW"}}
	for _, q := range []policyprofile.Requirement{{Kind: policyprofile.RequirementMinimumKeyBits, Minimum: 256}, {Kind: policyprofile.RequirementKnownOperationContext}} {
		out, _, _, _ := check(q, f)
		if out != Unknown {
			t.Fatalf("factory configuration granted requirement success: %s", out)
		}
	}
}
