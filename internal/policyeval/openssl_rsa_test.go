package policyeval

import (
	"testing"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
)

func TestOpenSSLSourceCannotApproveActualProperties(t *testing.T) {
	for _, use := range []string{"object-construction", "context-construction", "key-configuration-request", "key-generation-request"} {
		f := model.Finding{RuleID: "openssl-rsa-source", Use: use, Parameters: &model.CryptographicParameters{KeySizeBits: 4096, Operation: model.OperationKeyGeneration, OperationConfidence: "HIGH"}}
		for _, kind := range []policyprofile.RequirementKind{policyprofile.RequirementMinimumKeyBits, policyprofile.RequirementKnownOperationContext} {
			out, _, _, _ := check(policyprofile.Requirement{Kind: kind, Minimum: 2048}, f)
			if out != Unknown {
				t.Fatalf("%s/%s source request approved actual property", use, kind)
			}
		}
		out, _, _, _ := check(policyprofile.Requirement{Kind: policyprofile.RequirementDeny}, f)
		if out != Fail {
			t.Fatal("source request suppressed an explicit prohibition")
		}
	}
}
