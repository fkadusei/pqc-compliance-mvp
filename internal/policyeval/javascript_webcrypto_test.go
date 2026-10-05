package policyeval

import (
	"testing"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
)

func TestWebCryptoSourceCannotApproveActualProperties(t *testing.T) {
	for _, use := range []string{"key-generation-request", "key-import-request", "message-authentication-source", "encryption-source"} {
		f := model.Finding{RuleID: "javascript-webcrypto-source", Use: use, Parameters: &model.CryptographicParameters{KeySizeBits: 4096, Operation: model.OperationEncryption, OperationConfidence: "HIGH"}}
		for _, kind := range []policyprofile.RequirementKind{policyprofile.RequirementMinimumKeyBits, policyprofile.RequirementKnownOperationContext} {
			out, _, _, _ := check(policyprofile.Requirement{Kind: kind, Minimum: 2048}, f)
			if out != Unknown {
				t.Fatalf("%s/%s source request approved actual property", use, kind)
			}
		}
		out, _, _, _ := check(policyprofile.Requirement{Kind: policyprofile.RequirementDeny}, f)
		if out != Fail {
			t.Fatal("source request suppressed explicit prohibition")
		}
	}
}
