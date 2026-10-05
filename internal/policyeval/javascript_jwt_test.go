package policyeval

import (
	"testing"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
)

func TestJWTFactoriesCannotApproveActualProperties(t *testing.T) {
	for _, use := range []string{"signing-factory-observation", "verification-factory-observation"} {
		f := model.Finding{RuleID: "javascript-jwt-signature", Use: use, Parameters: &model.CryptographicParameters{Digest: "SHA-256", KeySizeBits: 4096, Operation: model.OperationSigning, OperationConfidence: "HIGH"}}
		for _, kind := range []policyprofile.RequirementKind{policyprofile.RequirementMinimumKeyBits, policyprofile.RequirementKnownOperationContext} {
			out, reason, _, _ := check(policyprofile.Requirement{Kind: kind, Minimum: 2048}, f)
			if out != Unknown || reason != "CONSTRUCTION_ONLY" {
				t.Fatalf("%s / %s: outcome=%s reason=%s", use, kind, out, reason)
			}
		}
		out, _, _, _ := check(policyprofile.Requirement{Kind: policyprofile.RequirementDeny}, f)
		if out != Fail {
			t.Fatal("construction must not suppress an explicit policy prohibition")
		}
	}
}
