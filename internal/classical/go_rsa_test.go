package classical

import (
	"testing"

	"github.com/example/pqcscan/internal/model"
)

func TestGoRSAPrunedSignatureContextClosed(t *testing.T) {
	f := model.Finding{RuleID: "go-rsa-signature", Detector: "go-ast-v4", Use: "signing-source-observation", Parameters: &model.CryptographicParameters{Padding: "PSS", Digest: "SHA-256", Operation: model.OperationSigning, OperationConfidence: "HIGH"}}
	if !goRSASignatureContext(f).Valid {
		t.Fatal("valid signature metadata rejected")
	}
	for _, change := range []func(*model.Finding){
		func(f *model.Finding) { f.Detector = "go-ast-v5" },
		func(f *model.Finding) { f.Detector = "go-ast-v3" },
		func(f *model.Finding) { f.RuleID = "rsa" },
		func(f *model.Finding) { f.Use = "factory-observation" },
		func(f *model.Finding) { f.Use = "verification-source-observation" },
		func(f *model.Finding) { f.Parameters.KeySizeBits = 2048 },
		func(f *model.Finding) { f.Parameters.EstimatedSecurityStrengthBits = 112 },
		func(f *model.Finding) { f.Parameters.Padding = "unapproved" },
		func(f *model.Finding) { f.Parameters.Digest = "unapproved" },
		func(f *model.Finding) { f.Parameters.OperationConfidence = "LOW" },
		func(f *model.Finding) { f.Evidence = "opaque" },
	} {
		copy := f
		p := *f.Parameters
		copy.Parameters = &p
		change(&copy)
		if goRSASignatureContext(copy).Valid {
			t.Fatal("wrong collector/role or substituted scalar gained signature authority")
		}
	}
}

func TestGoRSARawPSSCannotBecomeLegacyApproval(t *testing.T) {
	for _, use := range []string{"raw-signing-source-observation", "raw-verification-source-observation"} {
		op := model.OperationSigning
		if use == "raw-verification-source-observation" {
			op = model.OperationVerification
		}
		f := model.Finding{RuleID: "go-rsa-signature", Detector: "go-ast-v4", Use: use, Parameters: &model.CryptographicParameters{Padding: "PSS", Operation: op, OperationConfidence: "HIGH"}}
		result := (NISTBaseline{}).Evaluate([]model.Finding{f}, model.Coverage{}, 0).Findings[0]
		if result.Classical.Status != model.Red {
			t.Fatal("invalid raw PSS became legacy approval")
		}
	}
}
