package classical

import (
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

func TestGoRandomAndSubtleSourceEvidenceCannotProveStrengthOrSafety(t *testing.T) {
	for _, tc := range []struct {
		rule      string
		algorithm string
		use       string
		operation model.CryptoOperation
	}{
		{cryptodb.GoRandomReadRule, "Go crypto/rand source (implementation unresolved)", "random-read-source-observation", model.OperationRandomGeneration},
		{cryptodb.GoConstantTimeCompareRule, "Constant-time comparison", "comparison-source-observation", model.OperationUnknown},
		{cryptodb.GoCTRSourceRule, "CTR (block algorithm unresolved)", "ctr-stream-construction-source", model.OperationUnknown},
		{cryptodb.GoCTRSourceRule, "CTR (block algorithm unresolved)", "ctr-stream-transform-source", model.OperationUnknown},
	} {
		f := model.Finding{RuleID: tc.rule, Algorithm: tc.algorithm, Use: tc.use, Status: model.Gray, Detector: "go-ast-v5", Confidence: "HIGH"}
		result := (NISTBaseline{}).Evaluate([]model.Finding{f}, model.Coverage{FilesDiscovered: 1, FilesScanned: 1}, 0)
		got := result.Findings[0]
		if got.Classical == nil || got.Classical.Status != model.Gray || len(got.Standards) != 1 || got.Standards[0].Status != model.ComplianceReviewRequired ||
			got.Parameters == nil || got.Parameters.Operation != tc.operation || got.Parameters.KeySizeBits != 0 || got.Parameters.EstimatedSecurityStrengthBits != 0 ||
			got.Parameters.Digest != "" || got.Parameters.CipherMode != "" || result.Classical.Status != model.Gray || result.Standards.Status != model.Gray {
			t.Fatalf("Go source-only observation gained an approval or invented parameter: rule=%s result=%+v", tc.rule, result)
		}
	}
}
