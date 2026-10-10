package classical

import (
	"reflect"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

func TestGoResticSourceRolesNeverApproveStrengthAndPruneExactly(t *testing.T) {
	for _, tc := range []struct{ rule, fact string }{
		{cryptodb.GoScryptSourceRule, "golang.org/x/crypto/scrypt.Key(<opaque>); role=kdf-request-source; requested-cost=unknown; requested-output=unknown; provenance=bounded-go-scrypt-v1"},
		{cryptodb.GoPoly1305SourceRule, "golang.org/x/crypto/poly1305.Sum(<opaque>); role=mac-computation-source; provenance=bounded-go-poly1305-v1"},
		{cryptodb.GoPoly1305SourceRule, "golang.org/x/crypto/poly1305.Verify(<opaque>); role=mac-verification-source; provenance=bounded-go-poly1305-v1"},
		{cryptodb.GoSHA256SourceRule, "crypto/sha256.New(<opaque>); role=hash-construction-source; provenance=bounded-go-sha256-v1"},
		{cryptodb.GoSHA256SourceRule, "crypto/sha256.Sum256(<opaque>); role=hash-computation-source; provenance=bounded-go-sha256-v1"},
		{cryptodb.GoOpenPGPSourceRule, "golang.org/x/crypto/openpgp.CheckArmoredDetachedSignature(<opaque>); role=detached-verification-source; signature-algorithm=unknown; provenance=bounded-go-openpgp-v1"},
	} {
		p := cryptodb.GoResticSourceParameters(tc.rule, tc.fact)
		f := model.Finding{RuleID: tc.rule, Detector: "go-ast-v7", Algorithm: p.Algorithm, Use: p.Role, SemanticFacts: []string{tc.fact}, Evidence: tc.fact, Status: model.Gray}
		a, s := assess(f, EvaluationContext{})
		f.Parameters = extractCryptographicParameters(f, a)
		if a.Status != model.Gray || s.Status != model.ComplianceReviewRequired || a.StrengthBits != 0 || a.Operation != p.Operation || a.OperationConfidence != p.Confidence || f.Parameters.KeySizeBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 {
			t.Fatal("source inventory gained protection assurance")
		}
		original := f
		f.Evidence = ""
		f.SemanticFacts = nil
		pa, ps := assess(f, EvaluationContext{})
		if !reflect.DeepEqual(pa, a) || !reflect.DeepEqual(ps, s) || !goResticSourceContext(f).Valid {
			t.Fatal("pruned projection changed interpretation")
		}
		for _, mutate := range []func(*model.Finding){
			func(f *model.Finding) { f.Parameters.KeySizeBits = 256 },
			func(f *model.Finding) { f.Parameters.EstimatedSecurityStrengthBits = 128 },
			func(f *model.Finding) { f.Parameters.PBKDF2Iterations = 1000 },
			func(f *model.Finding) { f.Use = "production-exempt" },
			func(f *model.Finding) { f.Detector = "pattern-v1" },
			func(f *model.Finding) { f.Evidence = "CANARY" },
			func(f *model.Finding) { f.SemanticFacts = []string{tc.fact + "; key=CANARY"} },
		} {
			changed := f
			params := *f.Parameters
			changed.Parameters = &params
			mutate(&changed)
			if goResticSourceContext(changed).Valid {
				t.Fatal("forged source projection admitted")
			}
		}
		if !cryptodb.GoResticSourceParameters(tc.rule, tc.fact).Valid || original.Status != model.Gray {
			t.Fatal("original immutable fact changed")
		}
	}
}
