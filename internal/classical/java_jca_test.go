package classical

import (
	"github.com/example/pqcscan/internal/model"
	"testing"
)

func TestJavaJCAPrunedContextRejectsInventedProperties(t *testing.T) {
	f := model.Finding{RuleID: "java-hash-factory", Detector: "java-lexical-v5", Algorithm: "SHA-1 (hash factory)", Use: "factory-observation", Parameters: &model.CryptographicParameters{Digest: "SHA-1", Operation: model.OperationUnknown, OperationConfidence: "LOW"}}
	if !javaJCAContext(f).Valid {
		t.Fatal("valid pruned factory rejected")
	}
	for _, change := range []func(*model.Finding){
		func(f *model.Finding) { f.Detector = "java-lexical-v4" },
		func(f *model.Finding) { f.RuleID = "java-secret-key-factory" },
		func(f *model.Finding) { f.Algorithm = "SHA-256 (hash factory)" },
		func(f *model.Finding) { f.Use = "hashing" },
		func(f *model.Finding) { f.Evidence = "opaque" },
		func(f *model.Finding) { f.Parameters.KeySizeBits = 256 },
		func(f *model.Finding) { f.Parameters.EstimatedSecurityStrengthBits = 128 },
		func(f *model.Finding) { f.Parameters.PBKDF2Iterations = 185000 },
		func(f *model.Finding) { f.Parameters.Operation = model.OperationHashing },
	} {
		copy := f
		p := *f.Parameters
		copy.Parameters = &p
		change(&copy)
		if javaJCAContext(copy).Valid {
			t.Fatal("substitution gained factory authority")
		}
	}
}
