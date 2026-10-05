package classical

import (
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

func TestOpenSSLPrunedContextRejectsInventedKeyProperties(t *testing.T) {
	f := model.Finding{RuleID: cryptodb.OpenSSLRSASourceRule, Detector: "c-family-lexical-v2", Algorithm: "RSA key context (OpenSSL source request)", Use: "context-construction", Parameters: &model.CryptographicParameters{Operation: model.OperationUnknown, OperationConfidence: "LOW"}}
	if !opensslRSASourceContext(f).Valid {
		t.Fatal("valid source-only metadata rejected")
	}
	for _, change := range []func(*model.Finding){
		func(f *model.Finding) { f.Detector = "c-family-lexical-v1" },
		func(f *model.Finding) { f.Algorithm = "RSA key generation (OpenSSL source request)" },
		func(f *model.Finding) { f.QuantumRisk = true },
		func(f *model.Finding) { f.Use = "key-generation-request" },
		func(f *model.Finding) { f.Parameters.KeySizeBits = 2048 },
		func(f *model.Finding) { f.Parameters.EstimatedSecurityStrengthBits = 112 },
		func(f *model.Finding) { f.Parameters.Operation = model.OperationKeyGeneration },
		func(f *model.Finding) { f.Parameters.OperationConfidence = "HIGH" },
		func(f *model.Finding) { f.Evidence = "opaque" },
	} {
		copy := f
		p := *f.Parameters
		copy.Parameters = &p
		change(&copy)
		if opensslRSASourceContext(copy).Valid {
			t.Fatal("invented OpenSSL key/operation metadata gained authority")
		}
	}
}
