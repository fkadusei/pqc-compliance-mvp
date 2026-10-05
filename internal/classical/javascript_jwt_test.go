package classical

import (
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
	"testing"
)

func TestJWTPrunedContextRejectsInventedProperties(t *testing.T) {
	f := model.Finding{RuleID: cryptodb.JavaScriptJWTRule, Detector: "javascript-lexical-v4", Algorithm: "RSA (JWS RS256 source request)", Use: "signing-source-observation", QuantumRisk: true, Parameters: &model.CryptographicParameters{Digest: "SHA-256", Padding: "PKCS1v1.5", Operation: model.OperationSigning, OperationConfidence: "MEDIUM"}}
	if !javascriptJWTContext(f).Valid {
		t.Fatal("valid request metadata rejected")
	}
	for _, change := range []func(*model.Finding){func(f *model.Finding) { f.Detector = "javascript-lexical-v3" }, func(f *model.Finding) { f.Algorithm = "HMAC (JWS HS256 source request)" }, func(f *model.Finding) { f.QuantumRisk = false }, func(f *model.Finding) { f.Use = "factory-observation" }, func(f *model.Finding) { f.Parameters.KeySizeBits = 2048 }, func(f *model.Finding) { f.Parameters.Curve = "P-256" }, func(f *model.Finding) { f.Parameters.EstimatedSecurityStrengthBits = 128 }, func(f *model.Finding) { f.Parameters.OperationConfidence = "HIGH" }, func(f *model.Finding) { f.Parameters.Padding = "PSS" }, func(f *model.Finding) { f.Evidence = "opaque" }} {
		copy := f
		p := *f.Parameters
		copy.Parameters = &p
		change(&copy)
		if javascriptJWTContext(copy).Valid {
			t.Fatal("invented JWT metadata gained authority")
		}
	}
}
