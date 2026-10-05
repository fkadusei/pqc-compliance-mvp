package classical

import (
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

func TestWebCryptoPrunedContextRejectsInventedKeyProperties(t *testing.T) {
	f := model.Finding{RuleID: cryptodb.JavaScriptWebCryptoRule, Detector: "javascript-lexical-v5", Algorithm: "RSA-OAEP (WebCrypto source request)", Use: "encryption-source", QuantumRisk: true, Parameters: &model.CryptographicParameters{Padding: "OAEP", Operation: model.OperationEncryption, OperationConfidence: "MEDIUM"}}
	if !javascriptWebCryptoContext(f).Valid {
		t.Fatal("valid source-only metadata rejected")
	}
	for _, change := range []func(*model.Finding){
		func(f *model.Finding) { f.Detector = "javascript-lexical-v4" },
		func(f *model.Finding) { f.Algorithm = "HMAC (WebCrypto source request)" },
		func(f *model.Finding) { f.QuantumRisk = false },
		func(f *model.Finding) { f.Use = "key-generation-request" },
		func(f *model.Finding) { f.Parameters.KeySizeBits = 2048 },
		func(f *model.Finding) { f.Parameters.EstimatedSecurityStrengthBits = 112 },
		func(f *model.Finding) { f.Parameters.Digest = "SHA-256" },
		func(f *model.Finding) { f.Parameters.OperationConfidence = "HIGH" },
		func(f *model.Finding) { f.Evidence = "opaque" },
	} {
		copy := f
		p := *f.Parameters
		copy.Parameters = &p
		change(&copy)
		if javascriptWebCryptoContext(copy).Valid {
			t.Fatal("invented WebCrypto key/operation metadata gained authority")
		}
	}
}

func TestWebCryptoDeclaredSHA1RemainsReviewNotApproval(t *testing.T) {
	fact := "webcrypto.importKey(<opaque>); role=key-import-request; selector=HMAC; digest=SHA-1; provenance=bounded-webcrypto-v1"
	f := model.Finding{RuleID: cryptodb.JavaScriptWebCryptoRule, Detector: "javascript-tree-sitter-v5", Algorithm: "HMAC (WebCrypto SHA-1 source request)", Use: "key-import-request", SemanticFacts: []string{fact}, Status: model.Gray}
	r := (NISTBaseline{}).Evaluate([]model.Finding{f}, model.Coverage{}, 0)
	got := r.Findings[0]
	if got.Classical == nil || got.Classical.Status != model.Yellow || got.Parameters == nil || got.Parameters.Digest != "SHA-1" || got.Parameters.KeySizeBits != 0 || got.Parameters.EstimatedSecurityStrengthBits != 0 {
		t.Fatalf("SHA-1 request assessment: %+v", got)
	}
}
