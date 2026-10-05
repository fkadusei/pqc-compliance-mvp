package classical

import (
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

func webCryptoSourceOperation(p cryptodb.WebCryptoSource) operationContext {
	if !p.Valid {
		return operationContext{model.OperationUnknown, "LOW"}
	}
	switch p.Role {
	case "message-authentication-source":
		return operationContext{model.OperationMessageAuthentication, "MEDIUM"}
	case "verification-source":
		return operationContext{model.OperationVerification, "MEDIUM"}
	case "encryption-source":
		return operationContext{model.OperationEncryption, "MEDIUM"}
	case "decryption-source":
		return operationContext{model.OperationDecryption, "MEDIUM"}
	}
	return operationContext{model.OperationUnknown, "LOW"}
}

func javascriptWebCryptoContext(f model.Finding) cryptodb.WebCryptoSource {
	if f.RuleID != cryptodb.JavaScriptWebCryptoRule || f.Detector != "javascript-tree-sitter-v5" && f.Detector != "javascript-lexical-v5" && f.Detector != "typescript-tree-sitter-v2" && f.Detector != "typescript-lexical-v2" {
		return cryptodb.WebCryptoSource{}
	}
	valid := func(p cryptodb.WebCryptoSource) bool {
		return p.Valid && p.Label == f.Algorithm && p.Role == f.Use && p.QuantumRisk == f.QuantumRisk
	}
	if len(f.SemanticFacts) > 0 {
		p := cryptodb.WebCryptoSourceParameters(f.SemanticFacts)
		if valid(p) {
			return p
		}
		return cryptodb.WebCryptoSource{}
	}
	if f.Evidence != "" || f.Parameters == nil || f.Parameters.Validate() != nil {
		return cryptodb.WebCryptoSource{}
	}
	for _, method := range []string{"generateKey", "importKey", "sign", "verify", "encrypt", "decrypt"} {
		for _, selector := range []string{"unknown", "HMAC", "RSA-OAEP"} {
			for _, digest := range []string{"unknown", "SHA-1", "SHA-256", "SHA-384", "SHA-512"} {
				for _, role := range []string{f.Use, "unresolved"} {
					p := cryptodb.WebCryptoSourceParameters([]string{"webcrypto." + method + "(<opaque>); role=" + role + "; selector=" + selector + "; digest=" + digest + "; provenance=bounded-webcrypto-v1"})
					op := webCryptoSourceOperation(p)
					if valid(p) && *f.Parameters == (model.CryptographicParameters{Digest: p.Digest, Padding: p.Padding, Operation: op.Operation, OperationConfidence: op.Confidence}) {
						return p
					}
				}
			}
		}
	}
	return cryptodb.WebCryptoSource{}
}
