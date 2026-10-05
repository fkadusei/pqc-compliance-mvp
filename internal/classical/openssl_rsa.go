package classical

import (
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

func openSSLRSASourceOperation(p cryptodb.OpenSSLRSASource) operationContext {
	if p.Valid && p.Role == "key-generation-request" {
		return operationContext{model.OperationKeyGeneration, "MEDIUM"}
	}
	return operationContext{model.OperationUnknown, "LOW"}
}

func opensslRSASourceContext(f model.Finding) cryptodb.OpenSSLRSASource {
	if f.RuleID != cryptodb.OpenSSLRSASourceRule || f.Detector != "c-tree-sitter-v2" && f.Detector != "cpp-tree-sitter-v2" && f.Detector != "c-family-lexical-v2" {
		return cryptodb.OpenSSLRSASource{}
	}
	valid := func(p cryptodb.OpenSSLRSASource) bool {
		return p.Valid && p.Label == f.Algorithm && p.Role == f.Use && p.QuantumRisk == f.QuantumRisk
	}
	if len(f.SemanticFacts) > 0 {
		p := cryptodb.OpenSSLRSASourceParameters(f.SemanticFacts)
		if valid(p) {
			return p
		}
		return cryptodb.OpenSSLRSASource{}
	}
	if f.Evidence != "" || f.Parameters == nil || f.Parameters.Validate() != nil {
		return cryptodb.OpenSSLRSASource{}
	}
	for _, method := range []string{"RSA_new", "RSA_generate_key_ex", "EVP_RSA_gen", "EVP_PKEY_CTX_new_id", "EVP_PKEY_CTX_new_from_name", "EVP_PKEY_CTX_set_rsa_keygen_bits"} {
		p := cryptodb.OpenSSLRSASourceParameters([]string{"openssl." + method + "(<opaque>); role=" + f.Use + "; selector=RSA; provenance=bounded-openssl-rsa-v1"})
		op := openSSLRSASourceOperation(p)
		if valid(p) && *f.Parameters == (model.CryptographicParameters{Operation: op.Operation, OperationConfidence: op.Confidence}) {
			return p
		}
	}
	return cryptodb.OpenSSLRSASource{}
}
