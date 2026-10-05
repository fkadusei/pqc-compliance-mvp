package classical

import (
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

func javaJCAContext(f model.Finding) cryptodb.JavaJCAFactory {
	if (f.RuleID != "java-hash-factory" && f.RuleID != "java-secret-key-factory") ||
		(f.Detector != "java-tree-sitter-v5" && f.Detector != "java-lexical-v5") || f.Use != "factory-observation" {
		return cryptodb.JavaJCAFactory{}
	}
	if len(f.SemanticFacts) > 0 {
		p := cryptodb.JavaJCAFactoryParameters(f.SemanticFacts)
		if p.Valid && (p.Type == "MessageDigest") == (f.RuleID == "java-hash-factory") && p.Label == f.Algorithm {
			return p
		}
		return cryptodb.JavaJCAFactory{}
	}
	if f.Evidence != "" || f.Parameters == nil || f.Parameters.Validate() != nil {
		return cryptodb.JavaJCAFactory{}
	}
	typ := "SecretKeyFactory"
	if f.RuleID == "java-hash-factory" {
		typ = "MessageDigest"
	}
	selectors := []string{"unknown", "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/224", "SHA-512/256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "AES", "ARCFOUR", "ChaCha20", "PBKDF2WithHmacSHA1", "PBKDF2WithHmacSHA224", "PBKDF2WithHmacSHA256", "PBKDF2WithHmacSHA384", "PBKDF2WithHmacSHA512", "DES", "DESede", "PBEWithMD5AndDES", "PBEWithSHA1AndDESede", "PBEWithHmacSHA256AndAES_128", "PBEWithHmacSHA256AndAES_256"}
	for _, selector := range selectors {
		p := cryptodb.JavaJCAFactoryParameters([]string{typ + ".getInstance(<opaque>); factory-observation; selector=" + selector + "; provenance=bounded-java-jca-factory-v1"})
		if p.Valid && p.Label == f.Algorithm && *f.Parameters == (model.CryptographicParameters{Digest: p.Digest, Operation: model.OperationUnknown, OperationConfidence: "LOW"}) {
			return p
		}
	}
	return cryptodb.JavaJCAFactory{}
}
