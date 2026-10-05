package classical

import (
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

func csharpConstructionConfiguration(f model.Finding) cryptodb.CSharpConstruction {
	c := cryptodb.CSharpConstructionParameters(f.SemanticFacts)
	if len(f.SemanticFacts) > 0 {
		return c
	}
	c.Rule, c.Valid, c.Owned, c.Invalid = f.RuleID, true, f.Use != "unresolved-operation-observation", f.Use == "invalid-factory-observation"
	if !c.Owned || f.Parameters == nil || f.Parameters.Validate() != nil {
		return c
	}
	switch f.RuleID {
	case "rsa":
		c.KeyBits = f.Parameters.KeySizeBits
	case "aes-gcm":
		c.TagBits = f.Parameters.AuthenticationTagBits
	case "pbkdf2":
		c.Iterations = f.Parameters.PBKDF2Iterations
		switch f.Parameters.Digest {
		case "SHA-1", "SHA-256", "SHA-384", "SHA-512":
			c.Digest = f.Parameters.Digest
		}
	}
	return c
}

// Preserve already-validated source-operation metadata after worker pruning.
// Construction/request uses are excluded; metadata does not prove runtime use.
func csharpPrunedRSAOperation(f model.Finding) (model.CryptographicParameters, bool) {
	if f.Detector != "csharp-tree-sitter-v9" && f.Detector != "csharp-lexical-v9" && f.Detector != "csharp-tree-sitter-v8" && f.Detector != "csharp-lexical-v8" && f.Detector != "csharp-tree-sitter-v7" && f.Detector != "csharp-lexical-v7" && f.Detector != "csharp-tree-sitter-v6" && f.Detector != "csharp-lexical-v6" || f.RuleID != "rsa" || f.Use != "signature/key-establishment" || len(f.SemanticFacts) != 0 || f.Evidence != "" || f.Parameters == nil || f.Parameters.Validate() != nil || f.Parameters.OperationConfidence != "HIGH" {
		return model.CryptographicParameters{}, false
	}
	switch f.Parameters.Operation {
	case model.OperationSigning, model.OperationVerification, model.OperationEncryption, model.OperationDecryption:
		return *f.Parameters, true
	}
	return model.CryptographicParameters{}, false
}
