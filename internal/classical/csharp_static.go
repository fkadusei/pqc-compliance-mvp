package classical

import (
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

func csharpStaticDigest(f model.Finding) string {
	if len(f.SemanticFacts) > 0 {
		return cryptodb.CSharpStaticParameters(f.SemanticFacts).Digest
	}
	if f.Parameters == nil || f.Parameters.Validate() != nil {
		return ""
	}
	switch f.Parameters.Digest {
	case "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512":
		return f.Parameters.Digest
	}
	return ""
}
