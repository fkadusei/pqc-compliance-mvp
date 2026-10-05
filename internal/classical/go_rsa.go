package classical

import (
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

func goRSASignatureContext(f model.Finding) (out cryptodb.GoRSASignature) {
	if f.RuleID != "go-rsa-signature" || f.Detector != "go-ast-v4" {
		return
	}
	if len(f.SemanticFacts) > 0 {
		return cryptodb.GoRSASignatureParameters(f.SemanticFacts)
	}
	if f.Evidence != "" || f.Parameters == nil || f.Parameters.Validate() != nil {
		return
	}
	p := f.Parameters
	role, operation, confidence := "", model.OperationUnknown, "HIGH"
	switch f.Use {
	case "signing-source-observation":
		role, operation = "signing", model.OperationSigning
	case "verification-source-observation":
		role, operation = "verification", model.OperationVerification
	case "raw-signing-source-observation":
		role, operation, out.Raw = "signing", model.OperationSigning, true
	case "raw-verification-source-observation":
		role, operation, out.Raw = "verification", model.OperationVerification, true
	case "unresolved-operation-observation":
		role, confidence = "unresolved", "LOW"
	default:
		return
	}
	if *p != (model.CryptographicParameters{Padding: p.Padding, Digest: p.Digest, Operation: operation, OperationConfidence: confidence}) || p.Padding != "PSS" && p.Padding != "PKCS1v1.5" {
		return cryptodb.GoRSASignature{}
	}
	switch p.Digest {
	case "", "MD5", "MD5-SHA1", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/224", "SHA-512/256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512":
	default:
		return cryptodb.GoRSASignature{}
	}
	if (out.Raw || role == "unresolved") && p.Digest != "" {
		return cryptodb.GoRSASignature{}
	}
	out.Role, out.Digest, out.Padding, out.Valid = role, p.Digest, p.Padding, true
	return
}
