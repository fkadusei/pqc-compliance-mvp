package classical

import (
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
	"strings"
)

func jwtSourceOperation(p cryptodb.JWTSource) operationContext {
	if !p.Valid {
		return operationContext{model.OperationUnknown, "LOW"}
	}
	switch p.Role {
	case "signing":
		if strings.HasPrefix(p.Selector, "HS") {
			return operationContext{model.OperationMessageAuthentication, "MEDIUM"}
		}
		return operationContext{model.OperationSigning, "MEDIUM"}
	case "verification":
		return operationContext{model.OperationVerification, "MEDIUM"}
	}
	return operationContext{model.OperationUnknown, "LOW"}
}
func jwtSourceUse(p cryptodb.JWTSource) string {
	switch p.Role {
	case "signing":
		return "signing-source-observation"
	case "verification":
		return "verification-source-observation"
	case "signing-factory":
		return "signing-factory-observation"
	case "verification-factory":
		return "verification-factory-observation"
	default:
		return "unresolved-operation-observation"
	}
}
func javascriptJWTContext(f model.Finding) cryptodb.JWTSource {
	if f.RuleID != cryptodb.JavaScriptJWTRule || f.Detector != "javascript-tree-sitter-v4" && f.Detector != "javascript-lexical-v4" {
		return cryptodb.JWTSource{}
	}
	validate := func(p cryptodb.JWTSource) bool {
		return p.Valid && p.Label == f.Algorithm && jwtSourceUse(p) == f.Use && p.QuantumRisk == f.QuantumRisk
	}
	if len(f.SemanticFacts) > 0 {
		p := cryptodb.JWTSourceParameters(f.SemanticFacts)
		if validate(p) {
			return p
		}
		return cryptodb.JWTSource{}
	}
	if f.Evidence != "" || f.Parameters == nil || f.Parameters.Validate() != nil {
		return cryptodb.JWTSource{}
	}
	role, api := "unresolved", "sign"
	switch f.Use {
	case "signing-source-observation":
		role = "signing"
	case "verification-source-observation":
		role, api = "verification", "verify"
	case "signing-factory-observation":
		role, api = "signing-factory", "createSign"
	case "verification-factory-observation":
		role, api = "verification-factory", "createVerify"
	case "unresolved-operation-observation":
	default:
		return cryptodb.JWTSource{}
	}
	for _, selector := range []string{"unknown", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "none"} {
		p := cryptodb.JWTSourceParameters([]string{"jws." + api + "(<opaque>); role=" + role + "; selector=" + selector + "; provenance=bounded-javascript-jwt-v1"})
		op := jwtSourceOperation(p)
		if validate(p) && *f.Parameters == (model.CryptographicParameters{Digest: p.Digest, Padding: p.Padding, Operation: op.Operation, OperationConfidence: op.Confidence}) {
			return p
		}
	}
	return cryptodb.JWTSource{}
}
