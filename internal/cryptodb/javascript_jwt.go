package cryptodb

import "strings"

const JavaScriptJWTRule = "javascript-jwt-signature"

func JWTSelector(value string) bool {
	switch value {
	case "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "none":
		return true
	}
	return false
}

type JWTSource struct {
	Library, API, Role, Selector, Digest, Padding, Label string
	QuantumRisk, Valid                                   bool
}

func JWTSourceParameters(facts []string) (p JWTSource) {
	if len(facts) != 1 || len(facts[0]) > 192 {
		return
	}
	parts := strings.Split(facts[0], "; ")
	if len(parts) != 4 || parts[3] != "provenance=bounded-javascript-jwt-v1" {
		return
	}
	call := strings.TrimSuffix(parts[0], "(<opaque>)")
	names := strings.Split(call, ".")
	if call == parts[0] || len(names) != 2 || names[0] != "jws" && names[0] != "jsonwebtoken" {
		return
	}
	p.Library, p.API = names[0], names[1]
	role := ""
	switch p.API {
	case "sign":
		role = "signing"
	case "verify":
		role = "verification"
	case "createSign":
		role = "signing-factory"
	case "createVerify":
		role = "verification-factory"
	default:
		return JWTSource{}
	}
	if p.Library == "jsonwebtoken" && p.API != "sign" && p.API != "verify" {
		return JWTSource{}
	}
	if parts[1] != "role="+role && parts[1] != "role=unresolved" || !strings.HasPrefix(parts[2], "selector=") {
		return JWTSource{}
	}
	p.Role = strings.TrimPrefix(parts[1], "role=")
	selector := strings.TrimPrefix(parts[2], "selector=")
	if selector != "unknown" && !JWTSelector(selector) || p.Role == "unresolved" && selector != "unknown" {
		return JWTSource{}
	}
	if p.Library == "jsonwebtoken" && p.API == "verify" && selector != "unknown" {
		return JWTSource{} // A verification allowlist cannot establish the selected algorithm.
	}
	p.Label = "Unresolved JWT/JWS signature source call"
	if selector != "unknown" {
		p.Selector = selector
		if selector == "none" {
			p.Label = "Unsigned JWS (none source request)"
		} else {
			p.Digest = "SHA-" + selector[2:]
			primitive := "HMAC"
			switch selector[:2] {
			case "RS":
				primitive, p.Padding, p.QuantumRisk = "RSA", "PKCS1v1.5", true
			case "PS":
				primitive, p.Padding, p.QuantumRisk = "RSA", "PSS", true
			case "ES":
				primitive, p.QuantumRisk = "ECDSA", true
			}
			p.Label = primitive + " (JWS " + selector + " source request)"
		}
	}
	p.Valid = true
	return
}
