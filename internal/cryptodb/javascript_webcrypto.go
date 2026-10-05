package cryptodb

import "strings"

const JavaScriptWebCryptoRule = "javascript-webcrypto-source"

// WebCryptoSource describes a source request, never a key or a successful
// operation. In particular, Digest is a declared selector, not a key property.
type WebCryptoSource struct {
	Method, Role, Selector, Digest, Label, Padding string
	QuantumRisk                                    bool
	Valid                                          bool
}

func WebCryptoSourceParameters(facts []string) (p WebCryptoSource) {
	if len(facts) != 1 || len(facts[0]) > 220 {
		return
	}
	parts := strings.Split(facts[0], "; ")
	if len(parts) != 5 || parts[4] != "provenance=bounded-webcrypto-v1" || !strings.HasPrefix(parts[0], "webcrypto.") || !strings.HasSuffix(parts[0], "(<opaque>)") {
		return
	}
	p.Method = strings.TrimSuffix(strings.TrimPrefix(parts[0], "webcrypto."), "(<opaque>)")
	role := ""
	switch p.Method {
	case "generateKey":
		role = "key-generation-request"
	case "importKey":
		role = "key-import-request"
	case "sign":
		role = "message-authentication-source"
	case "verify":
		role = "verification-source"
	case "encrypt":
		role = "encryption-source"
	case "decrypt":
		role = "decryption-source"
	default:
		return WebCryptoSource{}
	}
	if parts[1] != "role="+role && parts[1] != "role=unresolved" || !strings.HasPrefix(parts[2], "selector=") || !strings.HasPrefix(parts[3], "digest=") {
		return WebCryptoSource{}
	}
	p.Role = strings.TrimPrefix(parts[1], "role=")
	p.Selector = strings.TrimPrefix(parts[2], "selector=")
	digest := strings.TrimPrefix(parts[3], "digest=")
	switch digest {
	case "unknown", "SHA-1", "SHA-256", "SHA-384", "SHA-512":
	default:
		return WebCryptoSource{}
	}
	if p.Selector != "unknown" && p.Selector != "HMAC" && p.Selector != "RSA-OAEP" || p.Role == "unresolved" && (p.Selector != "unknown" || digest != "unknown") {
		return WebCryptoSource{}
	}
	if p.Selector == "unknown" && digest != "unknown" || p.Selector == "HMAC" && (p.Method == "encrypt" || p.Method == "decrypt") || p.Selector == "RSA-OAEP" && (p.Method == "sign" || p.Method == "verify") {
		return WebCryptoSource{}
	}
	p.Label = "Unresolved WebCrypto source call"
	if p.Selector != "unknown" {
		p.Label = p.Selector + " (WebCrypto source request)"
		if p.Selector == "RSA-OAEP" {
			p.Padding, p.QuantumRisk = "OAEP", true
		}
	}
	if digest != "unknown" {
		p.Digest = digest
		p.Label = p.Selector + " (WebCrypto " + digest + " source request)"
	}
	p.Valid = true
	return
}
