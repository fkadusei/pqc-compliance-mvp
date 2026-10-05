package cryptodb

import "testing"

func TestJWTSourceProfileRejectsSubstitution(t *testing.T) {
	base := "jws.verify(<opaque>); role=verification; selector=PS384; provenance=bounded-javascript-jwt-v1"
	p := JWTSourceParameters([]string{base})
	if !p.Valid || p.Label != "RSA (JWS PS384 source request)" || p.Digest != "SHA-384" || p.Padding != "PSS" || !p.QuantumRisk {
		t.Fatal("declared JWS mapping")
	}
	for _, facts := range [][]string{{base, base}, {base + "; key-size=2048"}, {"jws.verify(<opaque>); role=signing; selector=RS256; provenance=bounded-javascript-jwt-v1"}, {"jws.verify(<opaque>); role=unresolved; selector=RS256; provenance=bounded-javascript-jwt-v1"}, {"other.sign(<opaque>); role=signing; selector=RS256; provenance=bounded-javascript-jwt-v1"}, {"jsonwebtoken.createSign(<opaque>); role=signing-factory; selector=RS256; provenance=bounded-javascript-jwt-v1"}, {"jws.sign(<opaque>); role=signing; selector=SECRET_CANARY; provenance=bounded-javascript-jwt-v1"}, {"jws.sign(<opaque>); role=signing; selector=rs256; provenance=bounded-javascript-jwt-v1"}} {
		if JWTSourceParameters(facts).Valid {
			t.Fatal("substituted JWS profile accepted")
		}
	}
	if JWTSourceParameters([]string{"jsonwebtoken.verify(<opaque>); role=verification; selector=RS256; provenance=bounded-javascript-jwt-v1"}).Valid {
		t.Fatal("JWT verification allowlist fabricated a selected algorithm")
	}
}

func TestJWTSourceClosedSelectorMappings(t *testing.T) {
	for _, row := range []struct {
		selector, label, digest, padding string
		risk                             bool
	}{
		{"HS256", "HMAC", "SHA-256", "", false}, {"HS384", "HMAC", "SHA-384", "", false}, {"HS512", "HMAC", "SHA-512", "", false},
		{"RS256", "RSA", "SHA-256", "PKCS1v1.5", true}, {"RS384", "RSA", "SHA-384", "PKCS1v1.5", true}, {"RS512", "RSA", "SHA-512", "PKCS1v1.5", true},
		{"PS256", "RSA", "SHA-256", "PSS", true}, {"PS384", "RSA", "SHA-384", "PSS", true}, {"PS512", "RSA", "SHA-512", "PSS", true},
		{"ES256", "ECDSA", "SHA-256", "", true}, {"ES384", "ECDSA", "SHA-384", "", true}, {"ES512", "ECDSA", "SHA-512", "", true},
	} {
		p := JWTSourceParameters([]string{"jws.sign(<opaque>); role=signing; selector=" + row.selector + "; provenance=bounded-javascript-jwt-v1"})
		if !p.Valid || p.Label != row.label+" (JWS "+row.selector+" source request)" || p.Digest != row.digest || p.Padding != row.padding || p.QuantumRisk != row.risk {
			t.Fatalf("selector mapping mismatch: %s", row.selector)
		}
	}
}
