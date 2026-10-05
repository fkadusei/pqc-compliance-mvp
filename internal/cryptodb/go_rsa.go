package cryptodb

import "strings"

type GoRSASignature struct {
	Method, Role, Digest, Padding string
	Raw, Valid                    bool
}

func GoRSASignatureParameters(facts []string) (out GoRSASignature) {
	if len(facts) != 1 {
		return
	}
	p := strings.Split(facts[0], "; ")
	if len(p) != 4 || p[3] != "provenance=bounded-go-rsa-signature-v1" {
		return
	}
	name := strings.TrimSuffix(p[0], "(<redacted>)")
	if name == p[0] {
		return
	}
	expected := "signing"
	switch name {
	case "rsa.SignPKCS1v15":
		out.Method, out.Padding = "SignPKCS1v15", "PKCS1v1.5"
	case "rsa.VerifyPKCS1v15":
		out.Method, out.Padding, expected = "VerifyPKCS1v15", "PKCS1v1.5", "verification"
	case "rsa.SignPSS":
		out.Method, out.Padding = "SignPSS", "PSS"
	case "rsa.VerifyPSS":
		out.Method, out.Padding, expected = "VerifyPSS", "PSS", "verification"
	default:
		return GoRSASignature{}
	}
	if p[1] != "role="+expected && p[1] != "role=unresolved" {
		return GoRSASignature{}
	}
	out.Role = strings.TrimPrefix(p[1], "role=")
	if !strings.HasPrefix(p[2], "digest=") {
		return GoRSASignature{}
	}
	digest := strings.TrimPrefix(p[2], "digest=")
	switch digest {
	case "unknown", "raw", "MD5", "MD5-SHA1", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/224", "SHA-512/256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512":
	default:
		return GoRSASignature{}
	}
	if out.Role == "unresolved" && digest != "unknown" {
		return GoRSASignature{}
	}
	out.Raw = digest == "raw"
	if digest != "unknown" && !out.Raw {
		out.Digest = digest
	}
	out.Valid = true
	return
}
