package cryptodb

import "strings"

// JavaJCASelector recognizes source requests, not an installed provider or use.
// SHA/SHA1 are documented SUN aliases. Custom providers remain unverified.
func JavaJCASelector(typ, value string) string {
	if typ == "MessageDigest" {
		switch strings.ToUpper(value) {
		case "SHA", "SHA1", "SHA-1":
			return "SHA-1"
		case "MD5", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/224", "SHA-512/256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512":
			return strings.ToUpper(value)
		}
	}
	if typ == "SecretKeyFactory" {
		for _, name := range []string{"AES", "ARCFOUR", "ChaCha20", "PBKDF2WithHmacSHA1", "PBKDF2WithHmacSHA224", "PBKDF2WithHmacSHA256", "PBKDF2WithHmacSHA384", "PBKDF2WithHmacSHA512", "DES", "DESede", "PBEWithMD5AndDES", "PBEWithSHA1AndDESede", "PBEWithHmacSHA256AndAES_128", "PBEWithHmacSHA256AndAES_256"} {
			if strings.EqualFold(value, name) {
				return name
			}
		}
	}
	return ""
}

type JavaJCAFactory struct {
	Type, Selector, Digest, Label string
	Valid                         bool
}

// JavaJCAFactoryParameters accepts exactly one closed per-call profile.
func JavaJCAFactoryParameters(facts []string) (out JavaJCAFactory) {
	if len(facts) != 1 {
		return
	}
	p := strings.Split(facts[0], "; ")
	if len(p) != 4 || p[1] != "factory-observation" || p[3] != "provenance=bounded-java-jca-factory-v1" {
		return
	}
	for _, typ := range []string{"MessageDigest", "SecretKeyFactory"} {
		if p[0] == typ+".getInstance(<opaque>)" {
			out.Type = typ
		}
	}
	if out.Type == "" || !strings.HasPrefix(p[2], "selector=") {
		return JavaJCAFactory{}
	}
	selector := strings.TrimPrefix(p[2], "selector=")
	if selector != "unknown" && (JavaJCASelector(out.Type, selector) != selector || selector == "") {
		return JavaJCAFactory{}
	}
	if selector != "unknown" {
		out.Selector = selector
	}
	out.Label = "Unresolved secret-key factory"
	if out.Type == "MessageDigest" {
		out.Label = "Unresolved hash factory"
		if out.Selector != "" {
			out.Label, out.Digest = out.Selector+" (hash factory)", out.Selector
		}
	} else if out.Selector != "" {
		out.Label = out.Selector + " (secret-key factory)"
		if strings.HasPrefix(out.Selector, "PBKDF2WithHmacSHA") {
			out.Digest = "SHA-" + strings.TrimPrefix(out.Selector, "PBKDF2WithHmacSHA")
		} else {
			switch out.Selector {
			case "PBEWithMD5AndDES":
				out.Digest = "MD5"
			case "PBEWithSHA1AndDESede":
				out.Digest = "SHA-1"
			case "PBEWithHmacSHA256AndAES_128", "PBEWithHmacSHA256AndAES_256":
				out.Digest = "SHA-256"
			}
		}
	}
	out.Valid = true
	return
}
