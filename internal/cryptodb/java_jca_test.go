package cryptodb

import "testing"

func TestJavaJCAProfileIsClosed(t *testing.T) {
	base := "MessageDigest.getInstance(<opaque>); factory-observation; selector=SHA-1; provenance=bounded-java-jca-factory-v1"
	if !JavaJCAFactoryParameters([]string{base}).Valid {
		t.Fatal("valid profile")
	}
	for _, facts := range [][]string{{base, base}, {base + "; iterations=1"}, {"MessageDigest.getInstance(<opaque>); factory-observation; selector=SHA; provenance=bounded-java-jca-factory-v1"}, {"SecretKeyFactory.getInstance(<opaque>); factory-observation; selector=SHA-1; provenance=bounded-java-jca-factory-v1"}, {"MessageDigest.getInstance(<opaque>); factory-observation; selector=SECRET_CANARY; provenance=bounded-java-jca-factory-v1"}} {
		if JavaJCAFactoryParameters(facts).Valid {
			t.Fatal("ambiguous/substituted profile accepted")
		}
	}
}

func TestJavaJCASelectorsCanonicalizeOnlyReviewedAliases(t *testing.T) {
	for input, want := range map[string]string{"SHA": "SHA-1", "sha1": "SHA-1", "sHa-1": "SHA-1", "sha-256": "SHA-256", "SHA3-384": "SHA3-384"} {
		if got := JavaJCASelector("MessageDigest", input); got != want {
			t.Errorf("MessageDigest selector %q = %q, want %q", input, got, want)
		}
	}
	for _, input := range []string{"CUSTOM", "PQC_JAVA_FACTORY_SECRET_CANARY", "SHA-1"} {
		if got := JavaJCASelector("SecretKeyFactory", input); got != "" {
			t.Errorf("SecretKeyFactory selector %q unexpectedly accepted as %q", input, got)
		}
	}
	if got := JavaJCASelector("MessageDigest", "PBKDF2WithHmacSHA1"); got != "" {
		t.Fatalf("KDF PRF was confused with MessageDigest: %q", got)
	}
	for input, want := range map[string]string{
		"pbkdf2withhmacsha256":        "PBKDF2WithHmacSHA256",
		"arcfour":                     "ARCFOUR",
		"aes":                         "AES",
		"chacha20":                    "ChaCha20",
		"pbewithhmacsha256andaes_128": "PBEWithHmacSHA256AndAES_128",
		"PBEWithHmacSHA256AndAES_256": "PBEWithHmacSHA256AndAES_256",
		"PBEWithSHA1AndDESede":        "PBEWithSHA1AndDESede",
	} {
		if got := JavaJCASelector("SecretKeyFactory", input); got != want {
			t.Errorf("SecretKeyFactory selector %q = %q, want %q", input, got, want)
		}
	}
}
