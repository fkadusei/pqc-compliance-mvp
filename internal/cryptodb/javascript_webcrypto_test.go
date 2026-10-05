package cryptodb

import "testing"

func TestWebCryptoSourceClosedProfiles(t *testing.T) {
	good := []string{
		"webcrypto.generateKey(<opaque>); role=key-generation-request; selector=HMAC; digest=SHA-256; provenance=bounded-webcrypto-v1",
		"webcrypto.importKey(<opaque>); role=key-import-request; selector=RSA-OAEP; digest=unknown; provenance=bounded-webcrypto-v1",
		"webcrypto.sign(<opaque>); role=message-authentication-source; selector=HMAC; digest=unknown; provenance=bounded-webcrypto-v1",
		"webcrypto.encrypt(<opaque>); role=encryption-source; selector=RSA-OAEP; digest=unknown; provenance=bounded-webcrypto-v1",
	}
	for _, fact := range good {
		if !WebCryptoSourceParameters([]string{fact}).Valid {
			t.Fatalf("rejected closed profile: %s", fact)
		}
	}
	bad := []string{
		"webcrypto.sign(<opaque>); role=encryption-source; selector=HMAC; digest=unknown; provenance=bounded-webcrypto-v1",
		"webcrypto.encrypt(<opaque>); role=encryption-source; selector=HMAC; digest=unknown; provenance=bounded-webcrypto-v1",
		"webcrypto.sign(<opaque>); role=message-authentication-source; selector=RSA-OAEP; digest=unknown; provenance=bounded-webcrypto-v1",
		"webcrypto.sign(<opaque>); role=message-authentication-source; selector=unknown; digest=SHA-256; provenance=bounded-webcrypto-v1",
		"webcrypto.sign(<opaque>); role=message-authentication-source; selector=HMAC; digest=MD5; provenance=bounded-webcrypto-v1",
		"webcrypto.sign(KEY_CANARY); role=message-authentication-source; selector=HMAC; digest=unknown; provenance=bounded-webcrypto-v1",
		"webcrypto.sign(<opaque>); role=message-authentication-source; selector=HMAC; digest=unknown; provenance=bounded-webcrypto-v1; key=secret",
	}
	for _, fact := range bad {
		if WebCryptoSourceParameters([]string{fact}).Valid {
			t.Fatalf("accepted forged profile: %s", fact)
		}
	}
}
