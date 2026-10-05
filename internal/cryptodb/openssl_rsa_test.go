package cryptodb

import "testing"

func TestOpenSSLRSASourceClosedRoles(t *testing.T) {
	good := map[string]string{
		"RSA_new":                          "object-construction",
		"RSA_generate_key_ex":              "key-generation-request",
		"EVP_RSA_gen":                      "key-generation-request",
		"EVP_PKEY_CTX_new_id":              "context-construction",
		"EVP_PKEY_CTX_new_from_name":       "context-construction",
		"EVP_PKEY_CTX_set_rsa_keygen_bits": "key-configuration-request",
	}
	for method, role := range good {
		fact := "openssl." + method + "(<opaque>); role=" + role + "; selector=RSA; provenance=bounded-openssl-rsa-v1"
		p := OpenSSLRSASourceParameters([]string{fact})
		if !p.Valid || p.Method != method || p.Role != role || p.QuantumRisk != (role == "key-generation-request") {
			t.Fatalf("rejected closed profile: %+v", p)
		}
	}
	for _, fact := range []string{
		"openssl.RSA_new(<opaque>); role=key-generation-request; selector=RSA; provenance=bounded-openssl-rsa-v1",
		"openssl.EVP_RSA_gen(<opaque>); role=context-construction; selector=RSA; provenance=bounded-openssl-rsa-v1",
		"openssl.RSA_new(KEY_CANARY); role=object-construction; selector=RSA; provenance=bounded-openssl-rsa-v1",
		"openssl.RSA_new(<opaque>); role=object-construction; selector=EC; provenance=bounded-openssl-rsa-v1",
		"openssl.RSA_new(<opaque>); role=object-construction; selector=RSA; provenance=bounded-openssl-rsa-v1; extra=key",
	} {
		if OpenSSLRSASourceParameters([]string{fact}).Valid {
			t.Fatalf("accepted forged profile: %s", fact)
		}
	}
}
