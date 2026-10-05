package cryptodb

import "strings"

const OpenSSLRSASourceRule = "openssl-rsa-source"

type OpenSSLRSASource struct {
	Method, Role, Label string
	QuantumRisk         bool
	Valid               bool
}

func OpenSSLRSASourceParameters(facts []string) (out OpenSSLRSASource) {
	if len(facts) != 1 || len(facts[0]) > 196 {
		return
	}
	parts := strings.Split(facts[0], "; ")
	if len(parts) != 4 || parts[2] != "selector=RSA" || parts[3] != "provenance=bounded-openssl-rsa-v1" || !strings.HasPrefix(parts[0], "openssl.") || !strings.HasSuffix(parts[0], "(<opaque>)") {
		return
	}
	out.Method = strings.TrimSuffix(strings.TrimPrefix(parts[0], "openssl."), "(<opaque>)")
	role := ""
	switch out.Method {
	case "RSA_new":
		role, out.Label = "object-construction", "RSA object allocation (OpenSSL source request)"
	case "EVP_PKEY_CTX_new_id", "EVP_PKEY_CTX_new_from_name":
		role, out.Label = "context-construction", "RSA key context (OpenSSL source request)"
	case "EVP_PKEY_CTX_set_rsa_keygen_bits":
		role, out.Label = "key-configuration-request", "RSA key-size configuration (OpenSSL source request)"
	case "RSA_generate_key_ex", "EVP_RSA_gen":
		role, out.Label, out.QuantumRisk = "key-generation-request", "RSA key generation (OpenSSL source request)", true
	default:
		return OpenSSLRSASource{}
	}
	if parts[1] != "role="+role {
		return OpenSSLRSASource{}
	}
	out.Role, out.Valid = role, true
	return
}
