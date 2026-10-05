package cryptodb

import "testing"

func TestGoRSASignatureProfileClosed(t *testing.T) {
	valid := "rsa.SignPSS(<redacted>); role=signing; digest=SHA-256; provenance=bounded-go-rsa-signature-v1"
	if !GoRSASignatureParameters([]string{valid}).Valid {
		t.Fatal("valid closed signature profile rejected")
	}
	for _, facts := range [][]string{
		{valid, valid},
		{"rsa.SignPSS(KEY_CANARY); role=signing; digest=SHA-256; provenance=bounded-go-rsa-signature-v1"},
		{"rsa.SignPSS(<redacted>); role=verification; digest=SHA-256; provenance=bounded-go-rsa-signature-v1"},
		{"rsa.SignPSS(<redacted>); role=unresolved; digest=SHA-256; provenance=bounded-go-rsa-signature-v1"},
		{"rsa.SignPSS(<redacted>); role=signing; digest=unapproved; provenance=bounded-go-rsa-signature-v1"},
		{"rsa.SignPSS(<redacted>); role=signing; digest=SHA-256; provenance=bounded-go-rsa-signature-v2"},
	} {
		if GoRSASignatureParameters(facts).Valid {
			t.Fatal("ambiguous/private/unknown profile gained authority")
		}
	}
}
