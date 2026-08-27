package model

import "testing"

func TestCryptographicParametersValidation(t *testing.T) {
	valid := CryptographicParameters{KeySizeBits: 3072, EstimatedSecurityStrengthBits: 128, Curve: "P-256", CipherMode: "GCM", Padding: "PSS", Digest: "SHA-256",
		ProtocolVersion: "TLS 1.3", KeyEstablishmentGroup: "X25519MLKEM768", SignatureAlgorithm: "SHA256-RSA", ParameterSet: "ML-KEM-768",
		PBKDF2Iterations: 100000, AuthenticationTagBits: 128, Operation: OperationSigning, OperationConfidence: "HIGH"}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string]CryptographicParameters{
		"empty": {}, "size": {KeySizeBits: 65537}, "token": {Curve: "P-256\nsecret"}, "mode": {CipherMode: "CTR"}, "padding": {Padding: "ZERO"},
		"operation": {Operation: "execute", OperationConfidence: "HIGH"}, "unpaired": {Operation: OperationSigning},
	} {
		t.Run(name, func(t *testing.T) {
			if invalid.Validate() == nil {
				t.Fatal("invalid parameters accepted")
			}
		})
	}
}
