package model

import (
	"errors"
	"regexp"
)

// CryptographicParameters contains only typed, bounded values extracted by a
// reviewed scanner or deterministic evaluator. Raw semantic facts, source
// snippets, paths, key bodies and arbitrary name/value data never belong here.
type CryptographicParameters struct {
	KeySizeBits                   int             `json:"key_size_bits,omitempty"`
	EstimatedSecurityStrengthBits int             `json:"estimated_security_strength_bits,omitempty"`
	Curve                         string          `json:"curve,omitempty"`
	CipherMode                    string          `json:"cipher_mode,omitempty"`
	Padding                       string          `json:"padding,omitempty"`
	Digest                        string          `json:"digest,omitempty"`
	ProtocolVersion               string          `json:"protocol_version,omitempty"`
	KeyEstablishmentGroup         string          `json:"key_establishment_group,omitempty"`
	SignatureAlgorithm            string          `json:"signature_algorithm,omitempty"`
	ParameterSet                  string          `json:"parameter_set,omitempty"`
	PBKDF2Iterations              int             `json:"pbkdf2_iterations,omitempty"`
	AuthenticationTagBits         int             `json:"authentication_tag_bits,omitempty"`
	Operation                     CryptoOperation `json:"operation,omitempty"`
	OperationConfidence           string          `json:"operation_confidence,omitempty"`
}

var cryptographicParameterToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+:/#()\-]{0,127}$`)

func (parameters CryptographicParameters) Validate() error {
	if parameters.KeySizeBits < 0 || parameters.KeySizeBits > 65536 || parameters.EstimatedSecurityStrengthBits < 0 || parameters.EstimatedSecurityStrengthBits > 1024 ||
		parameters.PBKDF2Iterations < 0 || parameters.PBKDF2Iterations > 1_000_000_000 || parameters.AuthenticationTagBits < 0 || parameters.AuthenticationTagBits > 1024 {
		return errors.New("cryptographic parameters contain an out-of-range number")
	}
	for _, value := range []string{parameters.Curve, parameters.CipherMode, parameters.Padding, parameters.Digest, parameters.ProtocolVersion,
		parameters.KeyEstablishmentGroup, parameters.SignatureAlgorithm, parameters.ParameterSet} {
		if value != "" && !cryptographicParameterToken.MatchString(value) {
			return errors.New("cryptographic parameters contain an invalid token")
		}
	}
	if parameters.CipherMode != "" && parameters.CipherMode != "GCM" && parameters.CipherMode != "CBC" && parameters.CipherMode != "ECB" {
		return errors.New("cryptographic parameters contain an unsupported cipher mode")
	}
	if parameters.Padding != "" && parameters.Padding != "PSS" && parameters.Padding != "PKCS1v1.5" && parameters.Padding != "OAEP" {
		return errors.New("cryptographic parameters contain an unsupported padding scheme")
	}
	if parameters.Operation != "" && !validCryptoOperation(parameters.Operation) {
		return errors.New("cryptographic parameters contain an unsupported operation")
	}
	if parameters.OperationConfidence != "" && parameters.OperationConfidence != "LOW" && parameters.OperationConfidence != "MEDIUM" && parameters.OperationConfidence != "HIGH" {
		return errors.New("cryptographic parameters contain an unsupported confidence")
	}
	if parameters.Operation == "" && parameters.OperationConfidence != "" || parameters.Operation != "" && parameters.OperationConfidence == "" {
		return errors.New("cryptographic parameter operation and confidence must appear together")
	}
	if !parameters.hasValue() {
		return errors.New("cryptographic parameters are empty")
	}
	return nil
}

func (parameters CryptographicParameters) hasValue() bool {
	return parameters.KeySizeBits != 0 || parameters.EstimatedSecurityStrengthBits != 0 || parameters.Curve != "" || parameters.CipherMode != "" || parameters.Padding != "" ||
		parameters.Digest != "" || parameters.ProtocolVersion != "" || parameters.KeyEstablishmentGroup != "" || parameters.SignatureAlgorithm != "" ||
		parameters.ParameterSet != "" || parameters.PBKDF2Iterations != 0 || parameters.AuthenticationTagBits != 0 || parameters.Operation != ""
}

func validCryptoOperation(value CryptoOperation) bool {
	switch value {
	case OperationUnknown, OperationKeyGeneration, OperationSigning, OperationVerification, OperationEncryption, OperationDecryption,
		OperationLegacyRead, OperationHashing, OperationNonSecurityChecksum, OperationMessageAuthentication, OperationKeyDerivation,
		OperationRandomGeneration, OperationNonceGeneration, OperationKeyEstablishment, OperationTransportProtection,
		OperationCertificateValidation, OperationPrivateKeyStorage:
		return true
	default:
		return false
	}
}
