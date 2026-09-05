package webaccess

import (
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"io"
	"regexp"
)

const CorrelationProfileVersion = "opaque-random-sha3-384-v1"

const opaqueBytes = 32

type CorrelationPurpose string

const (
	PurposeSession             CorrelationPurpose = "session"
	PurposeOAuthState          CorrelationPurpose = "oauth-state"
	PurposeOIDCNonce           CorrelationPurpose = "oidc-nonce"
	PurposeCSRF                CorrelationPurpose = "csrf"
	PurposeLoginBinding        CorrelationPurpose = "login-binding"
	PurposeProviderSession     CorrelationPurpose = "provider-session"
	PurposeSAMLBrokerCode      CorrelationPurpose = "saml-broker-code"
	PurposeLocalActivation     CorrelationPurpose = "local-activation"
	PurposeLocalForm           CorrelationPurpose = "local-form"
	PurposeLocalRecovery       CorrelationPurpose = "local-recovery"
	PurposeLocalUserActivation CorrelationPurpose = "local-user-activation"
	PurposeProviderMutation    CorrelationPurpose = "provider-mutation"
)

var digestValuePattern = regexp.MustCompile(`^[0-9a-f]{96}$`)

// OpaqueValue renders as redacted and exposes its bearer form only through
// Reveal at the exact cookie/protocol boundary.
type OpaqueValue struct{ value string }

func (value OpaqueValue) Reveal() string { return value.value }
func (OpaqueValue) String() string       { return "[REDACTED]" }
func (OpaqueValue) GoString() string     { return "[REDACTED]" }

type CorrelationDigest struct {
	ProfileVersion string
	Purpose        CorrelationPurpose
	Value          string
}

func IssueCorrelation(purpose CorrelationPurpose) (OpaqueValue, CorrelationDigest, error) {
	return issueCorrelation(rand.Reader, purpose)
}

// ParseOpaqueValue accepts only the canonical 256-bit bearer encoding emitted
// by IssueCorrelation. It does not attach authority; callers must match the
// value against a purpose-labelled CorrelationDigest.
func ParseOpaqueValue(value string) (OpaqueValue, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != opaqueBytes || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return OpaqueValue{}, ErrInvalidContract
	}
	for index := range decoded {
		decoded[index] = 0
	}
	return OpaqueValue{value: value}, nil
}

func DigestOpaque(value OpaqueValue, purpose CorrelationPurpose) (CorrelationDigest, error) {
	if value.value == "" || !validCorrelationPurpose(purpose) {
		return CorrelationDigest{}, ErrInvalidContract
	}
	return digestCorrelation(value.value, purpose), nil
}

func issueCorrelation(reader io.Reader, purpose CorrelationPurpose) (OpaqueValue, CorrelationDigest, error) {
	if reader == nil || !validCorrelationPurpose(purpose) {
		return OpaqueValue{}, CorrelationDigest{}, ErrInvalidContract
	}
	material := make([]byte, opaqueBytes)
	if _, err := io.ReadFull(reader, material); err != nil {
		return OpaqueValue{}, CorrelationDigest{}, ErrUnavailable
	}
	value := base64.RawURLEncoding.EncodeToString(material)
	digest := digestCorrelation(value, purpose)
	for index := range material {
		material[index] = 0
	}
	return OpaqueValue{value: value}, digest, nil
}

func digestCorrelation(value string, purpose CorrelationPurpose) CorrelationDigest {
	hash := sha3.New384()
	_, _ = hash.Write([]byte("pqcscan:web-access:" + CorrelationProfileVersion + ":" + string(purpose) + "\x00"))
	_, _ = hash.Write([]byte(value))
	return CorrelationDigest{ProfileVersion: CorrelationProfileVersion, Purpose: purpose, Value: hex.EncodeToString(hash.Sum(nil))}
}

func ValidateCorrelationDigest(digest CorrelationDigest) error {
	if digest.ProfileVersion != CorrelationProfileVersion || !validCorrelationPurpose(digest.Purpose) || !digestValuePattern.MatchString(digest.Value) {
		return ErrInvalidContract
	}
	return nil
}

func MatchCorrelation(value OpaqueValue, digest CorrelationDigest) bool {
	if value.value == "" || ValidateCorrelationDigest(digest) != nil {
		return false
	}
	candidate := digestCorrelation(value.value, digest.Purpose)
	return subtle.ConstantTimeCompare([]byte(candidate.Value), []byte(digest.Value)) == 1
}

func CorrelateSensitive(value SensitiveValue, purpose CorrelationPurpose) (CorrelationDigest, error) {
	if value.value == "" || purpose != PurposeProviderSession {
		return CorrelationDigest{}, ErrInvalidContract
	}
	return digestCorrelation(value.value, purpose), nil
}

func validCorrelationPurpose(purpose CorrelationPurpose) bool {
	return purpose == PurposeSession || purpose == PurposeOAuthState || purpose == PurposeOIDCNonce || purpose == PurposeCSRF ||
		purpose == PurposeLoginBinding || purpose == PurposeProviderSession || purpose == PurposeSAMLBrokerCode ||
		purpose == PurposeLocalActivation || purpose == PurposeLocalForm ||
		purpose == PurposeLocalRecovery || purpose == PurposeLocalUserActivation || purpose == PurposeProviderMutation
}
