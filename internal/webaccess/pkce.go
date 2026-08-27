package webaccess

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"io"
	"regexp"
)

const PKCEProfileVersion = "pkce-s256-v1"

const PKCEMethodS256 = "S256"

var pkceValuePattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// PKCEVerifier is one-time confidential authentication material. It is held
// only by the BFF login-intent boundary and renders as redacted.
type PKCEVerifier struct{ value string }

func (value PKCEVerifier) Reveal() string { return value.value }
func (PKCEVerifier) String() string       { return "[REDACTED]" }
func (PKCEVerifier) GoString() string     { return "[REDACTED]" }

type PKCEChallenge struct {
	ProfileVersion string
	Method         string
	Value          string
}

func IssuePKCE() (PKCEVerifier, PKCEChallenge, error) {
	return issuePKCE(rand.Reader)
}

func issuePKCE(reader io.Reader) (PKCEVerifier, PKCEChallenge, error) {
	if reader == nil {
		return PKCEVerifier{}, PKCEChallenge{}, ErrInvalidContract
	}
	material := make([]byte, opaqueBytes)
	if _, err := io.ReadFull(reader, material); err != nil {
		return PKCEVerifier{}, PKCEChallenge{}, ErrUnavailable
	}
	verifier := base64.RawURLEncoding.EncodeToString(material)
	for index := range material {
		material[index] = 0
	}
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	return PKCEVerifier{value: verifier}, PKCEChallenge{ProfileVersion: PKCEProfileVersion, Method: PKCEMethodS256, Value: challenge}, nil
}

func ValidatePKCE(verifier PKCEVerifier, challenge PKCEChallenge) error {
	if challenge.ProfileVersion != PKCEProfileVersion || challenge.Method != PKCEMethodS256 ||
		!pkceValuePattern.MatchString(verifier.value) || !pkceValuePattern.MatchString(challenge.Value) {
		return ErrInvalidContract
	}
	digest := sha256.Sum256([]byte(verifier.value))
	expected := base64.RawURLEncoding.EncodeToString(digest[:])
	if subtle.ConstantTimeCompare([]byte(expected), []byte(challenge.Value)) != 1 {
		return ErrInvalidContract
	}
	return nil
}
