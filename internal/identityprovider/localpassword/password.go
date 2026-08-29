package localpassword

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/webaccess"
	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

var blockedPasswords = map[string]struct{}{
	"admin": {}, "administrator": {}, "changeme": {}, "letmein": {}, "password": {}, "password1": {},
	"password1!": {}, "pqcscan": {}, "qwerty": {}, "welcome": {}, "welcome1": {},
}

type verifier struct{}

func newVerifier() verifier { return verifier{} }

func PasswordsEqual(left, right *Password) bool {
	if left == nil || right == nil || len(left.bytes()) != len(right.bytes()) {
		return false
	}
	return subtle.ConstantTimeCompare(left.bytes(), right.bytes()) == 1
}

func (verifier) validatePassword(password *Password, username string) ([]byte, error) {
	if password == nil || len(password.bytes()) < 1 || len(password.bytes()) > MaximumPasswordBytes || !utf8.Valid(password.bytes()) {
		return nil, webaccess.ErrInvalidContract
	}
	normalized := norm.NFC.Bytes(append([]byte(nil), password.bytes()...))
	count := utf8.RuneCount(normalized)
	if count < MinimumPasswordRunes || count > MaximumPasswordRunes {
		zero(normalized)
		return nil, webaccess.ErrInvalidContract
	}
	for _, value := range string(normalized) {
		if unicode.IsControl(value) {
			zero(normalized)
			return nil, webaccess.ErrInvalidContract
		}
	}
	lower := strings.ToLower(string(normalized))
	if _, blocked := blockedPasswords[lower]; blocked || lower == strings.ToLower(username) || lower == "pqcscan-"+strings.ToLower(username) {
		zero(normalized)
		return nil, webaccess.ErrInvalidContract
	}
	return normalized, nil
}

func (v verifier) create(password *Password, username string) (VerifierRecord, error) {
	normalized, err := v.validatePassword(password, username)
	if err != nil {
		return VerifierRecord{}, err
	}
	defer zero(normalized)
	salt := make([]byte, VerifierSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return VerifierRecord{}, webaccess.ErrUnavailable
	}
	digest := argon2.IDKey(normalized, salt, VerifierIterations, VerifierMemoryKiB, VerifierParallelism, VerifierKeyBytes)
	record := VerifierRecord{ProfileVersion: VerifierProfileVersion, Salt: salt, Digest: digest, MemoryKiB: VerifierMemoryKiB,
		Iterations: VerifierIterations, Parallelism: VerifierParallelism, KeyBytes: VerifierKeyBytes}
	if ValidateVerifierRecord(record) != nil {
		zero(record.Salt)
		zero(record.Digest)
		return VerifierRecord{}, errors.New("local password: generated verifier invalid")
	}
	return record, nil
}

func (v verifier) verify(password *Password, record VerifierRecord) bool {
	if password == nil || ValidateVerifierRecord(record) != nil || len(password.bytes()) < 1 || len(password.bytes()) > MaximumPasswordBytes || !utf8.Valid(password.bytes()) {
		return false
	}
	normalized := norm.NFC.Bytes(append([]byte(nil), password.bytes()...))
	defer zero(normalized)
	candidate := argon2.IDKey(normalized, record.Salt, record.Iterations, record.MemoryKiB, record.Parallelism, record.KeyBytes)
	defer zero(candidate)
	return subtle.ConstantTimeCompare(candidate, record.Digest) == 1
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
