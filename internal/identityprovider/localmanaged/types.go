// Package localmanaged implements the production-managed local password
// foundation. It is intentionally separate from the evaluation-only
// localpassword adapter and does not expose browser, persistence, bootstrap,
// recovery, or account-management authority.
package localmanaged

import (
	"errors"
	"fmt"
	"regexp"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/contentdigest"
)

const (
	AdapterName             = "local-managed"
	SchemaVersion           = "1.0.0"
	VerifierProfileVersion  = "argon2id-rfc9106-production-v1"
	PasswordPolicyVersion   = "nist-sp800-63b-4-single-factor-v1"
	BlocklistProfileVersion = "normalized-exact-blocklist-v1"

	MinimumPasswordRunes = 15
	MaximumPasswordRunes = 128
	MaximumPasswordBytes = 1024

	VerifierMemoryKiB   uint32 = 64 * 1024
	VerifierIterations  uint32 = 3
	VerifierParallelism uint8  = 4
	VerifierSaltBytes          = 16
	VerifierKeyBytes    uint32 = 32

	MaximumConcurrentVerifications = 4
	MaximumBlocklistEntries        = 1_000_000
	MaximumBlocklistBytes          = 64 << 20
)

var identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

var (
	ErrInvalidContract = errors.New("production local identity: invalid contract")
	ErrUnavailable     = errors.New("production local identity: unavailable")
	ErrPasswordBlocked = errors.New("production local identity: password is blocked")
)

// Password owns a caller-supplied password copy so that it can be explicitly
// destroyed. Formatting never exposes the body.
type Password struct{ value []byte }

func NewPassword(value []byte) (*Password, error) {
	if len(value) == 0 || len(value) > MaximumPasswordBytes || !utf8.Valid(value) {
		return nil, ErrInvalidContract
	}
	return &Password{value: append([]byte(nil), value...)}, nil
}

func (password *Password) bytes() []byte {
	if password == nil {
		return nil
	}
	return password.value
}

func (password *Password) Destroy() {
	if password == nil {
		return
	}
	zero(password.value)
	password.value = nil
}

func (*Password) String() string   { return "[REDACTED]" }
func (*Password) GoString() string { return "[REDACTED]" }

type BlocklistDescriptor struct {
	SchemaVersion  string
	ProfileVersion string
	Adapter        string
	Version        string
	ContentDigest  string
	EntryCount     int
}

func validateBlocklistDescriptor(descriptor BlocklistDescriptor) error {
	algorithm, _, digestErr := contentdigest.Parse(descriptor.ContentDigest)
	if descriptor.SchemaVersion != SchemaVersion || descriptor.ProfileVersion != BlocklistProfileVersion || !identifierPattern.MatchString(descriptor.Adapter) ||
		!identifierPattern.MatchString(descriptor.Version) || descriptor.EntryCount < 1 ||
		descriptor.EntryCount > MaximumBlocklistEntries || digestErr != nil || algorithm != contentdigest.SHA3_384 {
		return ErrInvalidContract
	}
	return nil
}

// VerifierRecord is algorithm-labelled and binds password issuance to the
// exact password policy and immutable blocklist snapshot that screened it.
// Salt and digest are verifier material and must not be logged.
type VerifierRecord struct {
	SchemaVersion           string
	ProfileVersion          string
	PasswordPolicyVersion   string
	BlocklistProfileVersion string
	BlocklistVersion        string
	BlocklistContentDigest  string
	Salt                    []byte
	Digest                  []byte
	MemoryKiB               uint32
	Iterations              uint32
	Parallelism             uint8
	KeyBytes                uint32
}

func ValidateVerifierRecord(record VerifierRecord) error {
	algorithm, _, digestErr := contentdigest.Parse(record.BlocklistContentDigest)
	if record.SchemaVersion != SchemaVersion || record.ProfileVersion != VerifierProfileVersion ||
		record.PasswordPolicyVersion != PasswordPolicyVersion || record.BlocklistProfileVersion != BlocklistProfileVersion || !identifierPattern.MatchString(record.BlocklistVersion) ||
		digestErr != nil || algorithm != contentdigest.SHA3_384 || len(record.Salt) != VerifierSaltBytes ||
		len(record.Digest) != int(VerifierKeyBytes) || record.MemoryKiB != VerifierMemoryKiB ||
		record.Iterations != VerifierIterations || record.Parallelism != VerifierParallelism ||
		record.KeyBytes != VerifierKeyBytes {
		return ErrInvalidContract
	}
	return nil
}

func (record VerifierRecord) DefensiveCopy() VerifierRecord {
	record.Salt = append([]byte(nil), record.Salt...)
	record.Digest = append([]byte(nil), record.Digest...)
	return record
}

func (VerifierRecord) String() string   { return "[REDACTED PASSWORD VERIFIER]" }
func (VerifierRecord) GoString() string { return "[REDACTED PASSWORD VERIFIER]" }

func validateUsername(username string) error {
	if !identifierPattern.MatchString(username) {
		return fmt.Errorf("%w: username", ErrInvalidContract)
	}
	return nil
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
