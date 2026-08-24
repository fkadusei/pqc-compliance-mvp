package providerauth

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"
)

const RepositoryCredentialLifecycleSchemaVersion = "1.0.0"

var credentialIDPattern = regexp.MustCompile(`^credential-[0-9a-f]{96}$`)
var credentialFingerprintPattern = regexp.MustCompile(`^sha3-384:[0-9a-f]{96}$`)

type RepositoryCredentialAuthorization struct {
	SchemaVersion   string    `json:"schema_version"`
	CredentialID    string    `json:"credential_id"`
	AuthorizedUntil time.Time `json:"authorized_until"`
	QuarantineUntil time.Time `json:"quarantine_until"`
}

type RepositoryCredentialIssuance struct {
	SchemaVersion     string    `json:"schema_version"`
	CredentialID      string    `json:"credential_id"`
	TokenFingerprint  string    `json:"token_fingerprint"`
	ProviderExpiresAt time.Time `json:"provider_expires_at"`
}

type RepositoryCredentialNonIssuance struct {
	SchemaVersion string `json:"schema_version"`
	CredentialID  string `json:"credential_id"`
}

type RepositoryCredentialCleanup struct {
	SchemaVersion    string `json:"schema_version"`
	CredentialID     string `json:"credential_id"`
	TokenFingerprint string `json:"token_fingerprint"`
}

type RepositoryCredentialCleanupRequest struct {
	SchemaVersion string `json:"schema_version"`
	CredentialID  string `json:"credential_id"`
	AccessToken   string `json:"access_token"`
}

func CredentialFingerprint(token string) (string, error) {
	if !validOpaqueToken(token) {
		return "", errors.New("provider credentials: invalid opaque token for fingerprint")
	}
	digest := sha3.Sum384([]byte(token))
	return "sha3-384:" + hex.EncodeToString(digest[:]), nil
}

func EqualCredentialFingerprint(first, second string) bool {
	if !credentialFingerprintPattern.MatchString(first) || !credentialFingerprintPattern.MatchString(second) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(first), []byte(second)) == 1
}

func ValidateAuthorization(value RepositoryCredentialAuthorization, now time.Time) error {
	_, authorizedOffset := value.AuthorizedUntil.Zone()
	_, quarantineOffset := value.QuarantineUntil.Zone()
	if value.SchemaVersion != RepositoryCredentialLifecycleSchemaVersion || !credentialIDPattern.MatchString(value.CredentialID) ||
		now.IsZero() || value.AuthorizedUntil.IsZero() || value.QuarantineUntil.IsZero() || authorizedOffset != 0 || quarantineOffset != 0 ||
		!value.AuthorizedUntil.After(now.UTC()) || value.AuthorizedUntil.After(now.UTC().Add(65*time.Minute)) ||
		!value.QuarantineUntil.After(now.UTC()) || value.QuarantineUntil.After(now.UTC().Add(66*time.Minute)) ||
		value.QuarantineUntil.Before(value.AuthorizedUntil) {
		return errors.New("provider credentials: invalid credential authorization")
	}
	return nil
}

func ValidateIssuance(value RepositoryCredentialIssuance, now time.Time) error {
	_, offset := value.ProviderExpiresAt.Zone()
	if value.SchemaVersion != RepositoryCredentialLifecycleSchemaVersion || !credentialIDPattern.MatchString(value.CredentialID) ||
		!credentialFingerprintPattern.MatchString(value.TokenFingerprint) || now.IsZero() || value.ProviderExpiresAt.IsZero() || offset != 0 ||
		!value.ProviderExpiresAt.After(now.UTC()) || value.ProviderExpiresAt.After(now.UTC().Add(65*time.Minute)) {
		return errors.New("provider credentials: invalid credential issuance")
	}
	return nil
}

func ValidateNonIssuance(value RepositoryCredentialNonIssuance) error {
	if value.SchemaVersion != RepositoryCredentialLifecycleSchemaVersion || !credentialIDPattern.MatchString(value.CredentialID) {
		return errors.New("provider credentials: invalid credential non-issuance")
	}
	return nil
}

func ValidateCleanup(value RepositoryCredentialCleanup) error {
	if value.SchemaVersion != RepositoryCredentialLifecycleSchemaVersion || !credentialIDPattern.MatchString(value.CredentialID) ||
		!credentialFingerprintPattern.MatchString(value.TokenFingerprint) {
		return errors.New("provider credentials: invalid credential cleanup")
	}
	return nil
}

func ValidateCleanupRequest(value RepositoryCredentialCleanupRequest) error {
	if value.SchemaVersion != RepositoryCredentialLifecycleSchemaVersion || !credentialIDPattern.MatchString(value.CredentialID) || !validOpaqueToken(value.AccessToken) {
		return errors.New("provider credentials: invalid credential cleanup request")
	}
	return nil
}

func validOpaqueToken(token string) bool {
	return len(token) >= 16 && len(token) <= 8192 && strings.TrimSpace(token) == token && !strings.ContainsAny(token, " \t\r\n")
}
