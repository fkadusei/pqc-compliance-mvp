package discovery

import (
	"errors"
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

const CollectorCredentialLifecycleSchemaVersion = "1.0.0"

type CollectorCredentialAuthorizationGrant = providerauth.RepositoryCredentialAuthorization

type CollectorCredentialIssuance struct {
	SchemaVersion     string    `json:"schema_version"`
	CredentialID      string    `json:"credential_id"`
	CollectorID       string    `json:"collector_id"`
	TokenFingerprint  string    `json:"token_fingerprint"`
	ProviderExpiresAt time.Time `json:"provider_expires_at"`
}

type CollectorCredentialNonIssuance struct {
	SchemaVersion string `json:"schema_version"`
	CredentialID  string `json:"credential_id"`
	CollectorID   string `json:"collector_id"`
}

type CollectorCredentialCleanup struct {
	SchemaVersion    string `json:"schema_version"`
	CredentialID     string `json:"credential_id"`
	CollectorID      string `json:"collector_id"`
	TokenFingerprint string `json:"token_fingerprint"`
}

func ValidateCollectorCredentialIssuance(value CollectorCredentialIssuance, now time.Time) error {
	base := providerauth.RepositoryCredentialIssuance{SchemaVersion: value.SchemaVersion, CredentialID: value.CredentialID,
		TokenFingerprint: value.TokenFingerprint, ProviderExpiresAt: value.ProviderExpiresAt}
	if value.SchemaVersion != CollectorCredentialLifecycleSchemaVersion || !identityPattern.MatchString(value.CollectorID) ||
		providerauth.ValidateIssuance(base, now) != nil {
		return errors.New("collector credential lifecycle: invalid issuance")
	}
	return nil
}

func ValidateCollectorCredentialNonIssuance(value CollectorCredentialNonIssuance) error {
	base := providerauth.RepositoryCredentialNonIssuance{SchemaVersion: value.SchemaVersion, CredentialID: value.CredentialID}
	if value.SchemaVersion != CollectorCredentialLifecycleSchemaVersion || !identityPattern.MatchString(value.CollectorID) ||
		providerauth.ValidateNonIssuance(base) != nil {
		return errors.New("collector credential lifecycle: invalid non-issuance")
	}
	return nil
}

func ValidateCollectorCredentialCleanup(value CollectorCredentialCleanup) error {
	base := providerauth.RepositoryCredentialCleanup{SchemaVersion: value.SchemaVersion, CredentialID: value.CredentialID,
		TokenFingerprint: value.TokenFingerprint}
	if value.SchemaVersion != CollectorCredentialLifecycleSchemaVersion || !identityPattern.MatchString(value.CollectorID) ||
		providerauth.ValidateCleanup(base) != nil {
		return errors.New("collector credential lifecycle: invalid cleanup")
	}
	return nil
}
