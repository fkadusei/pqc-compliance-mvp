package providerauth

import (
	"strings"
	"testing"
	"time"
)

func TestCredentialLifecycleContractsAreClosedAndSecretFree(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	token := "ghs_opaque-lifecycle-canary"
	fingerprint, err := CredentialFingerprint(token)
	if err != nil || strings.Contains(fingerprint, token) || !credentialFingerprintPattern.MatchString(fingerprint) {
		t.Fatalf("fingerprint=%q error=%v", fingerprint, err)
	}
	authorization := RepositoryCredentialAuthorization{SchemaVersion: RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: "credential-" + strings.Repeat("a", 96), AuthorizedUntil: now.Add(5 * time.Minute), QuarantineUntil: now.Add(65 * time.Minute)}
	if err := ValidateAuthorization(authorization, now); err != nil {
		t.Fatal(err)
	}
	issuance := RepositoryCredentialIssuance{SchemaVersion: RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: authorization.CredentialID, TokenFingerprint: fingerprint, ProviderExpiresAt: now.Add(time.Hour)}
	if err := ValidateIssuance(issuance, now); err != nil {
		t.Fatal(err)
	}
	cleanup := RepositoryCredentialCleanup{SchemaVersion: RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: authorization.CredentialID, TokenFingerprint: fingerprint}
	if err := ValidateCleanup(cleanup); err != nil || !EqualCredentialFingerprint(cleanup.TokenFingerprint, fingerprint) {
		t.Fatalf("cleanup error=%v", err)
	}
	request := RepositoryCredentialCleanupRequest{SchemaVersion: RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: authorization.CredentialID, AccessToken: token}
	if err := ValidateCleanupRequest(request); err != nil {
		t.Fatal(err)
	}

	for _, changed := range []RepositoryCredentialCleanup{
		{SchemaVersion: "0.0.0", CredentialID: authorization.CredentialID, TokenFingerprint: fingerprint},
		{SchemaVersion: RepositoryCredentialLifecycleSchemaVersion, CredentialID: "credential-invalid", TokenFingerprint: fingerprint},
		{SchemaVersion: RepositoryCredentialLifecycleSchemaVersion, CredentialID: authorization.CredentialID, TokenFingerprint: "sha256:" + strings.Repeat("0", 64)},
	} {
		if ValidateCleanup(changed) == nil {
			t.Fatalf("invalid cleanup accepted: %+v", changed)
		}
	}
}
