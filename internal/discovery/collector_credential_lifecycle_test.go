package discovery

import (
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

func TestCollectorCredentialLifecycleContractsAreClosed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fingerprint, err := providerauth.CredentialFingerprint("ghs_collector-lifecycle-canary")
	if err != nil {
		t.Fatal(err)
	}
	credentialID := "credential-" + strings.Repeat("a", 96)
	issuance := CollectorCredentialIssuance{SchemaVersion: CollectorCredentialLifecycleSchemaVersion,
		CredentialID: credentialID, CollectorID: "collector-001", TokenFingerprint: fingerprint,
		ProviderExpiresAt: now.Add(time.Hour)}
	if err := ValidateCollectorCredentialIssuance(issuance, now); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCollectorCredentialNonIssuance(CollectorCredentialNonIssuance{SchemaVersion: CollectorCredentialLifecycleSchemaVersion,
		CredentialID: credentialID, CollectorID: "collector-001"}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCollectorCredentialCleanup(CollectorCredentialCleanup{SchemaVersion: CollectorCredentialLifecycleSchemaVersion,
		CredentialID: credentialID, CollectorID: "collector-001", TokenFingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	issuance.CollectorID = "../substituted"
	if ValidateCollectorCredentialIssuance(issuance, now) == nil {
		t.Fatal("invalid collector identity accepted")
	}
}
