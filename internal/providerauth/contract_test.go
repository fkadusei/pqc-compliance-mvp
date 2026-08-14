package providerauth

import (
	"testing"
	"time"
)

func TestCredentialContractIsClosedAndOpaque(t *testing.T) {
	now := time.Now().UTC()
	request := RepositoryCredentialRequest{Provider: ProviderGitHub, IntegrationID: "github-001", RepositoryID: "acme/payments", Permission: PermissionReadRepositoryContents}
	if err := ValidateRequest(request); err != nil {
		t.Fatal(err)
	}
	request.Permission = "administration:write"
	if err := ValidateRequest(request); err == nil {
		t.Fatal("unreviewed permission accepted")
	}
	valid := ShortLivedCredential{AccessToken: "ghs_APPID_future-token-format", ExpiresAt: now.Add(time.Hour)}
	if err := ValidateCredential(valid, now); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []ShortLivedCredential{
		{AccessToken: "short", ExpiresAt: now.Add(time.Hour)},
		{AccessToken: "ghs_token with-space", ExpiresAt: now.Add(time.Hour)},
		{AccessToken: valid.AccessToken, ExpiresAt: now.Add(10 * time.Second)},
		{AccessToken: valid.AccessToken, ExpiresAt: now.Add(2 * time.Hour)},
		{AccessToken: valid.AccessToken, ExpiresAt: now.Add(time.Hour).In(time.FixedZone("non-UTC", 3600))},
	} {
		if err := ValidateCredential(invalid, now); err == nil {
			t.Fatalf("invalid credential accepted: %+v", invalid)
		}
	}
}
