package worker

import (
	"testing"
	"time"
)

func TestShortLivedCredentialValidationTreatsTokenAsOpaque(t *testing.T) {
	now := time.Now().UTC()
	valid := ShortLivedCredential{AccessToken: "ghs_app.jwt-new-format_value", ExpiresAt: now.Add(time.Hour)}
	if err := validateShortLivedCredential(valid, now); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []ShortLivedCredential{
		{AccessToken: "short", ExpiresAt: now.Add(time.Hour)},
		{AccessToken: "token-with embedded-space", ExpiresAt: now.Add(time.Hour)},
		{AccessToken: valid.AccessToken, ExpiresAt: now.Add(20 * time.Second)},
		{AccessToken: valid.AccessToken, ExpiresAt: now.Add(2 * time.Hour)},
		{AccessToken: valid.AccessToken, ExpiresAt: now.Add(time.Hour).In(time.FixedZone("non-UTC", 3600))},
	} {
		if err := validateShortLivedCredential(invalid, now); err == nil {
			t.Fatalf("invalid credential accepted: %+v", invalid)
		}
	}
}

func TestRepositoryCredentialScopeIsClosed(t *testing.T) {
	valid := RepositoryCredentialRequest{Provider: ProviderGitHub, IntegrationID: "github-001", RepositoryID: "example/payments", Permission: PermissionReadRepositoryContents}
	if err := validateCredentialRequest(valid); err != nil {
		t.Fatal(err)
	}
	valid.Permission = "administration:write"
	if err := validateCredentialRequest(valid); err == nil {
		t.Fatal("unreviewed provider permission accepted")
	}
}
