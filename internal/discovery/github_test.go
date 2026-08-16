package discovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

var githubTestSecret = []byte("0123456789abcdef0123456789abcdef")

func githubTestAdapter(t *testing.T) *GitHubAdapter {
	t.Helper()
	adapter, err := NewGitHubAdapter([]GitHubHook{{RouteID: "hook-main", OrganizationID: "org-a", IntegrationID: "github-app-a",
		Secret: githubTestSecret, Repositories: []GitHubRepositoryMapping{{InstallationID: 42, ProviderRepositoryID: 9001,
			ProviderRepositoryName: "acme/service", AssetID: "service-a", RepositoryID: "github:acme/service"}}}})
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

func githubTestBody() []byte {
	return []byte(`{"ref":"refs/heads/main","after":"0123456789abcdef0123456789abcdef01234567","deleted":false,"installation":{"id":42},"repository":{"id":9001,"full_name":"acme/service"}}`)
}

func githubTestSignature(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestGitHubAdapterAuthenticatesAndMapsOperatorAuthority(t *testing.T) {
	body := githubTestBody()
	receivedAt := time.Date(2026, 8, 15, 22, 0, 0, 0, time.UTC)
	result, err := githubTestAdapter(t).AuthenticateAndMap(context.Background(), ProviderDelivery{RouteID: "hook-main",
		ID: "delivery-1", EventType: "push", Signature: githubTestSignature(githubTestSecret, body), Body: body}, receivedAt)
	if err != nil {
		t.Fatal(err)
	}
	if result.Identity.OrganizationID != "org-a" || result.Identity.IntegrationID != "github-app-a" ||
		result.Event.AssetID != "service-a" || result.Event.RepositoryID != "github:acme/service" || !result.Event.ObservedAt.Equal(receivedAt) {
		t.Fatalf("unexpected authenticated mapping: %+v", result)
	}
}

func TestGitHubAdapterRejectsAuthenticationAndSubstitutionAttacks(t *testing.T) {
	adapter := githubTestAdapter(t)
	receivedAt := time.Date(2026, 8, 15, 22, 0, 0, 0, time.UTC)
	body := githubTestBody()
	cases := []struct {
		name      string
		delivery  ProviderDelivery
		wantError error
	}{
		{name: "unknown route", delivery: ProviderDelivery{RouteID: "hook-other", ID: "delivery-1", EventType: "push", Signature: githubTestSignature(githubTestSecret, body), Body: body}, wantError: ErrProviderAuthentication},
		{name: "wrong secret", delivery: ProviderDelivery{RouteID: "hook-main", ID: "delivery-1", EventType: "push", Signature: githubTestSignature([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), body), Body: body}, wantError: ErrProviderAuthentication},
		{name: "sha1 downgrade", delivery: ProviderDelivery{RouteID: "hook-main", ID: "delivery-1", EventType: "push", Signature: "sha1=0000000000000000000000000000000000000000", Body: body}, wantError: ErrProviderAuthentication},
		{name: "repository id substitution", delivery: signedGitHubDelivery([]byte(`{"ref":"refs/heads/main","after":"0123456789abcdef0123456789abcdef01234567","installation":{"id":42},"repository":{"id":9002,"full_name":"acme/service"}}`)), wantError: ErrProviderEvent},
		{name: "repository name substitution", delivery: signedGitHubDelivery([]byte(`{"ref":"refs/heads/main","after":"0123456789abcdef0123456789abcdef01234567","installation":{"id":42},"repository":{"id":9001,"full_name":"attacker/service"}}`)), wantError: ErrProviderEvent},
		{name: "installation substitution", delivery: signedGitHubDelivery([]byte(`{"ref":"refs/heads/main","after":"0123456789abcdef0123456789abcdef01234567","installation":{"id":43},"repository":{"id":9001,"full_name":"acme/service"}}`)), wantError: ErrProviderEvent},
		{name: "duplicate key smuggling", delivery: signedGitHubDelivery([]byte(`{"ref":"refs/heads/main","after":"0123456789abcdef0123456789abcdef01234567","installation":{"id":42},"repository":{"id":9001,"id":9002,"full_name":"acme/service"}}`)), wantError: ErrProviderEvent},
		{name: "deleted ref", delivery: signedGitHubDelivery([]byte(`{"ref":"refs/heads/main","after":"0000000000000000000000000000000000000000","deleted":true,"installation":{"id":42},"repository":{"id":9001,"full_name":"acme/service"}}`)), wantError: ErrProviderEvent},
		{name: "unsupported event", delivery: ProviderDelivery{RouteID: "hook-main", ID: "delivery-1", EventType: "issues", Signature: githubTestSignature(githubTestSecret, body), Body: body}, wantError: ErrProviderEvent},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := adapter.AuthenticateAndMap(context.Background(), test.delivery, receivedAt)
			if !errors.Is(err, test.wantError) {
				t.Fatalf("error=%v want=%v", err, test.wantError)
			}
		})
	}
}

func signedGitHubDelivery(body []byte) ProviderDelivery {
	return ProviderDelivery{RouteID: "hook-main", ID: "delivery-1", EventType: "push",
		Signature: githubTestSignature(githubTestSecret, body), Body: body}
}

func TestGitHubAdapterRejectsInvalidConfiguration(t *testing.T) {
	_, err := NewGitHubAdapter([]GitHubHook{{RouteID: "hook-main", OrganizationID: "org-a", IntegrationID: "github-app-a",
		Secret: []byte("short"), Repositories: []GitHubRepositoryMapping{{InstallationID: 42, ProviderRepositoryID: 9001,
			ProviderRepositoryName: "acme/service", AssetID: "service-a", RepositoryID: "github:acme/service"}}}})
	if err == nil {
		t.Fatal("expected short secret to be rejected")
	}
}
