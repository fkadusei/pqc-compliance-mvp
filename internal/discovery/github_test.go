package discovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

var githubTestSecret = []byte("0123456789abcdef0123456789abcdef")
var githubPreviousSecret = []byte("abcdef0123456789abcdef0123456789")

func githubTestSecretReferences() []WebhookSecretReference {
	return []WebhookSecretReference{{Reference: "devfile://github/main/v2", Version: "v2",
		NotBefore: time.Date(2026, 8, 15, 21, 0, 0, 0, time.UTC), NotAfter: time.Date(2026, 8, 16, 21, 0, 0, 0, time.UTC)}}
}

func githubTestSecretResolver(t *testing.T, values map[string][]byte) WebhookSecretResolver {
	t.Helper()
	resolver, err := NewDevelopmentWebhookSecretResolver(values)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resolver.Destroy)
	return resolver
}

func githubTestAdapter(t *testing.T) *GitHubAdapter {
	t.Helper()
	adapter, err := NewGitHubAdapter([]GitHubHook{{RouteID: "hook-main", OrganizationID: "org-a", IntegrationID: "github-app-a",
		SecretReferences: githubTestSecretReferences(), Repositories: []GitHubRepositoryMapping{{InstallationID: 42, ProviderRepositoryID: 9001,
			ProviderRepositoryName: "acme/service", AssetID: "service-a", RepositoryID: "github:acme/service"}}}},
		githubTestSecretResolver(t, map[string][]byte{"devfile://github/main/v2": githubTestSecret}))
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
		SecretReferences: nil, Repositories: []GitHubRepositoryMapping{{InstallationID: 42, ProviderRepositoryID: 9001,
			ProviderRepositoryName: "acme/service", AssetID: "service-a", RepositoryID: "github:acme/service"}}}},
		githubTestSecretResolver(t, map[string][]byte{"devfile://github/main/v2": githubTestSecret}))
	if err == nil {
		t.Fatal("expected missing secret authority to be rejected")
	}
}

func TestGitHubAdapterSupportsBoundedRotationAndFailsClosed(t *testing.T) {
	now := time.Date(2026, 8, 15, 22, 0, 0, 0, time.UTC)
	references := []WebhookSecretReference{
		{Reference: "devfile://github/main/v2", Version: "v2", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)},
		{Reference: "devfile://github/main/v1", Version: "v1", NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(time.Hour)},
	}
	resolver := githubTestSecretResolver(t, map[string][]byte{
		"devfile://github/main/v2": githubTestSecret, "devfile://github/main/v1": githubPreviousSecret,
	})
	adapter, err := NewGitHubAdapter([]GitHubHook{{RouteID: "hook-main", OrganizationID: "org-a", IntegrationID: "github-app-a",
		SecretReferences: references, Repositories: []GitHubRepositoryMapping{{InstallationID: 42, ProviderRepositoryID: 9001,
			ProviderRepositoryName: "acme/service", AssetID: "service-a", RepositoryID: "github:acme/service"}}}}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	body := githubTestBody()
	previous := ProviderDelivery{RouteID: "hook-main", ID: "delivery-old", EventType: "push",
		Signature: githubTestSignature(githubPreviousSecret, body), Body: body}
	if _, err := adapter.AuthenticateAndMap(context.Background(), previous, now); err != nil {
		t.Fatalf("overlapping previous secret rejected: %v", err)
	}
	if _, err := adapter.AuthenticateAndMap(context.Background(), previous, now.Add(2*time.Hour)); !errors.Is(err, ErrProviderAuthentication) {
		t.Fatalf("expired previous secret error=%v", err)
	}
	missing, err := NewGitHubAdapter([]GitHubHook{{RouteID: "hook-main", OrganizationID: "org-a", IntegrationID: "github-app-a",
		SecretReferences: references[:1], Repositories: []GitHubRepositoryMapping{{InstallationID: 42, ProviderRepositoryID: 9001,
			ProviderRepositoryName: "acme/service", AssetID: "service-a", RepositoryID: "github:acme/service"}}}},
		WebhookSecretResolverFunc(func(context.Context, string) ([]byte, error) { return nil, errors.New("provider detail SECRET-CANARY") }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := missing.AuthenticateAndMap(context.Background(), signedGitHubDelivery(body), now); !errors.Is(err, ErrWebhookSecretUnavailable) || strings.Contains(err.Error(), "CANARY") {
		t.Fatalf("custody failure was not closed: %v", err)
	}
}

func TestGovernedGitHubAdapterDerivesSecretAuthorityAtRequestTime(t *testing.T) {
	now := time.Date(2026, 8, 15, 22, 0, 0, 0, time.UTC)
	references := []WebhookSecretReference{{Reference: "devfile://github/main/v2", Version: "v2",
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}}
	queries := 0
	authority := WebhookSecretReferenceAuthorityFunc(func(_ context.Context, identity SourceIdentity, at time.Time) ([]WebhookSecretReference, error) {
		queries++
		if identity.OrganizationID != "org-a" || identity.IntegrationID != "github-app-a" || !at.Equal(now) {
			return nil, errors.New("substituted authority")
		}
		return append([]WebhookSecretReference(nil), references...), nil
	})
	adapter, err := NewGovernedGitHubAdapter([]GitHubHook{{RouteID: "hook-main", OrganizationID: "org-a", IntegrationID: "github-app-a",
		Repositories: []GitHubRepositoryMapping{{InstallationID: 42, ProviderRepositoryID: 9001,
			ProviderRepositoryName: "acme/service", AssetID: "service-a", RepositoryID: "github:acme/service"}}}},
		githubTestSecretResolver(t, map[string][]byte{"devfile://github/main/v2": githubTestSecret}), authority)
	if err != nil {
		t.Fatal(err)
	}
	body := githubTestBody()
	if _, err := adapter.AuthenticateAndMap(context.Background(), ProviderDelivery{RouteID: "hook-main", ID: "delivery-governed",
		EventType: "push", Signature: githubTestSignature(githubTestSecret, body), Body: body}, now); err != nil || queries != 1 {
		t.Fatalf("governed authentication queries=%d error=%v", queries, err)
	}
	references = nil
	if _, err := adapter.AuthenticateAndMap(context.Background(), signedGitHubDelivery(body), now); !errors.Is(err, ErrWebhookSecretUnavailable) {
		t.Fatalf("revoked governance error=%v", err)
	}
	if _, err := NewGovernedGitHubAdapter([]GitHubHook{{RouteID: "hook-main", OrganizationID: "org-a", IntegrationID: "github-app-a",
		SecretReferences: githubTestSecretReferences(), Repositories: []GitHubRepositoryMapping{{InstallationID: 42,
			ProviderRepositoryID: 9001, ProviderRepositoryName: "acme/service", AssetID: "service-a",
			RepositoryID: "github:acme/service"}}}}, githubTestSecretResolver(t,
		map[string][]byte{"devfile://github/main/v2": githubTestSecret}), authority); err == nil {
		t.Fatal("governed adapter accepted static route-file secret authority")
	}
}
