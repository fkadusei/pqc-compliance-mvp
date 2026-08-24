package credentialbroker

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/providerauth"
)

// GitHubCollectorCredentialIssuer reuses the reviewed GitHub App token
// exchange while preserving a collector-specific authority contract. It does
// not fabricate or relax worker lease authority.
type GitHubCollectorCredentialIssuer struct {
	source *GitHubInstallationTokenSource
}

func NewGitHubCollectorCredentialIssuer(source *GitHubInstallationTokenSource) (*GitHubCollectorCredentialIssuer, error) {
	if source == nil {
		return nil, errors.New("credential broker GitHub collector: installation token source is required")
	}
	return &GitHubCollectorCredentialIssuer{source: source}, nil
}

func (issuer *GitHubCollectorCredentialIssuer) Credential(ctx context.Context,
	authority discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error) {
	if err := ctx.Err(); err != nil {
		return providerauth.ShortLivedCredential{}, err
	}
	now := issuer.source.now().UTC()
	if discovery.ValidateCollectorAuthority(authority, now) != nil {
		return providerauth.ShortLivedCredential{}, errors.New("credential broker GitHub collector: authority rejected")
	}
	state, ok := issuer.source.repositories[grantKey(authority.IntegrationID, authority.RepositoryID)]
	if !ok {
		return providerauth.ShortLivedCredential{}, ErrRepositoryNotGoverned
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	authorityKey := strings.Join([]string{"collector", authority.OrganizationID, authority.CollectorID, authority.RunID,
		authority.IntegrationID, authority.RepositoryID, authority.Ref, authority.ExpiresAt.Format(time.RFC3339Nano)}, "\x00")
	if state.cache.authorityKey == authorityKey && state.cache.credential.AccessToken != "" &&
		state.cache.credential.ExpiresAt.After(now.Add(5*time.Minute)) {
		return state.cache.credential, nil
	}
	credential, err := issuer.source.issue(ctx, state.grant, now)
	if err != nil {
		return credential, err
	}
	state.cache = cachedCredential{authorityKey: authorityKey, credential: credential}
	return credential, nil
}

func (issuer *GitHubCollectorCredentialIssuer) RevokeCredential(ctx context.Context, token string) error {
	return issuer.source.RevokeCredential(ctx, token)
}

var _ CollectorCredentialIssuer = (*GitHubCollectorCredentialIssuer)(nil)
