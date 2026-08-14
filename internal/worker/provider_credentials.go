package worker

import (
	"context"
	"errors"
	"strings"
	"time"
)

const (
	ProviderGitHub                   = "github"
	PermissionReadRepositoryContents = "repository_contents:read"
)

// RepositoryCredentialRequest contains governed identifiers and a closed
// permission name. It never carries a URL, provider account secret, or job-
// authored permission string.
type RepositoryCredentialRequest struct {
	Provider      string `json:"provider"`
	IntegrationID string `json:"integration_id"`
	RepositoryID  string `json:"repository_id"`
	Permission    string `json:"permission"`
}

// ShortLivedCredential is intentionally small and memory-only. Callers must
// never persist or log AccessToken. Token formats are opaque and variable.
type ShortLivedCredential struct {
	AccessToken string    `json:"access_token"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type RepositoryCredentialSource interface {
	Credential(context.Context, RepositoryCredentialRequest) (ShortLivedCredential, error)
}

func validateCredentialRequest(request RepositoryCredentialRequest) error {
	if request.Provider != ProviderGitHub || request.Permission != PermissionReadRepositoryContents ||
		!integrationIDPattern.MatchString(request.IntegrationID) || !repositoryIDPattern.MatchString(request.RepositoryID) {
		return errors.New("worker credentials: invalid provider scope")
	}
	return nil
}

func validateShortLivedCredential(credential ShortLivedCredential, now time.Time) error {
	token := credential.AccessToken
	if len(token) < 16 || len(token) > 8192 || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
		return errors.New("worker credentials: broker returned an invalid opaque token")
	}
	_, offset := credential.ExpiresAt.Zone()
	if credential.ExpiresAt.IsZero() || offset != 0 || !credential.ExpiresAt.After(now.Add(30*time.Second)) || credential.ExpiresAt.After(now.Add(65*time.Minute)) {
		return errors.New("worker credentials: broker returned an invalid short-lived expiry")
	}
	return nil
}
