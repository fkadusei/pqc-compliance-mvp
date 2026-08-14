package worker

import (
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

const (
	ProviderGitHub                   = providerauth.ProviderGitHub
	PermissionReadRepositoryContents = providerauth.PermissionReadRepositoryContents
)

type RepositoryCredentialRequest = providerauth.RepositoryCredentialRequest
type ShortLivedCredential = providerauth.ShortLivedCredential
type RepositoryCredentialSource = providerauth.RepositoryCredentialSource

func validateCredentialRequest(request RepositoryCredentialRequest) error {
	return providerauth.ValidateRequest(request)
}

func validateShortLivedCredential(credential ShortLivedCredential, now time.Time) error {
	return providerauth.ValidateCredential(credential, now)
}
