package providerauth

import (
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"time"
)

const (
	RepositoryCredentialRequestSchemaVersion = "2.0.0"
	ProviderGitHub                           = "github"
	PermissionReadRepositoryContents         = "repository_contents:read"
)

var (
	integrationIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	repositoryIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$`)
	commitPattern        = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)
)

// RepositoryAuthority binds a provider credential to one authenticated,
// active lease attempt and immutable repository target. AcquisitionGrant is
// an opaque bearer capability; only its digest is persisted by the control
// plane and it must never be logged, audited, or stored by the worker/broker.
type RepositoryAuthority struct {
	OrganizationID   string `json:"organization_id"`
	RunnerID         string `json:"runner_id"`
	JobID            string `json:"job_id"`
	LeaseID          string `json:"lease_id"`
	LeaseAttempt     uint64 `json:"lease_attempt"`
	CommitSHA        string `json:"commit_sha"`
	AcquisitionGrant string `json:"acquisition_grant"`
}

type RepositoryCredentialRequest struct {
	SchemaVersion string              `json:"schema_version"`
	Provider      string              `json:"provider"`
	IntegrationID string              `json:"integration_id"`
	RepositoryID  string              `json:"repository_id"`
	Permission    string              `json:"permission"`
	Authority     RepositoryAuthority `json:"authority"`
}

type ShortLivedCredential struct {
	AccessToken  string    `json:"access_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	CredentialID string    `json:"credential_id,omitempty"`
}

type RepositoryCredentialSource interface {
	Credential(context.Context, RepositoryCredentialRequest) (ShortLivedCredential, error)
}

type RepositoryCredentialCleanupSource interface {
	ConfirmCredentialCleanup(context.Context, ShortLivedCredential) error
}

func ValidateRequest(request RepositoryCredentialRequest) error {
	if request.SchemaVersion != RepositoryCredentialRequestSchemaVersion || ValidateScope(request.Provider, request.IntegrationID, request.RepositoryID, request.Permission) != nil ||
		ValidateAuthority(request.Authority) != nil {
		return errors.New("provider credentials: invalid provider scope")
	}
	return nil
}

func ValidateAuthority(authority RepositoryAuthority) error {
	if !integrationIDPattern.MatchString(authority.OrganizationID) ||
		!integrationIDPattern.MatchString(authority.RunnerID) ||
		!integrationIDPattern.MatchString(authority.JobID) ||
		!integrationIDPattern.MatchString(authority.LeaseID) || authority.LeaseAttempt == 0 ||
		!commitPattern.MatchString(authority.CommitSHA) || !validAcquisitionGrant(authority.AcquisitionGrant) {
		return errors.New("provider credentials: invalid provider scope")
	}
	return nil
}

func ValidateScope(provider, integrationID, repositoryID, permission string) error {
	if provider != ProviderGitHub || permission != PermissionReadRepositoryContents ||
		!integrationIDPattern.MatchString(integrationID) || !repositoryIDPattern.MatchString(repositoryID) {
		return errors.New("provider credentials: invalid provider scope")
	}
	return nil
}

func validAcquisitionGrant(value string) bool {
	if len(value) < 43 || len(value) > 128 || strings.TrimSpace(value) != value || strings.ContainsAny(value, " \t\r\n") {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 32
}

func ValidateCredential(credential ShortLivedCredential, now time.Time) error {
	token := credential.AccessToken
	if !validOpaqueToken(token) {
		return errors.New("provider credentials: broker returned an invalid opaque token")
	}
	_, offset := credential.ExpiresAt.Zone()
	if credential.ExpiresAt.IsZero() || offset != 0 || !credential.ExpiresAt.After(now.UTC().Add(30*time.Second)) || credential.ExpiresAt.After(now.UTC().Add(65*time.Minute)) {
		return errors.New("provider credentials: broker returned an invalid short-lived expiry")
	}
	return nil
}
