package controlplane

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"regexp"
	"strings"
)

type PrincipalType string

const (
	PrincipalUser                 PrincipalType = "user"
	PrincipalRunner               PrincipalType = "runner"
	PrincipalCredentialBroker     PrincipalType = "credential-broker"
	PrincipalDiscoveryController  PrincipalType = "discovery-controller"
	PrincipalRepositoryCollector  PrincipalType = "repository-collector"
	PrincipalPlatformHealthReader PrincipalType = "platform-health-reader"

	RoleOrganizationAdmin    = "organization-admin"
	RoleRunner               = "runner"
	RoleCredentialBroker     = "credential-broker"
	RoleDiscoveryController  = "discovery-controller"
	RoleRepositoryCollector  = "repository-collector"
	RolePlatformHealthReader = "platform-health-reader"
)

var (
	organizationPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	subjectPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
)

var ErrUnauthenticated = errors.New("control plane: authentication failed")

type Principal struct {
	OrganizationID string
	Subject        string
	Type           PrincipalType
	Roles          []string
}

func (p Principal) HasRole(role string) bool {
	for _, candidate := range p.Roles {
		if candidate == role {
			return true
		}
	}
	return false
}

type Authenticator interface {
	Authenticate(context.Context, string) (Principal, error)
}

// StaticCredential is only a local-development/test adapter. Production
// deployments provide an OIDC or workload-identity Authenticator.
type StaticCredential struct {
	Token     string
	Principal Principal
}

type staticEntry struct {
	digest    [sha256.Size]byte
	principal Principal
}

type StaticAuthenticator struct {
	entries []staticEntry
}

// NewStaticAuthenticator hashes credentials immediately and never retains the
// plaintext token. Requiring high-entropy tokens keeps this adapter from
// legitimizing human passwords as service credentials.
func NewStaticAuthenticator(credentials []StaticCredential) (*StaticAuthenticator, error) {
	if len(credentials) == 0 {
		return nil, errors.New("control plane: at least one credential is required")
	}
	authenticator := &StaticAuthenticator{entries: make([]staticEntry, 0, len(credentials))}
	seen := make(map[[sha256.Size]byte]struct{}, len(credentials))
	for _, credential := range credentials {
		if len(credential.Token) < 32 || len(credential.Token) > 4096 || strings.ContainsAny(credential.Token, " \t\r\n") {
			return nil, errors.New("control plane: static tokens must contain 32-4096 characters without whitespace")
		}
		if strings.HasPrefix(credential.Token, "replace-with-") {
			return nil, errors.New("control plane: replace the example static token before startup")
		}
		if err := validatePrincipal(credential.Principal); err != nil {
			return nil, err
		}
		digest := sha256.Sum256([]byte(credential.Token))
		if _, exists := seen[digest]; exists {
			return nil, errors.New("control plane: duplicate static token")
		}
		seen[digest] = struct{}{}
		principal := credential.Principal
		principal.Roles = append([]string(nil), credential.Principal.Roles...)
		authenticator.entries = append(authenticator.entries, staticEntry{digest: digest, principal: principal})
	}
	return authenticator, nil
}

func (a *StaticAuthenticator) Authenticate(_ context.Context, token string) (Principal, error) {
	if a == nil || len(token) < 32 || len(token) > 4096 {
		return Principal{}, ErrUnauthenticated
	}
	digest := sha256.Sum256([]byte(token))
	match := -1
	for index := range a.entries {
		if subtle.ConstantTimeCompare(digest[:], a.entries[index].digest[:]) == 1 {
			match = index
		}
	}
	if match < 0 {
		return Principal{}, ErrUnauthenticated
	}
	principal := a.entries[match].principal
	principal.Roles = append([]string(nil), principal.Roles...)
	return principal, nil
}

func validatePrincipal(principal Principal) error {
	if !subjectPattern.MatchString(principal.Subject) {
		return errors.New("control plane: invalid principal organization or subject")
	}
	if principal.Type == PrincipalPlatformHealthReader {
		if principal.OrganizationID != "" || len(principal.Roles) != 1 || principal.Roles[0] != RolePlatformHealthReader {
			return errors.New("control plane: platform-health-reader principal must be tenant-free with exactly its reader role")
		}
	} else if !organizationPattern.MatchString(principal.OrganizationID) {
		return errors.New("control plane: invalid principal organization or subject")
	}
	switch principal.Type {
	case PrincipalUser:
		if !principal.HasRole(RoleOrganizationAdmin) {
			return errors.New("control plane: user principal requires organization-admin role")
		}
	case PrincipalRunner:
		if !principal.HasRole(RoleRunner) {
			return errors.New("control plane: runner principal requires runner role")
		}
	case PrincipalCredentialBroker:
		if !principal.HasRole(RoleCredentialBroker) {
			return errors.New("control plane: credential-broker principal requires credential-broker role")
		}
	case PrincipalDiscoveryController:
		if len(principal.Roles) != 1 || principal.Roles[0] != RoleDiscoveryController {
			return errors.New("control plane: discovery-controller principal requires exactly the discovery-controller role")
		}
	case PrincipalRepositoryCollector:
		if len(principal.Roles) != 1 || principal.Roles[0] != RoleRepositoryCollector {
			return errors.New("control plane: repository-collector principal requires exactly the repository-collector role")
		}
	case PrincipalPlatformHealthReader:
		// Tenant-free exact role constraints are enforced above.
	default:
		return errors.New("control plane: invalid principal type")
	}
	for _, role := range principal.Roles {
		if role != RoleOrganizationAdmin && role != RoleRunner && role != RoleCredentialBroker &&
			role != RoleDiscoveryController && role != RoleRepositoryCollector && role != RolePlatformHealthReader {
			return errors.New("control plane: unsupported principal role")
		}
		if role == RolePlatformHealthReader && principal.Type != PrincipalPlatformHealthReader {
			return errors.New("control plane: platform health role cannot be combined with tenant authority")
		}
	}
	return nil
}
