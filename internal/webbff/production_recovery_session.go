package webbff

import (
	"context"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

type ManagedRecoveryIdentityProvider interface {
	Descriptor() webaccess.AdapterDescriptor
	ResolveSession(context.Context, string, string) (webaccess.GovernedPrincipal, error)
	ValidateSession(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error
	Authenticate(context.Context, localmanaged.AuthenticationRequest) (localmanaged.AuthenticationResult, error)
}

type ManagedRecoveryAccountSource interface {
	ResolveManagedRecoveryActor(context.Context, string, string) (localmanaged.Principal, error)
}

type ProductionRecoverySessionConfig struct {
	OrganizationID string
	SessionPolicy  webaccess.SessionPolicy
}

type ProductionRecoverySessionAuthority struct {
	config   ProductionRecoverySessionConfig
	locator  webaccess.SessionLocator
	sessions webaccess.SessionStore
	provider ManagedRecoveryIdentityProvider
	accounts ManagedRecoveryAccountSource
}

func NewProductionRecoverySessionAuthority(config ProductionRecoverySessionConfig, locator webaccess.SessionLocator,
	sessions webaccess.SessionStore, provider ManagedRecoveryIdentityProvider, accounts ManagedRecoveryAccountSource) (*ProductionRecoverySessionAuthority, error) {
	if webaccess.ValidateOrganizationID(config.OrganizationID) != nil || webaccess.ValidateSessionPolicy(config.SessionPolicy) != nil ||
		locator == nil || sessions == nil || provider == nil || accounts == nil || provider.Descriptor().Name != localmanaged.AdapterName ||
		provider.Descriptor().Class != webaccess.ClassProduction {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProductionRecoverySessionAuthority{config: config, locator: locator, sessions: sessions, provider: provider, accounts: accounts}, nil
}

func (*ProductionRecoverySessionAuthority) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: localmanaged.AdapterName, Class: webaccess.ClassProduction}
}

func (authority *ProductionRecoverySessionAuthority) AuthorizeRecoveryBegin(ctx context.Context, request RecoverySessionRequest) (RecoveryActor, error) {
	if authority == nil || request.CurrentPassword == nil || localmanaged.ValidateSourceDigest(request.SourceDigest) != nil ||
		request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return RecoveryActor{}, webaccess.ErrUnauthenticated
	}
	sessionDigest, err := webaccess.DigestOpaque(request.Session, webaccess.PurposeSession)
	if err != nil {
		return RecoveryActor{}, webaccess.ErrUnauthenticated
	}
	organizationID, err := authority.locator.Locate(ctx, sessionDigest)
	if err != nil || organizationID != authority.config.OrganizationID {
		return RecoveryActor{}, webaccess.ErrUnauthenticated
	}
	record, err := authority.sessions.Load(ctx, organizationID, sessionDigest)
	if err != nil || record.ProviderID != localmanaged.AdapterName || record.OrganizationID != organizationID ||
		record.CustodyReference.Adapter != localmanaged.AdapterName || !strings.HasPrefix(record.CustodyReference.Value, "production-local-account:") {
		return RecoveryActor{}, webaccess.ErrUnauthenticated
	}
	principal, err := authority.provider.ResolveSession(ctx, organizationID, record.Subject)
	if err != nil || webaccess.ValidateGovernedPrincipal(principal) != nil || principal.OrganizationID != record.OrganizationID ||
		principal.Subject != record.Subject || principal.RevocationVersion != record.RevocationVersion ||
		len(principal.Roles) != 1 || principal.Roles[0] != webaccess.RoleOrganizationAdministrator || !rolesEqual(principal.Roles, record.Roles) ||
		webaccess.ValidateSessionForUse(record, authority.config.SessionPolicy, request.RequestedAt, principal.RevocationVersion) != nil {
		return RecoveryActor{}, webaccess.ErrUnauthenticated
	}
	csrfDigest, err := webaccess.DigestOpaque(request.CSRF, webaccess.PurposeCSRF)
	if err != nil || csrfDigest != record.CSRF {
		return RecoveryActor{}, webaccess.ErrUnauthenticated
	}
	custodyAuthority := webaccess.CustodyAuthority{OrganizationID: organizationID, SessionKey: record.Key, ProviderID: record.ProviderID}
	if authority.provider.ValidateSession(ctx, custodyAuthority, record.CustodyReference) != nil {
		return RecoveryActor{}, webaccess.ErrUnauthenticated
	}
	account, err := authority.accounts.ResolveManagedRecoveryActor(ctx, organizationID, record.Subject)
	accountID := strings.TrimPrefix(record.CustodyReference.Value, "production-local-account:")
	if err != nil || localmanaged.ValidatePrincipal(account) != nil || account.OrganizationID != organizationID ||
		account.AccountID != accountID || account.ApplicationSubject != record.Subject || account.State != localmanaged.AccountActive ||
		account.CredentialVersion != record.CustodyReference.Version || account.RevocationVersion != record.RevocationVersion ||
		len(account.Roles) != 1 || account.Roles[0] != webaccess.RoleOrganizationAdministrator {
		return RecoveryActor{}, webaccess.ErrUnauthenticated
	}
	result, err := authority.provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: account.Username, Password: request.CurrentPassword,
		SourceDigest: request.SourceDigest, RequestedAt: request.RequestedAt})
	if err != nil || result.ProviderID != localmanaged.AdapterName || result.Principal.OrganizationID != organizationID ||
		result.Principal.Subject != account.ApplicationSubject || result.Principal.RevocationVersion != account.RevocationVersion ||
		result.CustodyReference != record.CustodyReference {
		return RecoveryActor{}, webaccess.ErrUnauthenticated
	}
	return RecoveryActor{OrganizationID: organizationID, AccountID: account.AccountID, Subject: account.ApplicationSubject,
		Roles: append([]webaccess.Role(nil), account.Roles...), SessionKey: record.Key, CredentialVersion: account.CredentialVersion,
		LifecycleVersion: account.LifecycleVersion, RevocationVersion: account.RevocationVersion}, nil
}

var _ RecoverySessionAuthority = (*ProductionRecoverySessionAuthority)(nil)
