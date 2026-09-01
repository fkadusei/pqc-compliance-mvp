package localmanaged

import (
	"context"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

type Provider struct {
	store      Store
	service    *Service
	dummy      VerifierRecord
	descriptor webaccess.AdapterDescriptor
}

func NewProvider(store Store, service *Service) (*Provider, error) {
	if store == nil || service == nil {
		return nil, ErrUnavailable
	}
	dummyPassword, _ := NewPassword([]byte("pqcscan production dummy verifier never authenticates 2026"))
	dummy, err := service.Create(context.Background(), dummyPassword, "dummy.production")
	dummyPassword.Destroy()
	if err != nil {
		return nil, ErrUnavailable
	}
	return &Provider{store: store, service: service, dummy: dummy,
		descriptor: webaccess.AdapterDescriptor{Name: AdapterName, Class: webaccess.ClassProduction}}, nil
}

func (provider *Provider) Descriptor() webaccess.AdapterDescriptor { return provider.descriptor }

func (provider *Provider) StageAccount(ctx context.Context, request StageAccountRequest) (Principal, error) {
	if provider == nil || provider.store == nil || provider.service == nil || ValidateStageAccountRequest(request) != nil {
		return Principal{}, ErrInvalidContract
	}
	record, err := provider.service.Create(ctx, request.Password, request.Username)
	if err != nil {
		return Principal{}, err
	}
	defer zero(record.Salt)
	defer zero(record.Digest)
	return provider.store.StageManagedAccount(ctx, request, record)
}

func (provider *Provider) Authenticate(ctx context.Context, request AuthenticationRequest) (AuthenticationResult, error) {
	if provider == nil || provider.store == nil || provider.service == nil || request.SchemaVersion != SchemaVersion ||
		request.Password == nil || ValidateSourceDigest(request.SourceDigest) != nil || request.RequestedAt.IsZero() ||
		request.RequestedAt.Location() != time.UTC {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	username, err := NormalizeUsername(request.Username)
	invalidUsername := err != nil
	if invalidUsername {
		username = "__invalid_username_placeholder__"
	}
	request.Username = username
	principal, err := provider.store.AuthenticateManagedAccount(ctx, request, provider.dummy.DefensiveCopy(),
		func(verifyContext context.Context, record VerifierRecord) (bool, error) {
			return provider.service.Verify(verifyContext, request.Password, record)
		})
	if err != nil || invalidUsername {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	return managedAuthenticationResult(principal, request.RequestedAt)
}

func (provider *Provider) ProveStaged(ctx context.Context, request StagedAuthenticationRequest) (StagedAuthenticationResult, error) {
	if provider == nil || provider.store == nil || provider.service == nil || ValidateStagedAuthenticationRequest(request) != nil {
		return StagedAuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	username, err := NormalizeUsername(request.Username)
	if err != nil {
		return StagedAuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	request.Username = username
	principal, err := provider.store.ProveStagedManagedAccount(ctx, request, provider.dummy.DefensiveCopy(),
		func(verifyContext context.Context, record VerifierRecord) (bool, error) {
			return provider.service.Verify(verifyContext, request.Password, record)
		})
	if err != nil || ValidatePrincipal(principal) != nil || principal.State != AccountStaged {
		return StagedAuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	return StagedAuthenticationResult{Principal: principal.DefensiveCopy(), ProviderID: AdapterName,
		AuthenticatedAt: request.RequestedAt, Strength: webaccess.StrengthAAL1}, nil
}

func (provider *Provider) ResolveSession(ctx context.Context, organizationID, subject string) (webaccess.GovernedPrincipal, error) {
	if provider == nil || provider.store == nil {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return provider.store.ResolveManagedSession(ctx, organizationID, subject)
}

func (provider *Provider) ValidateSession(ctx context.Context, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) error {
	if provider == nil || provider.store == nil || authority.ProviderID != AdapterName || reference.Adapter != AdapterName ||
		!strings.HasPrefix(reference.Value, "production-local-account:") {
		return webaccess.ErrUnauthenticated
	}
	return provider.store.ValidateManagedSession(ctx, authority, reference)
}

func (provider *Provider) ApplyLifecycle(ctx context.Context, request LifecycleRequest) (LifecycleResult, error) {
	if provider == nil || provider.store == nil || ValidateLifecycleRequest(request) != nil {
		return LifecycleResult{}, ErrInvalidContract
	}
	return provider.store.ApplyManagedLifecycle(ctx, request)
}

func (provider *Provider) ChangePassword(ctx context.Context, request PasswordChangeRequest) (AuthenticationResult, error) {
	if provider == nil || provider.store == nil || provider.service == nil || ValidatePasswordChangeRequest(request) != nil {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	if replay, found, err := provider.store.LookupManagedPasswordChange(ctx, request); err != nil {
		return AuthenticationResult{}, err
	} else if found {
		return managedAuthenticationResult(replay.Principal, request.RequestedAt)
	}
	next, err := provider.service.Create(ctx, request.NewPassword, request.Username)
	if err != nil {
		return AuthenticationResult{}, err
	}
	defer zero(next.Salt)
	defer zero(next.Digest)
	result, err := provider.store.ChangeManagedPassword(ctx, request, provider.dummy.DefensiveCopy(), next,
		func(verifyContext context.Context, record VerifierRecord) (bool, error) {
			return provider.service.Verify(verifyContext, request.CurrentPassword, record)
		}, func(verifyContext context.Context, record VerifierRecord) (bool, error) {
			return provider.service.Verify(verifyContext, request.NewPassword, record)
		})
	if err != nil {
		return AuthenticationResult{}, err
	}
	return managedAuthenticationResult(result.Principal, request.RequestedAt)
}

func (provider *Provider) BeginRecovery(ctx context.Context, request RecoveryProvisionRequest) (LifecycleResult, error) {
	if provider == nil || provider.store == nil || ValidateRecoveryProvisionRequest(request) != nil {
		return LifecycleResult{}, ErrInvalidContract
	}
	return provider.store.BeginManagedRecovery(ctx, request)
}

func (provider *Provider) CompleteRecovery(ctx context.Context, request RecoveryCompletionRequest) (LifecycleResult, error) {
	if provider == nil || provider.store == nil || provider.service == nil || ValidateRecoveryCompletionRequest(request) != nil {
		return LifecycleResult{}, webaccess.ErrUnauthenticated
	}
	if replay, found, err := provider.store.LookupManagedRecoveryCompletion(ctx, request); err != nil {
		return LifecycleResult{}, err
	} else if found {
		return replay, nil
	}
	next, err := provider.service.Create(ctx, request.NewPassword, request.Username)
	if err != nil {
		return LifecycleResult{}, err
	}
	defer zero(next.Salt)
	defer zero(next.Digest)
	return provider.store.CompleteManagedRecovery(ctx, request, next,
		func(verifyContext context.Context, record VerifierRecord) (bool, error) {
			return provider.service.Verify(verifyContext, request.NewPassword, record)
		})
}

func (provider *Provider) RecoveryStatus(ctx context.Context, request RecoveryStatusRequest) (RecoveryActivationStatus, error) {
	if provider == nil || provider.store == nil {
		return RecoveryConflict, ErrUnavailable
	}
	return provider.store.ManagedRecoveryStatus(ctx, request)
}
func (provider *Provider) CancelRecovery(ctx context.Context, request RecoveryCancellationRequest) error {
	if provider == nil || provider.store == nil {
		return ErrUnavailable
	}
	return provider.store.CancelManagedRecovery(ctx, request)
}

func managedAuthenticationResult(principal Principal, authenticatedAt time.Time) (AuthenticationResult, error) {
	if ValidatePrincipal(principal) != nil || principal.State != AccountActive {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	result := AuthenticationResult{Principal: webaccess.GovernedPrincipal{OrganizationID: principal.OrganizationID,
		Subject: principal.ApplicationSubject, Roles: append([]webaccess.Role(nil), principal.Roles...), RevocationVersion: principal.RevocationVersion},
		ProviderID: AdapterName, CustodyReference: webaccess.CustodyReference{Adapter: AdapterName,
			Value: "production-local-account:" + principal.AccountID, Version: principal.CredentialVersion},
		AuthenticatedAt: authenticatedAt, Strength: webaccess.StrengthAAL1}
	if webaccess.ValidateGovernedPrincipal(result.Principal) != nil || webaccess.ValidateCustodyReference(result.CustodyReference) != nil {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	return result, nil
}

// AuthenticationResultForPrincipal projects a freshly activated, current
// production-managed local principal into the same session authority returned
// by password authentication. It performs no authentication or persistence.
func AuthenticationResultForPrincipal(principal Principal, authenticatedAt time.Time) (AuthenticationResult, error) {
	return managedAuthenticationResult(principal, authenticatedAt)
}
