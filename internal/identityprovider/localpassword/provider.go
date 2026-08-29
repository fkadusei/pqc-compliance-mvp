package localpassword

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

type Provider struct {
	store      Store
	verifier   verifier
	dummy      VerifierRecord
	descriptor webaccess.AdapterDescriptor
}

func New(mode webaccess.DeploymentMode, store Store) (*Provider, error) {
	if mode != webaccess.ModeEvaluation || store == nil {
		return nil, webaccess.ErrUnavailable
	}
	value := newVerifier()
	dummyPassword, _ := NewPassword([]byte("pqcscan-dummy-verifier-material-never-authenticates"))
	dummy, err := value.create(dummyPassword, "dummy-user")
	dummyPassword.Destroy()
	if err != nil {
		return nil, webaccess.ErrUnavailable
	}
	return &Provider{store: store, verifier: value, dummy: dummy,
		descriptor: webaccess.AdapterDescriptor{Name: AdapterName, Class: webaccess.ClassEvaluation}}, nil
}

func (provider *Provider) Descriptor() webaccess.AdapterDescriptor { return provider.descriptor }

func (provider *Provider) Provision(ctx context.Context, request ProvisionRequest) (Principal, error) {
	if provider == nil || provider.store == nil || ValidateProvisionRequest(request) != nil {
		return Principal{}, webaccess.ErrInvalidContract
	}
	return provider.store.Provision(ctx, request)
}

func (provider *Provider) Activate(ctx context.Context, request ActivationRequest) (AuthenticationResult, error) {
	if provider == nil || provider.store == nil || request.SchemaVersion != SchemaVersion || request.NewPassword == nil ||
		request.Activation.Reveal() == "" || request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	username, err := NormalizeUsername(request.Username)
	if err != nil {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	request.Username = username
	record, err := provider.verifier.create(request.NewPassword, username)
	if err != nil {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	defer zero(record.Salt)
	defer zero(record.Digest)
	principal, err := provider.store.Activate(ctx, request, record)
	if err != nil {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	return authenticationResult(principal, request.RequestedAt)
}

func (provider *Provider) Authenticate(ctx context.Context, request AuthenticationRequest) (AuthenticationResult, error) {
	if provider == nil || provider.store == nil || request.SchemaVersion != SchemaVersion || request.Password == nil ||
		request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC || ValidateSourceDigest(request.SourceDigest) != nil {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	username, err := NormalizeUsername(request.Username)
	invalidUsername := err != nil
	if err != nil {
		// Preserve the same repository throttle and dummy-verifier path without
		// storing or looking up attacker-controlled malformed text.
		username = "invalid-user-placeholder"
	}
	request.Username = username
	principal, err := provider.store.Authenticate(ctx, request, provider.dummy.DefensiveCopy(), func(record VerifierRecord) bool {
		return provider.verifier.verify(request.Password, record)
	})
	if err != nil || invalidUsername {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	return authenticationResult(principal, request.RequestedAt)
}

func (provider *Provider) BeginRecovery(ctx context.Context, request RecoveryProvisionRequest) (Principal, error) {
	if provider == nil || provider.store == nil || ValidateRecoveryProvisionRequest(request) != nil {
		return Principal{}, webaccess.ErrInvalidContract
	}
	return provider.store.BeginRecovery(ctx, request)
}

func (provider *Provider) CompleteRecovery(ctx context.Context, request RecoveryRequest) (AuthenticationResult, error) {
	if provider == nil || provider.store == nil || request.SchemaVersion != SchemaVersion || request.NewPassword == nil ||
		request.Recovery.Reveal() == "" || request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	username, err := NormalizeUsername(request.Username)
	if err != nil {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	request.Username = username
	record, err := provider.verifier.create(request.NewPassword, username)
	if err != nil {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	defer zero(record.Salt)
	defer zero(record.Digest)
	principal, err := provider.store.CompleteRecovery(ctx, request, record)
	if err != nil {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	return authenticationResult(principal, request.RequestedAt)
}

func (provider *Provider) ChangePassword(ctx context.Context, request PasswordChangeRequest) (AuthenticationResult, error) {
	if provider == nil || provider.store == nil || request.SchemaVersion != SchemaVersion || request.CurrentPassword == nil || request.NewPassword == nil ||
		request.ExpectedCredentialVersion == 0 || request.ExpectedLifecycleVersion == 0 || ValidateSourceDigest(request.SourceDigest) != nil ||
		request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	username, err := NormalizeUsername(request.Username)
	if err != nil || !accountIDPattern.MatchString(request.AccountID) {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	request.Username = username
	record, err := provider.verifier.create(request.NewPassword, username)
	if err != nil {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	defer zero(record.Salt)
	defer zero(record.Digest)
	principal, err := provider.store.ChangePassword(ctx, request, provider.dummy.DefensiveCopy(), record,
		func(current VerifierRecord) bool { return provider.verifier.verify(request.CurrentPassword, current) },
		func(current VerifierRecord) bool { return provider.verifier.verify(request.NewPassword, current) })
	if err != nil {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	return authenticationResult(principal, request.RequestedAt)
}

func (provider *Provider) ApplyLifecycle(ctx context.Context, request LifecycleRequest) (Principal, error) {
	if provider == nil || provider.store == nil || ValidateLifecycleRequest(request) != nil {
		return Principal{}, webaccess.ErrInvalidContract
	}
	return provider.store.ApplyLifecycle(ctx, request)
}

func (provider *Provider) AccountStatus(ctx context.Context, organizationID, accountID string) (AccountStatus, error) {
	if provider == nil || provider.store == nil {
		return AccountStatus{}, webaccess.ErrUnavailable
	}
	return provider.store.AccountStatus(ctx, organizationID, accountID)
}

func (provider *Provider) ResolveSession(ctx context.Context, organizationID, subject string) (webaccess.GovernedPrincipal, error) {
	if provider == nil || provider.store == nil {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return provider.store.ResolveSession(ctx, organizationID, subject)
}

func (provider *Provider) ValidateSession(ctx context.Context, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) error {
	if provider == nil || provider.store == nil || authority.ProviderID != AdapterName || reference.Adapter != AdapterName ||
		!strings.HasPrefix(reference.Value, "local-account:") {
		return webaccess.ErrUnauthenticated
	}
	return provider.store.ValidateSession(ctx, authority, reference)
}

func authenticationResult(principal Principal, authenticatedAt time.Time) (AuthenticationResult, error) {
	if ValidatePrincipal(principal) != nil || principal.State != AccountActive {
		return AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	result := AuthenticationResult{Principal: webaccess.GovernedPrincipal{OrganizationID: principal.OrganizationID,
		Subject: principal.ApplicationSubject, Roles: append([]webaccess.Role(nil), principal.Roles...), RevocationVersion: principal.RevocationVersion},
		ProviderID: AdapterName, CustodyReference: webaccess.CustodyReference{Adapter: AdapterName,
			Value: "local-account:" + principal.AccountID, Version: principal.CredentialVersion}, AuthenticatedAt: authenticatedAt, Strength: webaccess.StrengthAAL1}
	if ValidateAuthenticationResult(result) != nil {
		return AuthenticationResult{}, errors.New("local password: invalid authentication result")
	}
	return result, nil
}
