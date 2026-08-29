package webbff

import (
	"context"

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

// LocalIdentityProvider is deliberately separate from the redirect/token based
// IdentityProvider contract. Local passwords never become OAuth token bundles.
type LocalIdentityProvider interface {
	Descriptor() webaccess.AdapterDescriptor
	Activate(context.Context, localpassword.ActivationRequest) (localpassword.AuthenticationResult, error)
	Authenticate(context.Context, localpassword.AuthenticationRequest) (localpassword.AuthenticationResult, error)
	ChangePassword(context.Context, localpassword.PasswordChangeRequest) (localpassword.AuthenticationResult, error)
	CompleteRecovery(context.Context, localpassword.RecoveryRequest) (localpassword.AuthenticationResult, error)
	AccountStatus(context.Context, string, string) (localpassword.AccountStatus, error)
	ListAdministrators(context.Context, string, int) ([]localpassword.AccountStatus, error)
	ApplyAdministratorMutation(context.Context, localpassword.AdministratorMutationRequest) (localpassword.AdministratorMutationResult, error)
	ResolveSession(context.Context, string, string) (webaccess.GovernedPrincipal, error)
	ValidateSession(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error
}

func selectLocalIdentityProvider(name string, mode webaccess.DeploymentMode, providers []LocalIdentityProvider) (LocalIdentityProvider, error) {
	if name != localpassword.AdapterName || mode != webaccess.ModeEvaluation || len(providers) == 0 || len(providers) > 32 {
		return nil, webaccess.ErrUnavailable
	}
	var selected LocalIdentityProvider
	seen := map[string]struct{}{}
	for _, provider := range providers {
		if provider == nil || webaccess.ValidateAdapterDescriptor(provider.Descriptor()) != nil {
			return nil, webaccess.ErrInvalidContract
		}
		descriptor := provider.Descriptor()
		if _, exists := seen[descriptor.Name]; exists {
			return nil, webaccess.ErrInvalidContract
		}
		seen[descriptor.Name] = struct{}{}
		if descriptor.Name == name {
			selected = provider
		}
	}
	if selected == nil || selected.Descriptor().Class != webaccess.ClassEvaluation {
		return nil, webaccess.ErrUnavailable
	}
	return selected, nil
}
