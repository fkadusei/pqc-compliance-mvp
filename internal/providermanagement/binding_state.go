package providermanagement

import (
	"context"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

const BindingStateSchemaVersion = "1.0.0"

// ProviderReference is safe routing metadata. It contains no provider
// configuration, credential reference, token, federated response, or proof material.
type ProviderReference struct {
	Source          RouteSource                            `json:"source"`
	ProviderID      string                                 `json:"provider_id"`
	ProviderVersion uint64                                 `json:"provider_version"`
	IdentityProfile identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
}

type RollbackState struct {
	ProviderID      string      `json:"provider_id"`
	ProviderVersion uint64      `json:"provider_version"`
	Source          RouteSource `json:"source"`
	ExpiresAt       time.Time   `json:"expires_at"`
	Eligible        bool        `json:"eligible"`
}

// BindingState is an exact server snapshot used by the private UI. A zero
// BindingVersion means the installed managed-local baseline has not yet been
// replaced. Rollback is nil in that initial state.
type BindingState struct {
	SchemaVersion  string                      `json:"schema_version"`
	OrganizationID string                      `json:"organization_id"`
	Plane          identityprofile.AccessPlane `json:"access_plane"`
	ObservedAt     time.Time                   `json:"observed_at"`
	BindingVersion uint64                      `json:"binding_version"`
	Current        ProviderReference           `json:"current"`
	Rollback       *RollbackState              `json:"rollback,omitempty"`
}

func ValidateProviderReference(reference ProviderReference) error {
	if !identifierPattern.MatchString(reference.ProviderID) || reference.ProviderVersion == 0 {
		return ErrInvalidContract
	}
	switch reference.Source {
	case RouteInstalledBaseline:
		if reference.ProviderID != InstalledManagedLocalProviderID || reference.IdentityProfile != identityprofile.IdentityLocalManaged {
			return ErrInvalidContract
		}
	case RouteExternalCandidate:
		if reference.ProviderID == InstalledManagedLocalProviderID ||
			(reference.IdentityProfile != identityprofile.IdentityOIDC && reference.IdentityProfile != identityprofile.IdentitySAMLBrokered) {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}

func ValidateBindingState(state BindingState) error {
	if state.SchemaVersion != BindingStateSchemaVersion || webaccess.ValidateOrganizationID(state.OrganizationID) != nil ||
		(state.Plane != identityprofile.PlaneAdministration && state.Plane != identityprofile.PlaneUser) ||
		!canonicalTime(state.ObservedAt) || ValidateProviderReference(state.Current) != nil {
		return ErrInvalidContract
	}
	if state.BindingVersion == 0 {
		if state.Current.Source != RouteInstalledBaseline || state.Rollback != nil {
			return ErrInvalidContract
		}
		return nil
	}
	if state.Rollback == nil || !identifierPattern.MatchString(state.Rollback.ProviderID) || state.Rollback.ProviderVersion == 0 ||
		state.Rollback.ProviderID == state.Current.ProviderID || !canonicalTime(state.Rollback.ExpiresAt) ||
		(state.Rollback.Source != RouteInstalledBaseline && state.Rollback.Source != RouteExternalCandidate) ||
		(state.Rollback.Source == RouteInstalledBaseline) != (state.Rollback.ProviderID == InstalledManagedLocalProviderID) ||
		(state.Rollback.Eligible && !state.ObservedAt.Before(state.Rollback.ExpiresAt)) {
		return ErrInvalidContract
	}
	return nil
}

type BindingStateStore interface {
	ReadProviderBindingState(context.Context, Authority, identityprofile.AccessPlane) (BindingState, error)
}

type BindingStateService struct{ store BindingStateStore }

func NewBindingStateService(store BindingStateStore) (*BindingStateService, error) {
	if store == nil {
		return nil, ErrUnavailable
	}
	return &BindingStateService{store: store}, nil
}

func (service *BindingStateService) Read(ctx context.Context, authority Authority,
	plane identityprofile.AccessPlane) (BindingState, error) {
	if service == nil {
		return BindingState{}, ErrUnavailable
	}
	if ValidateAuthority(authority) != nil ||
		(plane != identityprofile.PlaneAdministration && plane != identityprofile.PlaneUser) {
		return BindingState{}, ErrForbidden
	}
	state, err := service.store.ReadProviderBindingState(ctx, authority, plane)
	if err != nil || ValidateBindingState(state) != nil || state.OrganizationID != authority.Principal.OrganizationID ||
		state.Plane != plane || state.ObservedAt != authority.RequestedAt {
		if errors.Is(err, ErrForbidden) {
			return BindingState{}, ErrForbidden
		}
		if errors.Is(err, ErrConflict) {
			return BindingState{}, ErrConflict
		}
		return BindingState{}, ErrUnavailable
	}
	if state.Rollback != nil {
		copy := *state.Rollback
		state.Rollback = &copy
	}
	return state, nil
}
