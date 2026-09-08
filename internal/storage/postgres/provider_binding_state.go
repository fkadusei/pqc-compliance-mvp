package postgres

import (
	"context"
	"database/sql"
	"errors"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
)

func (s *Store) ReadProviderBindingState(ctx context.Context, authority providermanagement.Authority,
	plane identityprofile.AccessPlane) (providermanagement.BindingState, error) {
	if providermanagement.ValidateAuthority(authority) != nil ||
		(plane != identityprofile.PlaneAdministration && plane != identityprofile.PlaneUser) {
		return providermanagement.BindingState{}, providermanagement.ErrForbidden
	}
	var state providermanagement.BindingState
	err := s.withTenantTx(ctx, authority.Principal.OrganizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		if err := requireProviderManagementAdministrator(ctx, tx, authority); err != nil {
			return err
		}
		state = providermanagement.BindingState{SchemaVersion: providermanagement.BindingStateSchemaVersion,
			OrganizationID: authority.Principal.OrganizationID, Plane: plane, ObservedAt: authority.RequestedAt}
		binding, err := scanProviderBinding(tx.QueryRowContext(ctx, `SELECT schema_version,organization_id,access_plane,
			provider_id,provider_version,version,previous_provider_id,previous_provider_version,previous_source,
			activated_at,rollback_expires_at FROM web_identity_provider_bindings
			WHERE organization_id=$1 AND access_plane=$2`, authority.Principal.OrganizationID, plane))
		if errors.Is(err, sql.ErrNoRows) {
			var route providermanagement.RouteSelection
			if err := resolveInstalledManagedLocalRoute(ctx, tx, authority.Principal.OrganizationID, plane, 0, 0, &route); err != nil {
				return err
			}
			state.Current = providerReferenceFromRoute(route)
			return nil
		}
		if err != nil || providermanagement.ValidateBinding(binding) != nil || binding.OrganizationID != state.OrganizationID || binding.Plane != plane {
			return providermanagement.ErrConflict
		}
		state.BindingVersion = binding.Version
		current, err := currentProviderReference(ctx, tx, binding)
		if err != nil {
			return err
		}
		state.Current = current
		state.Rollback = &providermanagement.RollbackState{ProviderID: binding.PreviousProviderID,
			ProviderVersion: binding.PreviousProviderVersion, Source: binding.PreviousSource,
			ExpiresAt: binding.RollbackExpiresAt, Eligible: authority.RequestedAt.Before(binding.RollbackExpiresAt) &&
				previousProviderIsRestorable(ctx, tx, binding)}
		return nil
	})
	if err != nil {
		return providermanagement.BindingState{}, err
	}
	return state, nil
}

func currentProviderReference(ctx context.Context, tx *sql.Tx,
	binding providermanagement.Binding) (providermanagement.ProviderReference, error) {
	if binding.ProviderID == providermanagement.InstalledManagedLocalProviderID {
		var route providermanagement.RouteSelection
		if err := resolveInstalledManagedLocalRoute(ctx, tx, binding.OrganizationID, binding.Plane,
			binding.Version, binding.ProviderVersion, &route); err != nil {
			return providermanagement.ProviderReference{}, err
		}
		return providerReferenceFromRoute(route), nil
	}
	candidate, err := loadProviderCandidate(ctx, tx, binding.OrganizationID, binding.ProviderID, false)
	if err != nil || candidate.State != providermanagement.StateActive || candidate.Version != binding.ProviderVersion ||
		candidate.Plane != binding.Plane {
		return providermanagement.ProviderReference{}, providermanagement.ErrConflict
	}
	return providermanagement.ProviderReference{Source: providermanagement.RouteExternalCandidate,
		ProviderID: candidate.ProviderID, ProviderVersion: candidate.Version,
		IdentityProfile: candidate.Configuration.IdentityProfile}, nil
}

func providerReferenceFromRoute(route providermanagement.RouteSelection) providermanagement.ProviderReference {
	return providermanagement.ProviderReference{Source: route.Source, ProviderID: route.ProviderID,
		ProviderVersion: route.ProviderVersion, IdentityProfile: route.IdentityProfile}
}

func previousProviderIsRestorable(ctx context.Context, tx *sql.Tx, binding providermanagement.Binding) bool {
	if binding.PreviousSource == providermanagement.RouteInstalledBaseline {
		var version uint64
		var profile identityprofile.PrimaryIdentityProfile
		err := tx.QueryRowContext(ctx, `SELECT provider_config_version,identity_profile
			FROM web_staged_identity_configurations WHERE organization_id=$1 AND provider_id=$2 AND state=$3
			ORDER BY provider_config_version DESC LIMIT 1`, binding.OrganizationID,
			providermanagement.InstalledManagedLocalProviderID, identityprofile.ActivationProductionActive).Scan(&version, &profile)
		return err == nil && version == binding.PreviousProviderVersion && profile == identityprofile.IdentityLocalManaged
	}
	if binding.PreviousSource != providermanagement.RouteExternalCandidate {
		return false
	}
	candidate, err := loadProviderCandidate(ctx, tx, binding.OrganizationID, binding.PreviousProviderID, false)
	return err == nil && candidate.State == providermanagement.StateDisabled &&
		candidate.Version == binding.PreviousProviderVersion && candidate.Plane == binding.Plane
}

var _ providermanagement.BindingStateStore = (*Store)(nil)
