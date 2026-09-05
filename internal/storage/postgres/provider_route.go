package postgres

import (
	"context"
	"database/sql"
	"errors"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
)

func (s *Store) ResolveActiveProviderRoute(ctx context.Context, organizationID string,
	plane identityprofile.AccessPlane) (providermanagement.RouteSelection, error) {
	if validateOrganizationID(organizationID) != nil ||
		(plane != identityprofile.PlaneAdministration && plane != identityprofile.PlaneUser) {
		return providermanagement.RouteSelection{}, providermanagement.ErrInvalidContract
	}
	var selection providermanagement.RouteSelection
	err := s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		var providerID string
		var providerVersion, bindingVersion uint64
		err := tx.QueryRowContext(ctx, `SELECT provider_id,provider_version,version FROM web_identity_provider_bindings
			WHERE organization_id=$1 AND access_plane=$2`, organizationID, plane).Scan(&providerID, &providerVersion, &bindingVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return resolveInstalledManagedLocalRoute(ctx, tx, organizationID, plane, 0, 0, &selection)
		}
		if err != nil {
			return err
		}
		if providerID == providermanagement.InstalledManagedLocalProviderID {
			return resolveInstalledManagedLocalRoute(ctx, tx, organizationID, plane, bindingVersion, providerVersion, &selection)
		}
		candidate, err := loadProviderCandidate(ctx, tx, organizationID, providerID, false)
		if err != nil || candidate.State != providermanagement.StateActive || candidate.Version != providerVersion ||
			candidate.Plane != plane {
			return providermanagement.ErrConflict
		}
		configuration := candidate.Configuration.DefensiveCopy()
		selection = providermanagement.RouteSelection{SchemaVersion: providermanagement.SchemaVersion,
			OrganizationID: organizationID, Plane: plane, Source: providermanagement.RouteExternalCandidate,
			ProviderID: candidate.ProviderID, ProviderVersion: candidate.Version, BindingVersion: bindingVersion,
			IdentityProfile: candidate.Configuration.IdentityProfile, Configuration: &configuration,
			ConfigurationDigest: candidate.ConfigurationDigest}
		return nil
	})
	if err != nil {
		return providermanagement.RouteSelection{}, err
	}
	return selection, nil
}

func resolveInstalledManagedLocalRoute(ctx context.Context, tx *sql.Tx, organizationID string,
	plane identityprofile.AccessPlane, bindingVersion, expectedProviderVersion uint64, selection *providermanagement.RouteSelection) error {
	var version uint64
	var profile identityprofile.PrimaryIdentityProfile
	err := tx.QueryRowContext(ctx, `SELECT provider_config_version,identity_profile FROM web_staged_identity_configurations
		WHERE organization_id=$1 AND provider_id=$2 AND state=$3 ORDER BY provider_config_version DESC LIMIT 1`,
		organizationID, providermanagement.InstalledManagedLocalProviderID,
		identityprofile.ActivationProductionActive).Scan(&version, &profile)
	if err != nil || profile != identityprofile.IdentityLocalManaged {
		return providermanagement.ErrUnavailable
	}
	if bindingVersion != 0 && version != expectedProviderVersion {
		return providermanagement.ErrConflict
	}
	*selection = providermanagement.RouteSelection{SchemaVersion: providermanagement.SchemaVersion,
		OrganizationID: organizationID, Plane: plane, Source: providermanagement.RouteInstalledBaseline,
		ProviderID: providermanagement.InstalledManagedLocalProviderID, ProviderVersion: version,
		BindingVersion: bindingVersion, IdentityProfile: identityprofile.IdentityLocalManaged}
	return nil
}

var _ providermanagement.RouteSourceStore = (*Store)(nil)
