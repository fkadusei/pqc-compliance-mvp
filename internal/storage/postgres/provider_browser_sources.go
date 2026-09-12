package postgres

import (
	"context"
	"database/sql"
	"reflect"
	"regexp"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	ProductionAdministratorGrantSourceName = "production-postgres-administrator-grants"
	ProductionManagedSessionSourceName     = "production-postgres-managed-session"
)

var providerGrantIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

type ProductionAdministratorGrantSource struct {
	store    *Store
	external providermanagement.ExternalAdministratorGrantResolver
}

// NewProductionAdministratorGrantSource permits a nil external resolver so a
// managed-local-only installation has no IdP dependency. External authority
// fails closed until an exact production resolver is supplied.
func NewProductionAdministratorGrantSource(store *Store,
	external providermanagement.ExternalAdministratorGrantResolver) (*ProductionAdministratorGrantSource, error) {
	if store == nil {
		return nil, providermanagement.ErrUnavailable
	}
	if external != nil {
		value := reflect.ValueOf(external)
		if !value.IsValid() || ((value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface ||
			value.Kind() == reflect.Map || value.Kind() == reflect.Slice || value.Kind() == reflect.Func ||
			value.Kind() == reflect.Chan) && value.IsNil()) {
			return nil, providermanagement.ErrUnavailable
		}
		descriptor := external.Descriptor()
		if webaccess.ValidateAdapterDescriptor(descriptor) != nil || descriptor.Class != webaccess.ClassProduction ||
			descriptor.Name == ProductionAdministratorGrantSourceName {
			return nil, providermanagement.ErrUnavailable
		}
	}
	return &ProductionAdministratorGrantSource{store: store, external: external}, nil
}

func (*ProductionAdministratorGrantSource) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: ProductionAdministratorGrantSourceName, Class: webaccess.ClassProduction}
}

func (source *ProductionAdministratorGrantSource) RequiredGroup(ctx context.Context, organizationID,
	providerID string, at time.Time) (string, error) {
	if source == nil || source.store == nil || !validProviderGrantInput(ctx, organizationID, providerID, at) {
		return "", providermanagement.ErrForbidden
	}
	var groupID string
	err := source.store.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		if providerID == providermanagement.InstalledManagedLocalProviderID {
			var groupVersion uint64
			err := tx.QueryRowContext(ctx, `SELECT g.group_id,g.version FROM web_administrator_groups g
				WHERE g.organization_id=$1 AND g.group_id=$2 AND g.state='ACTIVE' AND g.source_kind='LOCAL_MEMBERSHIP'
				  AND g.provider_id=$3 AND g.role='organization-admin' AND g.activated_at<=$4
				  AND NOT EXISTS (SELECT 1 FROM web_identity_provider_bindings b WHERE b.organization_id=g.organization_id
				      AND b.access_plane='ADMINISTRATION' AND b.provider_id<>$3)`, organizationID,
				adminauthority.BuiltInGroupID, providermanagement.InstalledManagedLocalProviderID, at).Scan(&groupID, &groupVersion)
			if err != nil || groupVersion == 0 {
				return providermanagement.ErrForbidden
			}
			return nil
		}
		candidate, err := loadCurrentExternalAdministratorCandidate(ctx, tx, organizationID, providerID, at)
		if err != nil {
			return err
		}
		groupID = candidate.Configuration.ExternalGroupID
		return nil
	})
	if err != nil || groupID == "" {
		return "", providermanagement.ErrForbidden
	}
	return groupID, nil
}

func (source *ProductionAdministratorGrantSource) CurrentGrant(ctx context.Context, organizationID,
	providerID, subject string, at time.Time) (providermanagement.AdministratorGrant, error) {
	if source == nil || source.store == nil || !validProviderGrantInput(ctx, organizationID, providerID, at) ||
		webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: organizationID, Subject: subject,
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}) != nil {
		return providermanagement.AdministratorGrant{}, providermanagement.ErrForbidden
	}
	if providerID == providermanagement.InstalledManagedLocalProviderID {
		var version uint64
		err := source.store.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, `SELECT g.version FROM web_administrator_groups g
				JOIN web_administrator_group_memberships m ON m.organization_id=g.organization_id AND m.group_id=g.group_id
				JOIN web_production_local_accounts a ON a.organization_id=m.organization_id AND a.account_id=m.account_id
				JOIN web_production_local_principals p ON p.organization_id=a.organization_id AND p.account_id=a.account_id
				  AND p.application_subject=m.application_subject
				WHERE g.organization_id=$1 AND g.group_id=$2 AND g.state='ACTIVE' AND g.source_kind='LOCAL_MEMBERSHIP'
				  AND g.provider_id=$3 AND g.role='organization-admin' AND g.activated_at<=$5
				  AND m.state='ACTIVE' AND m.application_subject=$4 AND a.state='ACTIVE'
				  AND p.application_subject=$4
				  AND NOT EXISTS (SELECT 1 FROM web_identity_provider_bindings b WHERE b.organization_id=g.organization_id
				      AND b.access_plane='ADMINISTRATION' AND b.provider_id<>$3)`, organizationID,
				adminauthority.BuiltInGroupID, providermanagement.InstalledManagedLocalProviderID, subject, at).Scan(&version)
		})
		if err != nil || version == 0 {
			return providermanagement.AdministratorGrant{}, providermanagement.ErrForbidden
		}
		return providermanagement.AdministratorGrant{OrganizationID: organizationID, ProviderID: providerID,
			Subject: subject, GroupID: adminauthority.BuiltInGroupID, Version: version, Active: true,
			ObservedAt: at, ExpiresAt: at.Add(30 * time.Second)}, nil
	}
	var candidate providermanagement.Candidate
	err := source.store.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		loaded, err := loadCurrentExternalAdministratorCandidate(ctx, tx, organizationID, providerID, at)
		candidate = loaded
		return err
	})
	if err != nil || source.external == nil {
		return providermanagement.AdministratorGrant{}, providermanagement.ErrForbidden
	}
	request := providermanagement.ExternalAdministratorGrantRequest{SchemaVersion: providermanagement.SchemaVersion,
		OrganizationID: organizationID, ProviderID: providerID, ProviderVersion: candidate.Version,
		ConfigurationDigest: candidate.ConfigurationDigest, Plane: candidate.Plane,
		IdentityProfile: candidate.Configuration.IdentityProfile,
		Subject:         subject, GroupID: candidate.Configuration.ExternalGroupID, RequestedAt: at}
	if providermanagement.ValidateExternalAdministratorGrantRequest(request) != nil {
		return providermanagement.AdministratorGrant{}, providermanagement.ErrForbidden
	}
	grant, err := source.external.ResolveCurrentExternalAdministrator(ctx, request)
	if err != nil || ctx.Err() != nil || providermanagement.ValidateAdministratorGrant(grant, organizationID, providerID, subject,
		candidate.Configuration.ExternalGroupID, at) != nil {
		return providermanagement.AdministratorGrant{}, providermanagement.ErrForbidden
	}
	return grant, nil
}

func validProviderGrantInput(ctx context.Context, organizationID, providerID string, at time.Time) bool {
	return ctx != nil && ctx.Err() == nil && validateOrganizationID(organizationID) == nil &&
		providerGrantIDPattern.MatchString(providerID) && !at.IsZero() && at.Location() == time.UTC && at.Nanosecond() == 0
}

func loadCurrentExternalAdministratorCandidate(ctx context.Context, tx *sql.Tx, organizationID,
	providerID string, at time.Time) (providermanagement.Candidate, error) {
	candidate, err := loadProviderCandidate(ctx, tx, organizationID, providerID, false)
	if err != nil || candidate.State != providermanagement.StateActive ||
		candidate.Plane != identityprofile.PlaneAdministration || candidate.ActivatedAt == nil || candidate.ActivatedAt.After(at) {
		return providermanagement.Candidate{}, providermanagement.ErrForbidden
	}
	var version uint64
	err = tx.QueryRowContext(ctx, `SELECT provider_version FROM web_identity_provider_bindings
		WHERE organization_id=$1 AND access_plane='ADMINISTRATION' AND provider_id=$2 AND provider_version=$3
		  AND activated_at<=$4`, organizationID, providerID, candidate.Version, at).Scan(&version)
	if err != nil || version != candidate.Version {
		return providermanagement.Candidate{}, providermanagement.ErrForbidden
	}
	return candidate, nil
}

type PostgresManagedBrowserSessionSource struct{ store *Store }

func NewPostgresManagedBrowserSessionSource(store *Store) (*PostgresManagedBrowserSessionSource, error) {
	if store == nil {
		return nil, providermanagement.ErrUnavailable
	}
	return &PostgresManagedBrowserSessionSource{store: store}, nil
}

func (*PostgresManagedBrowserSessionSource) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: ProductionManagedSessionSourceName, Class: webaccess.ClassProduction}
}

func (source *PostgresManagedBrowserSessionSource) ValidateManagedSession(ctx context.Context,
	authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) error {
	if source == nil || source.store == nil || ctx == nil || ctx.Err() != nil ||
		authority.ProviderID != providermanagement.InstalledManagedLocalProviderID ||
		reference.Adapter != providermanagement.InstalledManagedLocalProviderID ||
		source.store.ValidateManagedSession(ctx, authority, reference) != nil {
		return providermanagement.ErrForbidden
	}
	return nil
}

var (
	_ providermanagement.AdministratorGrantSource    = (*ProductionAdministratorGrantSource)(nil)
	_ providermanagement.ManagedBrowserSessionSource = (*PostgresManagedBrowserSessionSource)(nil)
)
