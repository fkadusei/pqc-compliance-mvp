package providermanagement

import (
	"context"
	"errors"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

const InstalledManagedLocalProviderID = "local-managed"

type RouteSource string

const (
	RouteInstalledBaseline RouteSource = "INSTALLED_MANAGED_LOCAL"
	RouteExternalCandidate RouteSource = "EXTERNAL_CANDIDATE"
)

type RouteSelection struct {
	SchemaVersion       string                                 `json:"schema_version"`
	OrganizationID      string                                 `json:"organization_id"`
	Plane               identityprofile.AccessPlane            `json:"access_plane"`
	Source              RouteSource                            `json:"source"`
	ProviderID          string                                 `json:"provider_id"`
	ProviderVersion     uint64                                 `json:"provider_version"`
	BindingVersion      uint64                                 `json:"binding_version"`
	IdentityProfile     identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
	Configuration       *Configuration                         `json:"configuration,omitempty"`
	ConfigurationDigest string                                 `json:"configuration_digest,omitempty"`
}

func ValidateRouteSelection(selection RouteSelection) error {
	if selection.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(selection.OrganizationID) != nil ||
		(selection.Plane != identityprofile.PlaneAdministration && selection.Plane != identityprofile.PlaneUser) ||
		selection.ProviderVersion == 0 {
		return ErrInvalidContract
	}
	switch selection.Source {
	case RouteInstalledBaseline:
		if selection.ProviderID != InstalledManagedLocalProviderID || selection.IdentityProfile != identityprofile.IdentityLocalManaged ||
			selection.Configuration != nil || selection.ConfigurationDigest != "" {
			return ErrInvalidContract
		}
	case RouteExternalCandidate:
		if !identifierPattern.MatchString(selection.ProviderID) || selection.ProviderID == InstalledManagedLocalProviderID ||
			selection.BindingVersion == 0 || selection.Configuration == nil ||
			ValidateConfiguration(*selection.Configuration) != nil || selection.Configuration.IdentityProfile != selection.IdentityProfile {
			return ErrInvalidContract
		}
		digest, err := ConfigurationDigest(*selection.Configuration)
		if err != nil || digest != selection.ConfigurationDigest {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}

func (selection RouteSelection) DefensiveCopy() RouteSelection {
	if selection.Configuration != nil {
		value := selection.Configuration.DefensiveCopy()
		selection.Configuration = &value
	}
	return selection
}

type RouteSourceStore interface {
	ResolveActiveProviderRoute(context.Context, string, identityprofile.AccessPlane) (RouteSelection, error)
}

type RouteResolver struct{ source RouteSourceStore }

func NewRouteResolver(source RouteSourceStore) (*RouteResolver, error) {
	if source == nil {
		return nil, ErrUnavailable
	}
	return &RouteResolver{source: source}, nil
}

func (resolver *RouteResolver) Resolve(ctx context.Context, organizationID string,
	plane identityprofile.AccessPlane) (RouteSelection, error) {
	if resolver == nil || webaccess.ValidateOrganizationID(organizationID) != nil ||
		(plane != identityprofile.PlaneAdministration && plane != identityprofile.PlaneUser) {
		return RouteSelection{}, ErrInvalidContract
	}
	selection, err := resolver.source.ResolveActiveProviderRoute(ctx, organizationID, plane)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			return RouteSelection{}, ErrConflict
		}
		return RouteSelection{}, ErrUnavailable
	}
	if ValidateRouteSelection(selection) != nil || selection.OrganizationID != organizationID || selection.Plane != plane {
		return RouteSelection{}, ErrUnavailable
	}
	return selection.DefensiveCopy(), nil
}
