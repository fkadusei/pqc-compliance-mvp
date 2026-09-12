package providermanagement

import (
	"context"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	RuntimeCapabilitySchemaVersion = "1.1.0"
	RuntimeStatusSchemaVersion     = "1.0.0"
	OIDCRuntimeProfile             = "oidc-login-session-v1"
	SAMLRuntimeProfile             = "saml-brokered-login-session-v1"
	DirectoryRuntimeProfile        = "directory-login-session-v1"
	MaximumRuntimeCapabilityAge    = 5 * time.Minute
	MaximumRuntimeResolution       = 5 * time.Second
)

type RuntimeAvailability string

const (
	RuntimeAvailable   RuntimeAvailability = "AVAILABLE"
	RuntimeUnavailable RuntimeAvailability = "UNAVAILABLE"
)

// RuntimeCapabilityStatus is a minimized, informational projection for the
// private administrator plane. It deliberately excludes source identity,
// configuration digests, errors, endpoints and credentials. Enablement and
// rollback must independently resolve a fresh RuntimeCapability.
type RuntimeCapabilityStatus struct {
	SchemaVersion   string                                 `json:"schema_version"`
	OrganizationID  string                                 `json:"organization_id"`
	ProviderID      string                                 `json:"provider_id"`
	ProviderVersion uint64                                 `json:"provider_version"`
	Plane           identityprofile.AccessPlane            `json:"access_plane"`
	IdentityProfile identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
	RuntimeProfile  string                                 `json:"runtime_profile"`
	Availability    RuntimeAvailability                    `json:"availability"`
	CheckedAt       time.Time                              `json:"checked_at"`
	ObservedAt      *time.Time                             `json:"observed_at,omitempty"`
	ValidUntil      *time.Time                             `json:"valid_until,omitempty"`
}

type RuntimeCapability struct {
	SchemaVersion       string
	SourceID            string
	OrganizationID      string
	ProviderID          string
	ProviderVersion     uint64
	ConfigurationDigest string
	Plane               identityprofile.AccessPlane
	IdentityProfile     identityprofile.PrimaryIdentityProfile
	RuntimeProfile      string
	ObservedAt          time.Time
	ExpiresAt           time.Time
}

func ValidateRuntimeCapability(capability RuntimeCapability) error {
	expectedRuntime, profileErr := RuntimeProfileForIdentityProfile(capability.IdentityProfile)
	if capability.SchemaVersion != RuntimeCapabilitySchemaVersion || !identifierPattern.MatchString(capability.SourceID) ||
		webaccess.ValidateOrganizationID(capability.OrganizationID) != nil || !identifierPattern.MatchString(capability.ProviderID) ||
		capability.ProviderVersion == 0 || profileErr != nil ||
		(capability.Plane != identityprofile.PlaneAdministration && capability.Plane != identityprofile.PlaneUser) ||
		capability.RuntimeProfile != expectedRuntime || !canonicalTime(capability.ObservedAt) || !canonicalTime(capability.ExpiresAt) ||
		!capability.ExpiresAt.After(capability.ObservedAt) || capability.ExpiresAt.Sub(capability.ObservedAt) > MaximumRuntimeCapabilityAge {
		return ErrInvalidContract
	}
	algorithm, _, err := contentdigest.Parse(capability.ConfigurationDigest)
	if err != nil || algorithm != contentdigest.SHA3_384 {
		return ErrInvalidContract
	}
	return nil
}

func RuntimeProfileForIdentityProfile(profile identityprofile.PrimaryIdentityProfile) (string, error) {
	switch profile {
	case identityprofile.IdentityOIDC:
		return OIDCRuntimeProfile, nil
	case identityprofile.IdentitySAMLBrokered:
		return SAMLRuntimeProfile, nil
	case identityprofile.IdentityLDAP:
		return DirectoryRuntimeProfile, nil
	default:
		return "", ErrInvalidContract
	}
}

func ValidateRuntimeCapabilityForCandidate(capability RuntimeCapability, candidate Candidate, at time.Time) error {
	if ValidateRuntimeCapability(capability) != nil || ValidateCandidate(candidate) != nil || !canonicalTime(at) ||
		capability.OrganizationID != candidate.OrganizationID || capability.ProviderID != candidate.ProviderID ||
		capability.ProviderVersion != candidate.Version || capability.ConfigurationDigest != candidate.ConfigurationDigest ||
		capability.Plane != candidate.Plane || capability.IdentityProfile != candidate.Configuration.IdentityProfile ||
		at.Before(capability.ObservedAt) || !at.Before(capability.ExpiresAt) {
		return ErrInvalidContract
	}
	return nil
}

// RuntimeCapabilitySource is deployment authority, never browser or tenant
// input. It attests that the exact candidate's login/session runtime is
// installed for cutover. Missing or uncertain capability must deny activation.
type RuntimeCapabilitySource interface {
	ResolveProviderRuntime(context.Context, Candidate, time.Time) (RuntimeCapability, error)
}

func ResolveRuntimeCapability(ctx context.Context, source RuntimeCapabilitySource, candidate Candidate,
	at time.Time) (RuntimeCapability, error) {
	if ctx == nil || ctx.Err() != nil || source == nil || ValidateCandidate(candidate) != nil || !canonicalTime(at) {
		return RuntimeCapability{}, ErrUnavailable
	}
	operation, cancel := context.WithTimeout(ctx, MaximumRuntimeResolution)
	defer cancel()
	capability, err := source.ResolveProviderRuntime(operation, candidate.DefensiveCopy(), at)
	if err != nil || operation.Err() != nil || ValidateRuntimeCapabilityForCandidate(capability, candidate, at) != nil {
		return RuntimeCapability{}, ErrUnavailable
	}
	return capability, nil
}

func ReadRuntimeCapabilityStatus(ctx context.Context, source RuntimeCapabilitySource, candidate Candidate,
	at time.Time) (RuntimeCapabilityStatus, error) {
	runtimeProfile, err := RuntimeProfileForIdentityProfile(candidate.Configuration.IdentityProfile)
	if ctx == nil || ctx.Err() != nil || ValidateCandidate(candidate) != nil || !canonicalTime(at) || err != nil {
		return RuntimeCapabilityStatus{}, ErrUnavailable
	}
	status := RuntimeCapabilityStatus{SchemaVersion: RuntimeStatusSchemaVersion,
		OrganizationID: candidate.OrganizationID, ProviderID: candidate.ProviderID, ProviderVersion: candidate.Version,
		Plane: candidate.Plane, IdentityProfile: candidate.Configuration.IdentityProfile, RuntimeProfile: runtimeProfile,
		Availability: RuntimeUnavailable, CheckedAt: at}
	if source == nil {
		return status, nil
	}
	capability, err := ResolveRuntimeCapability(ctx, source, candidate, at)
	if ctx.Err() != nil {
		return RuntimeCapabilityStatus{}, ErrUnavailable
	}
	if err != nil {
		return status, nil
	}
	observedAt, validUntil := capability.ObservedAt, capability.ExpiresAt
	status.Availability, status.ObservedAt, status.ValidUntil = RuntimeAvailable, &observedAt, &validUntil
	return status, nil
}

func ValidateRuntimeCapabilityStatusForCandidate(status RuntimeCapabilityStatus, candidate Candidate,
	at time.Time) error {
	expectedRuntime, err := RuntimeProfileForIdentityProfile(candidate.Configuration.IdentityProfile)
	if err != nil || ValidateCandidate(candidate) != nil || !canonicalTime(at) ||
		status.SchemaVersion != RuntimeStatusSchemaVersion || status.OrganizationID != candidate.OrganizationID ||
		status.ProviderID != candidate.ProviderID || status.ProviderVersion != candidate.Version ||
		status.Plane != candidate.Plane || status.IdentityProfile != candidate.Configuration.IdentityProfile ||
		status.RuntimeProfile != expectedRuntime || status.CheckedAt != at {
		return ErrInvalidContract
	}
	switch status.Availability {
	case RuntimeUnavailable:
		if status.ObservedAt != nil || status.ValidUntil != nil {
			return ErrInvalidContract
		}
	case RuntimeAvailable:
		if status.ObservedAt == nil || status.ValidUntil == nil || !canonicalTime(*status.ObservedAt) ||
			!canonicalTime(*status.ValidUntil) || at.Before(*status.ObservedAt) || !at.Before(*status.ValidUntil) ||
			status.ValidUntil.Sub(*status.ObservedAt) > MaximumRuntimeCapabilityAge {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}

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
