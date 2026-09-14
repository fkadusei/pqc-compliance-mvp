package providermanagement

import (
	"context"
	"reflect"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

const ProductionBrowserSessionCustodyName = "production-browser-session-custody"

// ExternalAdministratorGrantRequest is server-authored current route and group
// authority. It is never accepted from a browser or provider response.
type ExternalAdministratorGrantRequest struct {
	SchemaVersion       string
	OrganizationID      string
	ProviderID          string
	ProviderVersion     uint64
	ConfigurationDigest string
	Plane               identityprofile.AccessPlane
	IdentityProfile     identityprofile.PrimaryIdentityProfile
	Subject             string
	GroupID             string
	RequestedAt         time.Time
}

func ValidateExternalAdministratorGrantRequest(request ExternalAdministratorGrantRequest) error {
	algorithm, _, digestErr := contentdigest.Parse(request.ConfigurationDigest)
	if request.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(request.OrganizationID) != nil ||
		!identifierPattern.MatchString(request.ProviderID) || request.ProviderID == InstalledManagedLocalProviderID ||
		request.ProviderVersion == 0 || request.Plane != identityprofile.PlaneAdministration ||
		!validSubject(request.Subject) || !boundedText(request.GroupID, 1, 512) ||
		!canonicalTime(request.RequestedAt) || digestErr != nil || algorithm != contentdigest.SHA3_384 {
		return ErrInvalidContract
	}
	if _, err := RuntimeProfileForIdentityProfile(request.IdentityProfile); err != nil {
		return ErrInvalidContract
	}
	return nil
}

type ExternalAdministratorGrantResolver interface {
	BrowserGovernanceSource
	ResolveCurrentExternalAdministrator(context.Context, ExternalAdministratorGrantRequest) (AdministratorGrant, error)
}

// ManagedBrowserSessionSource validates the installed managed-local credential
// reference. Implementations receive no password or browser cookie body.
type ManagedBrowserSessionSource interface {
	BrowserGovernanceSource
	ValidateManagedSession(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error
}

// ProductionBrowserSessionCustody routes the exact stored reference to one
// production-class validator. Missing adapters and failures never fall back.
type ProductionBrowserSessionCustody struct {
	managed  ManagedBrowserSessionSource
	external []webaccess.TokenCustody
}

func NewProductionBrowserSessionCustody(managed ManagedBrowserSessionSource,
	external []webaccess.TokenCustody) (*ProductionBrowserSessionCustody, error) {
	managedDescriptor, valid := browserGovernanceSourceDescriptor(managed)
	if !valid || managedDescriptor.Class != webaccess.ClassProduction ||
		managedDescriptor.Name == ProductionBrowserSessionCustodyName || len(external) > 32 {
		return nil, ErrUnavailable
	}
	names := map[string]struct{}{managedDescriptor.Name: {}, ProductionBrowserSessionCustodyName: {}}
	adapters := make([]webaccess.TokenCustody, len(external))
	for index, adapter := range external {
		if tokenCustodyIsNil(adapter) {
			return nil, ErrUnavailable
		}
		descriptor := adapter.Descriptor()
		if webaccess.ValidateAdapterDescriptor(descriptor) != nil || descriptor.Class != webaccess.ClassProduction ||
			descriptor.Name == InstalledManagedLocalProviderID {
			return nil, ErrUnavailable
		}
		if _, exists := names[descriptor.Name]; exists {
			return nil, ErrUnavailable
		}
		names[descriptor.Name] = struct{}{}
		adapters[index] = adapter
	}
	return &ProductionBrowserSessionCustody{managed: managed, external: adapters}, nil
}

func (*ProductionBrowserSessionCustody) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: ProductionBrowserSessionCustodyName, Class: webaccess.ClassProduction}
}

func (custody *ProductionBrowserSessionCustody) ValidateBrowserSession(ctx context.Context,
	record webaccess.SessionRecord, at time.Time) error {
	if custody == nil || ctx == nil || ctx.Err() != nil || !canonicalTime(at) ||
		webaccess.ValidateSessionRecord(record, webaccess.SessionPolicy{IdleTTL: webaccess.MaximumIdleTTL,
			AbsoluteTTL: webaccess.MaximumAbsoluteTTL}) != nil || record.State != webaccess.SessionActive ||
		at.Before(record.IssuedAt) || !at.Before(record.IdleExpiresAt) || !at.Before(record.AbsoluteExpiresAt) {
		return ErrForbidden
	}
	authority := webaccess.CustodyAuthority{OrganizationID: record.OrganizationID,
		SessionKey: record.Key, ProviderID: record.ProviderID}
	if webaccess.ValidateCustodyAuthority(authority) != nil {
		return ErrForbidden
	}
	if record.ProviderID == InstalledManagedLocalProviderID {
		if record.CustodyReference.Adapter != InstalledManagedLocalProviderID ||
			custody.managed.ValidateManagedSession(ctx, authority, record.CustodyReference) != nil || ctx.Err() != nil {
			return ErrForbidden
		}
		return nil
	}
	if record.CustodyReference.Adapter == InstalledManagedLocalProviderID {
		return ErrForbidden
	}
	adapter, err := webaccess.SelectTokenCustody(record.CustodyReference.Adapter, webaccess.ModeProduction, custody.external)
	bound, boundOK := adapter.(webaccess.BoundTokenCustody)
	if err != nil || !boundOK || bound.Scope().OrganizationID != record.OrganizationID ||
		bound.Scope().ProviderID != record.ProviderID || bound.Scope().AccessPlane != webaccess.AuthenticationPlaneAdministration ||
		adapter.Validate(ctx, authority, record.CustodyReference) != nil || ctx.Err() != nil {
		return ErrForbidden
	}
	return nil
}

func tokenCustodyIsNil(adapter webaccess.TokenCustody) bool {
	if adapter == nil {
		return true
	}
	value := reflect.ValueOf(adapter)
	return !value.IsValid() || ((value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface ||
		value.Kind() == reflect.Map || value.Kind() == reflect.Slice || value.Kind() == reflect.Func ||
		value.Kind() == reflect.Chan) && value.IsNil())
}

var _ BrowserSessionCustody = (*ProductionBrowserSessionCustody)(nil)
