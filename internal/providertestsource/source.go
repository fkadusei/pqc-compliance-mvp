// Package providertestsource binds production provider-test ceremonies to
// deployment-owned trust, client, callback and credential-custody resolution.
// It accepts only secret-free governed candidate metadata and returns only an
// exact production authenticator; browser claims never cross this boundary.
package providertestsource

import (
	"context"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/directorytestflow"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/providertestflow"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	SchemaVersion              = "1.0.0"
	ProductionResolverName     = "production-provider-test-resolver-v1"
	MaximumResolutionDuration  = 5 * time.Second
	MaximumResolutionFreshness = 30 * time.Second
)

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	trustPattern      = regexp.MustCompile(`^trust:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:v[1-9][0-9]{0,9}$`)
	custodyPattern    = regexp.MustCompile(`^custody:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:v[1-9][0-9]{0,9}$`)
)

type ClientMode string

const (
	ClientPublicPKCE       ClientMode = "PUBLIC_PKCE"
	ClientCustodyReference ClientMode = "CUSTODY_REFERENCE"
)

// Binding is constructed only from the current forced-RLS candidate. It
// contains public configuration and opaque references, never secret bodies.
type Binding struct {
	SchemaVersion        string
	OrganizationID       string
	ProviderID           string
	ProviderVersion      uint64
	ConfigurationDigest  string
	Plane                identityprofile.AccessPlane
	IdentityProfile      identityprofile.PrimaryIdentityProfile
	AuthorityURL         string
	RelyingPartyID       string
	CallbackURL          string
	PublicTrustReference string
	CredentialReference  string
	ClientMode           ClientMode
	RequestedAt          time.Time
}

func bindingFromCandidate(candidate providermanagement.Candidate, at time.Time) (Binding, error) {
	if providermanagement.ValidateCandidate(candidate) != nil || !canonicalTime(at) {
		return Binding{}, providermanagement.ErrInvalidContract
	}
	mode := ClientPublicPKCE
	if candidate.Configuration.CredentialReference != "" {
		mode = ClientCustodyReference
	}
	binding := Binding{SchemaVersion: SchemaVersion, OrganizationID: candidate.OrganizationID,
		ProviderID: candidate.ProviderID, ProviderVersion: candidate.Version,
		ConfigurationDigest: candidate.ConfigurationDigest, Plane: candidate.Plane,
		IdentityProfile:      candidate.Configuration.IdentityProfile,
		AuthorityURL:         candidate.Configuration.AuthorityURL,
		RelyingPartyID:       candidate.Configuration.RelyingPartyID,
		CallbackURL:          candidate.Configuration.CallbackURL,
		PublicTrustReference: candidate.Configuration.PublicTrustReference,
		CredentialReference:  candidate.Configuration.CredentialReference,
		ClientMode:           mode, RequestedAt: at}
	if ValidateBinding(binding) != nil {
		return Binding{}, providermanagement.ErrInvalidContract
	}
	return binding, nil
}

func ValidateBinding(binding Binding) error {
	algorithm, _, digestErr := contentdigest.Parse(binding.ConfigurationDigest)
	if binding.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(binding.OrganizationID) != nil ||
		!identifierPattern.MatchString(binding.ProviderID) || binding.ProviderVersion == 0 || digestErr != nil || algorithm != contentdigest.SHA3_384 ||
		(binding.Plane != identityprofile.PlaneAdministration && binding.Plane != identityprofile.PlaneUser) ||
		(binding.IdentityProfile != identityprofile.IdentityOIDC && binding.IdentityProfile != identityprofile.IdentitySAMLBrokered && binding.IdentityProfile != identityprofile.IdentityLDAP) ||
		!trustPattern.MatchString(binding.PublicTrustReference) || !canonicalTime(binding.RequestedAt) {
		return providermanagement.ErrInvalidContract
	}
	if binding.IdentityProfile == identityprofile.IdentityLDAP {
		if binding.AuthorityURL != "" || binding.RelyingPartyID != "" || binding.CallbackURL != "" ||
			binding.ClientMode != ClientCustodyReference || !custodyPattern.MatchString(binding.CredentialReference) {
			return providermanagement.ErrInvalidContract
		}
		return nil
	}
	if !validHTTPS(binding.AuthorityURL) || len(binding.RelyingPartyID) < 1 || len(binding.RelyingPartyID) > 256 ||
		strings.TrimSpace(binding.RelyingPartyID) != binding.RelyingPartyID || !validHTTPS(binding.CallbackURL) {
		return providermanagement.ErrInvalidContract
	}
	if (binding.ClientMode == ClientPublicPKCE && binding.CredentialReference != "") ||
		(binding.ClientMode == ClientCustodyReference && !custodyPattern.MatchString(binding.CredentialReference)) ||
		(binding.ClientMode != ClientPublicPKCE && binding.ClientMode != ClientCustodyReference) {
		return providermanagement.ErrInvalidContract
	}
	return nil
}

type ResolutionAuthority struct {
	Binding    Binding
	ObservedAt time.Time
	ExpiresAt  time.Time
}

func validateResolutionAuthority(authority ResolutionAuthority, expected Binding, at time.Time) error {
	if ValidateBinding(authority.Binding) != nil || !reflect.DeepEqual(authority.Binding, expected) ||
		!canonicalTime(authority.ObservedAt) || !canonicalTime(authority.ExpiresAt) ||
		authority.ObservedAt.After(at) || !authority.ExpiresAt.After(at) ||
		authority.ExpiresAt.Sub(authority.ObservedAt) > MaximumResolutionFreshness {
		return providermanagement.ErrForbidden
	}
	return nil
}

type FederatedResolution struct {
	Authority     ResolutionAuthority
	Authenticator providertestflow.Authenticator
}

type DirectoryResolution struct {
	Authority     ResolutionAuthority
	Authenticator directorytestflow.Authenticator
}

type FederatedSource interface {
	Descriptor() webaccess.AdapterDescriptor
	ResolveFederatedProviderTest(context.Context, Binding) (FederatedResolution, error)
}

type DirectorySource interface {
	Descriptor() webaccess.AdapterDescriptor
	ResolveDirectoryProviderTest(context.Context, Binding) (DirectoryResolution, error)
}

type Sources struct {
	OIDC         FederatedSource
	SAMLBrokered FederatedSource
	LDAP         DirectorySource
}

// Resolver is both the admitted production provider-test source and the exact
// ceremony resolver. Direct non-browser TestProvider calls are closed because
// interactive authentication must pass through the durable claim workflow.
type Resolver struct {
	sources     Sources
	descriptors map[identityprofile.PrimaryIdentityProfile]webaccess.AdapterDescriptor
	now         func() time.Time
}

func New(sources Sources, now func() time.Time) (*Resolver, error) {
	if now == nil {
		return nil, providermanagement.ErrInvalidContract
	}
	names := map[string]struct{}{ProductionResolverName: {}}
	descriptors := make(map[identityprofile.PrimaryIdentityProfile]webaccess.AdapterDescriptor, 3)
	count := 0
	for _, item := range []struct {
		profile identityprofile.PrimaryIdentityProfile
		source  interface {
			Descriptor() webaccess.AdapterDescriptor
		}
	}{{identityprofile.IdentityOIDC, sources.OIDC}, {identityprofile.IdentitySAMLBrokered, sources.SAMLBrokered}, {identityprofile.IdentityLDAP, sources.LDAP}} {
		source := item.source
		if sourceIsNil(source) {
			continue
		}
		descriptor := source.Descriptor()
		if webaccess.ValidateAdapterDescriptor(descriptor) != nil || descriptor.Class != webaccess.ClassProduction {
			return nil, providermanagement.ErrUnavailable
		}
		if _, exists := names[descriptor.Name]; exists {
			return nil, providermanagement.ErrUnavailable
		}
		names[descriptor.Name] = struct{}{}
		descriptors[item.profile] = descriptor
		count++
	}
	if count == 0 {
		return nil, providermanagement.ErrUnavailable
	}
	return &Resolver{sources: sources, descriptors: descriptors, now: now}, nil
}

func (*Resolver) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: ProductionResolverName, Class: webaccess.ClassProduction}
}

func (resolver *Resolver) ProviderTestDescriptor() webaccess.AdapterDescriptor {
	if resolver == nil {
		return webaccess.AdapterDescriptor{}
	}
	return resolver.Descriptor()
}

func (*Resolver) TestProvider(context.Context, providermanagement.Candidate, providermanagement.TestRequest) (providermanagement.TestProof, error) {
	return providermanagement.TestProof{}, providermanagement.ErrUnavailable
}

func (resolver *Resolver) ResolveTestAuthenticator(ctx context.Context, candidate providermanagement.Candidate) (providertestflow.Authenticator, error) {
	if resolver == nil || ctx == nil || ctx.Err() != nil {
		return nil, providermanagement.ErrUnavailable
	}
	at := resolver.now().UTC().Truncate(time.Second)
	binding, err := bindingFromCandidate(candidate, at)
	if err != nil || binding.IdentityProfile == identityprofile.IdentityLDAP {
		return nil, providermanagement.ErrForbidden
	}
	source := resolver.sources.OIDC
	wantProtocol := webaccess.ProtocolOIDC
	if binding.IdentityProfile == identityprofile.IdentitySAMLBrokered {
		source = resolver.sources.SAMLBrokered
		wantProtocol = webaccess.ProtocolSAMLBrokered
	}
	if sourceIsNil(source) {
		return nil, providermanagement.ErrUnavailable
	}
	if source.Descriptor() != resolver.descriptors[binding.IdentityProfile] {
		return nil, providermanagement.ErrUnavailable
	}
	operation, cancel := context.WithTimeout(ctx, MaximumResolutionDuration)
	defer cancel()
	resolution, err := source.ResolveFederatedProviderTest(operation, binding)
	if err != nil || operation.Err() != nil || sourceIsNil(resolution.Authenticator) ||
		validateResolutionAuthority(resolution.Authority, binding, at) != nil {
		return nil, providermanagement.ErrUnavailable
	}
	descriptor := resolution.Authenticator.Descriptor()
	if webaccess.ValidateIdentityProviderDescriptor(descriptor) != nil || descriptor.Class != webaccess.ClassProduction ||
		descriptor.Name != binding.ProviderID || descriptor.Protocol != wantProtocol || descriptor.Issuer != binding.AuthorityURL ||
		resolution.Authenticator.ProofClientID() != binding.RelyingPartyID {
		return nil, providermanagement.ErrUnavailable
	}
	return resolution.Authenticator, nil
}

func (resolver *Resolver) ResolveDirectoryTestAuthenticator(ctx context.Context, candidate providermanagement.Candidate) (directorytestflow.Authenticator, error) {
	if resolver == nil || ctx == nil || ctx.Err() != nil {
		return nil, providermanagement.ErrUnavailable
	}
	at := resolver.now().UTC().Truncate(time.Second)
	binding, err := bindingFromCandidate(candidate, at)
	if err != nil || binding.IdentityProfile != identityprofile.IdentityLDAP || sourceIsNil(resolver.sources.LDAP) {
		return nil, providermanagement.ErrForbidden
	}
	if resolver.sources.LDAP.Descriptor() != resolver.descriptors[identityprofile.IdentityLDAP] {
		return nil, providermanagement.ErrUnavailable
	}
	operation, cancel := context.WithTimeout(ctx, MaximumResolutionDuration)
	defer cancel()
	resolution, err := resolver.sources.LDAP.ResolveDirectoryProviderTest(operation, binding)
	if err != nil || operation.Err() != nil || sourceIsNil(resolution.Authenticator) ||
		validateResolutionAuthority(resolution.Authority, binding, at) != nil {
		return nil, providermanagement.ErrUnavailable
	}
	want, err := providermanagement.DirectoryProviderConfiguration(candidate)
	if err != nil || !reflect.DeepEqual(resolution.Authenticator.Configuration(), want) {
		return nil, providermanagement.ErrUnavailable
	}
	return resolution.Authenticator, nil
}

func sourceIsNil(source any) bool {
	if source == nil {
		return true
	}
	value := reflect.ValueOf(source)
	return !value.IsValid() || ((value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface ||
		value.Kind() == reflect.Map || value.Kind() == reflect.Slice || value.Kind() == reflect.Func ||
		value.Kind() == reflect.Chan) && value.IsNil())
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond()%1000 == 0
}

func validHTTPS(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Fragment == ""
}

var _ providertestflow.Resolver = (*Resolver)(nil)
var _ directorytestflow.Resolver = (*Resolver)(nil)
var _ providermanagement.BrowserProviderTestSource = (*Resolver)(nil)
