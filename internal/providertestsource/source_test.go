package providertestsource

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/federatedproof"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/providertestflow"
	"github.com/example/pqcscan/internal/webaccess"
)

type federatedFixtureSource struct {
	descriptor webaccess.AdapterDescriptor
	resolution FederatedResolution
	err        error
}

func (source *federatedFixtureSource) Descriptor() webaccess.AdapterDescriptor {
	return source.descriptor
}
func (source *federatedFixtureSource) ResolveFederatedProviderTest(ctx context.Context, binding Binding) (FederatedResolution, error) {
	if source.err != nil || ctx.Err() != nil {
		return FederatedResolution{}, source.err
	}
	result := source.resolution
	if result.Authority.Binding.SchemaVersion == "" {
		result.Authority.Binding = binding
	}
	return result, nil
}

type directoryFixtureSource struct {
	descriptor webaccess.AdapterDescriptor
	resolution DirectoryResolution
}

func (source *directoryFixtureSource) Descriptor() webaccess.AdapterDescriptor {
	return source.descriptor
}
func (source *directoryFixtureSource) ResolveDirectoryProviderTest(ctx context.Context, binding Binding) (DirectoryResolution, error) {
	if ctx.Err() != nil {
		return DirectoryResolution{}, ctx.Err()
	}
	result := source.resolution
	if result.Authority.Binding.SchemaVersion == "" {
		result.Authority.Binding = binding
	}
	return result, nil
}

type federatedAuthenticator struct {
	descriptor webaccess.IdentityProviderDescriptor
	clientID   string
}

func (auth *federatedAuthenticator) Descriptor() webaccess.IdentityProviderDescriptor {
	return auth.descriptor
}
func (auth *federatedAuthenticator) ProofClientID() string { return auth.clientID }
func (auth *federatedAuthenticator) Begin(context.Context, webaccess.AuthenticationIntent) (webaccess.AuthorizationPlan, error) {
	return webaccess.AuthorizationPlan{}, webaccess.ErrUnavailable
}
func (auth *federatedAuthenticator) CompleteProof(context.Context, webaccess.AuthenticationIntent, webaccess.AuthenticationCallback, string) (federatedproof.Assertion, error) {
	return federatedproof.Assertion{}, webaccess.ErrUnavailable
}

type directoryAuthenticator struct{ configuration directory.Configuration }

func (auth *directoryAuthenticator) Configuration() directory.Configuration {
	return auth.configuration
}
func (*directoryAuthenticator) Authenticate(context.Context, directory.Request) (directory.Result, error) {
	return directory.Result{}, directory.ErrUnavailable
}

func TestProductionResolverBindsExactFederatedAuthority(t *testing.T) {
	now := time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)
	for _, profile := range []identityprofile.PrimaryIdentityProfile{identityprofile.IdentityOIDC, identityprofile.IdentitySAMLBrokered} {
		t.Run(string(profile), func(t *testing.T) {
			candidate := federatedCandidate(t, profile, now)
			protocol := webaccess.ProtocolOIDC
			if profile == identityprofile.IdentitySAMLBrokered {
				protocol = webaccess.ProtocolSAMLBrokered
			}
			authenticator := &federatedAuthenticator{descriptor: webaccess.IdentityProviderDescriptor{
				Name: candidate.ProviderID, Class: webaccess.ClassProduction, Protocol: protocol,
				Issuer: candidate.Configuration.AuthorityURL, AuthorizationOrigin: "https://identity.example.test"},
				clientID: candidate.Configuration.RelyingPartyID}
			source := &federatedFixtureSource{descriptor: webaccess.AdapterDescriptor{Name: "production-" + string(profile), Class: webaccess.ClassProduction},
				resolution: FederatedResolution{Authority: ResolutionAuthority{ObservedAt: now, ExpiresAt: now.Add(30 * time.Second)}, Authenticator: authenticator}}
			sources := Sources{}
			if profile == identityprofile.IdentityOIDC {
				sources.OIDC = source
			} else {
				sources.SAMLBrokered = source
			}
			resolver, err := New(sources, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			resolved, err := resolver.ResolveTestAuthenticator(t.Context(), candidate)
			if err != nil || resolved != authenticator || resolver.Descriptor().Class != webaccess.ClassProduction {
				t.Fatalf("resolved=%T error=%v", resolved, err)
			}
			request := providermanagement.TestRequest{SchemaVersion: providermanagement.SchemaVersion,
				RequestID: "direct-test", TestID: "direct-test", ProviderID: candidate.ProviderID, ExpectedProviderVersion: candidate.Version}
			if _, err := resolver.TestProvider(t.Context(), candidate, request); !errors.Is(err, providermanagement.ErrUnavailable) {
				t.Fatal("direct provider test bypass was accepted")
			}
		})
	}
}

func TestProductionResolverRejectsSubstitutionAndMutableSourceIdentity(t *testing.T) {
	now := time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)
	candidate := federatedCandidate(t, identityprofile.IdentityOIDC, now)
	authenticator := &federatedAuthenticator{descriptor: webaccess.IdentityProviderDescriptor{Name: candidate.ProviderID,
		Class: webaccess.ClassProduction, Protocol: webaccess.ProtocolOIDC, Issuer: candidate.Configuration.AuthorityURL,
		AuthorizationOrigin: "https://identity.example.test"}, clientID: candidate.Configuration.RelyingPartyID}
	source := &federatedFixtureSource{descriptor: webaccess.AdapterDescriptor{Name: "production-oidc-source", Class: webaccess.ClassProduction},
		resolution: FederatedResolution{Authority: ResolutionAuthority{ObservedAt: now, ExpiresAt: now.Add(30 * time.Second)}, Authenticator: authenticator}}
	resolver, err := New(Sources{OIDC: source}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	binding, _ := bindingFromCandidate(candidate, now)
	substituted := binding
	substituted.CallbackURL = "https://attacker.example.test/callback"
	source.resolution.Authority.Binding = substituted
	if _, err := resolver.ResolveTestAuthenticator(t.Context(), candidate); err == nil {
		t.Fatal("callback substitution was accepted")
	}
	source.resolution.Authority.Binding = Binding{}
	source.descriptor.Name = "changed-source"
	if _, err := resolver.ResolveTestAuthenticator(t.Context(), candidate); err == nil {
		t.Fatal("changed source identity was accepted")
	}
}

func TestProductionResolverRejectsExpiredCancelledAndTypedNilResolution(t *testing.T) {
	now := time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)
	candidate := federatedCandidate(t, identityprofile.IdentityOIDC, now)
	source := &federatedFixtureSource{descriptor: webaccess.AdapterDescriptor{Name: "production-oidc-source", Class: webaccess.ClassProduction}}
	resolver, err := New(Sources{OIDC: source}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	var typedNil *federatedAuthenticator
	source.resolution = FederatedResolution{Authority: ResolutionAuthority{ObservedAt: now, ExpiresAt: now.Add(30 * time.Second)}, Authenticator: typedNil}
	if _, err := resolver.ResolveTestAuthenticator(t.Context(), candidate); err == nil {
		t.Fatal("typed nil authenticator was accepted")
	}
	source.resolution.Authority.ExpiresAt = now
	source.resolution.Authenticator = &federatedAuthenticator{}
	if _, err := resolver.ResolveTestAuthenticator(t.Context(), candidate); err == nil {
		t.Fatal("expired resolution was accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := resolver.ResolveTestAuthenticator(ctx, candidate); err == nil {
		t.Fatal("cancelled resolution was accepted")
	}
}

func TestProductionResolverBindsExactDirectoryAuthority(t *testing.T) {
	now := time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)
	candidate := ldapCandidate(t, now)
	configuration, err := providermanagement.DirectoryProviderConfiguration(candidate)
	if err != nil {
		t.Fatal(err)
	}
	authenticator := &directoryAuthenticator{configuration: configuration}
	source := &directoryFixtureSource{descriptor: webaccess.AdapterDescriptor{Name: "production-ldap-source", Class: webaccess.ClassProduction},
		resolution: DirectoryResolution{Authority: ResolutionAuthority{ObservedAt: now, ExpiresAt: now.Add(30 * time.Second)}, Authenticator: authenticator}}
	resolver, err := New(Sources{LDAP: source}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := resolver.ResolveDirectoryTestAuthenticator(t.Context(), candidate)
	if err != nil || resolved != authenticator {
		t.Fatalf("resolved=%T error=%v", resolved, err)
	}
	authenticator.configuration.ProviderID = "substituted-provider"
	if _, err := resolver.ResolveDirectoryTestAuthenticator(t.Context(), candidate); err == nil {
		t.Fatal("directory configuration substitution was accepted")
	}
}

func TestProductionResolverRejectsEvaluationDuplicateAndTypedNilSources(t *testing.T) {
	now := time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)
	production := &federatedFixtureSource{descriptor: webaccess.AdapterDescriptor{Name: "production-source", Class: webaccess.ClassProduction}}
	evaluation := &federatedFixtureSource{descriptor: webaccess.AdapterDescriptor{Name: "evaluation-source", Class: webaccess.ClassEvaluation}}
	if _, err := New(Sources{OIDC: evaluation}, func() time.Time { return now }); err == nil {
		t.Fatal("evaluation source entered production resolver")
	}
	if _, err := New(Sources{OIDC: production, SAMLBrokered: production}, func() time.Time { return now }); err == nil {
		t.Fatal("duplicate source identity entered production resolver")
	}
	var typedNil *federatedFixtureSource
	if _, err := New(Sources{OIDC: typedNil}, func() time.Time { return now }); err == nil {
		t.Fatal("typed nil source entered production resolver")
	}
}

func TestBindingIsSecretFreeAndStrict(t *testing.T) {
	now := time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)
	candidate := federatedCandidate(t, identityprofile.IdentityOIDC, now)
	binding, err := bindingFromCandidate(candidate, now)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(binding)
	for _, forbidden := range []string{"client_secret", "password", "access_token", "private_key", "secret-canary"} {
		if strings.Contains(strings.ToLower(string(body)), forbidden) {
			t.Fatalf("binding exposed forbidden field %q", forbidden)
		}
	}
	bad := binding
	bad.ConfigurationDigest = "sha256:" + strings.Repeat("a", 64)
	if ValidateBinding(bad) == nil {
		t.Fatal("non-SHA3 binding was accepted")
	}
}

func federatedCandidate(t *testing.T, profile identityprofile.PrimaryIdentityProfile, now time.Time) providermanagement.Candidate {
	t.Helper()
	providerID := "enterprise-oidc"
	if profile == identityprofile.IdentitySAMLBrokered {
		providerID = "enterprise-saml-broker"
	}
	candidate := providermanagement.Candidate{SchemaVersion: providermanagement.SchemaVersion,
		OrganizationID: "org-001", ProviderID: providerID, DisplayName: "Enterprise identity",
		Plane: identityprofile.PlaneAdministration, State: providermanagement.StateDraft, Version: 1,
		CreatedAt: now, UpdatedAt: now,
		Configuration: providermanagement.Configuration{IdentityProfile: profile, MFA: identityprofile.MFANone,
			Assurance: identityprofile.AssuranceBaseline, AuthorityURL: "https://identity.example.test/tenant",
			RelyingPartyID: "pqcscan-client", CallbackURL: "https://admin.example.test/provider-test/callback",
			MetadataURL: "https://identity.example.test/tenant/.well-known/openid-configuration", GroupClaim: "groups",
			ExternalGroupID: "immutable-group", RequiredACR: "baseline", RequiredAMR: []string{"pwd"},
			MaximumAuthAgeSecs: 300, PublicTrustReference: "trust:enterprise-idp:v1"}}
	candidate.ConfigurationDigest, _ = providermanagement.ConfigurationDigest(candidate.Configuration)
	if providermanagement.ValidateCandidate(candidate) != nil {
		t.Fatal("invalid federated fixture")
	}
	return candidate
}

func ldapCandidate(t *testing.T, now time.Time) providermanagement.Candidate {
	t.Helper()
	candidate := providermanagement.Candidate{SchemaVersion: providermanagement.SchemaVersion,
		OrganizationID: "org-001", ProviderID: "enterprise-ldap", DisplayName: "Enterprise LDAP",
		Plane: identityprofile.PlaneAdministration, State: providermanagement.StateDraft, Version: 1,
		CreatedAt: now, UpdatedAt: now,
		Configuration: providermanagement.Configuration{IdentityProfile: identityprofile.IdentityLDAP,
			MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline,
			ExternalGroupID: "123e4567-e89b-12d3-a456-426614174000", PublicTrustReference: "trust:enterprise-ldap:v1",
			CredentialReference: "custody:enterprise-ldap:v1", Directory: &providermanagement.DirectoryConfiguration{
				SchemaVersion: directory.SchemaVersion, Endpoint: "ldaps://directory.example.test:636",
				Transport: directory.TransportLDAPS, TLSProfile: directory.TLSProfileVersion,
				ServerName: "directory.example.test", BaseDN: "dc=example,dc=test", LoginAttribute: "uid",
				UserObjectClass: "person", StableIDAttribute: "entryUUID", StableIDKind: directory.StableEntryUUID,
				GroupStrategy: directory.GroupsLDAPEntryUUID, MaximumGroups: 32, OperationTimeoutSeconds: 10}}}
	candidate.ConfigurationDigest, _ = providermanagement.ConfigurationDigest(candidate.Configuration)
	if providermanagement.ValidateCandidate(candidate) != nil {
		t.Fatal("invalid LDAP fixture")
	}
	return candidate
}

var _ providertestflow.Authenticator = (*federatedAuthenticator)(nil)
