// Package webgovernance contains browser identity-to-governance adapters.
// The first static adapter is evaluation-only and never accepts authority from
// browser requests or identity-provider role/tenant claims.
package webgovernance

import (
	"context"
	"regexp"
	"sort"

	"github.com/example/pqcscan/internal/webaccess"
)

var providerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type Mapping struct {
	ProviderID      string
	Issuer          string
	ProviderSubject string
	Principal       webaccess.GovernedPrincipal
}

type StaticEvaluationResolver struct {
	provider map[string]webaccess.GovernedPrincipal
	session  map[string]webaccess.GovernedPrincipal
}

func NewStaticEvaluationResolver(mode webaccess.DeploymentMode, mappings []Mapping) (*StaticEvaluationResolver, error) {
	if mode != webaccess.ModeEvaluation || len(mappings) < 1 || len(mappings) > 32 {
		return nil, webaccess.ErrInvalidContract
	}
	resolver := &StaticEvaluationResolver{provider: make(map[string]webaccess.GovernedPrincipal, len(mappings)), session: make(map[string]webaccess.GovernedPrincipal, len(mappings))}
	for _, mapping := range mappings {
		if !providerPattern.MatchString(mapping.ProviderID) || webaccess.ValidateGovernedPrincipal(mapping.Principal) != nil || !sort.SliceIsSorted(mapping.Principal.Roles, func(i, j int) bool { return mapping.Principal.Roles[i] < mapping.Principal.Roles[j] }) {
			return nil, webaccess.ErrInvalidContract
		}
		providerSubject, err := webaccess.NewSensitiveValue(mapping.ProviderSubject)
		if err != nil {
			return nil, webaccess.ErrInvalidContract
		}
		identity := webaccess.ExternalIdentity{ProviderID: mapping.ProviderID, Protocol: webaccess.ProtocolOIDC, Issuer: mapping.Issuer,
			Subject: providerSubject, AuthenticatedAt: canonicalFixtureTime(), Strength: webaccess.StrengthAAL1}
		if webaccess.ValidateExternalIdentity(identity) != nil {
			return nil, webaccess.ErrInvalidContract
		}
		providerKey := mapping.ProviderID + "\x00" + mapping.Issuer + "\x00" + mapping.ProviderSubject
		sessionKey := mapping.Principal.OrganizationID + "\x00" + mapping.Principal.Subject
		if _, exists := resolver.provider[providerKey]; exists {
			return nil, webaccess.ErrConflict
		}
		if existing, exists := resolver.session[sessionKey]; exists && !principalEqual(existing, mapping.Principal) {
			return nil, webaccess.ErrConflict
		}
		resolver.provider[providerKey] = copyPrincipal(mapping.Principal)
		resolver.session[sessionKey] = copyPrincipal(mapping.Principal)
	}
	return resolver, nil
}

func (resolver *StaticEvaluationResolver) Resolve(ctx context.Context, identity webaccess.ExternalIdentity) (webaccess.GovernedPrincipal, error) {
	if resolver == nil || ctx == nil || ctx.Err() != nil || webaccess.ValidateExternalIdentity(identity) != nil {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	key := identity.ProviderID + "\x00" + identity.Issuer + "\x00" + identity.Subject.Reveal()
	principal, exists := resolver.provider[key]
	if !exists {
		return webaccess.GovernedPrincipal{}, webaccess.ErrForbidden
	}
	return copyPrincipal(principal), nil
}

func (resolver *StaticEvaluationResolver) ResolveSession(ctx context.Context, organizationID, subject string) (webaccess.GovernedPrincipal, error) {
	if resolver == nil || ctx == nil || ctx.Err() != nil {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	principal, exists := resolver.session[organizationID+"\x00"+subject]
	if !exists {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return copyPrincipal(principal), nil
}

func copyPrincipal(value webaccess.GovernedPrincipal) webaccess.GovernedPrincipal {
	value.Roles = append([]webaccess.Role(nil), value.Roles...)
	return value
}

func principalEqual(left, right webaccess.GovernedPrincipal) bool {
	if left.OrganizationID != right.OrganizationID || left.Subject != right.Subject || left.RevocationVersion != right.RevocationVersion || len(left.Roles) != len(right.Roles) {
		return false
	}
	for index := range left.Roles {
		if left.Roles[index] != right.Roles[index] {
			return false
		}
	}
	return true
}
