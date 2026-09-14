package webaccess

import (
	"context"
	"sort"
	"strings"
	"time"
)

// SessionTokenCustodyScope binds one production token-custody instance to an
// exact browser identity plane. It is deployment authority, never request or
// provider input.
type SessionTokenCustodyScope struct {
	SchemaVersion  string
	OrganizationID string
	AccessPlane    AuthenticationAccessPlane
	BrowserOrigin  string
	ProviderID     string
}

func ValidateSessionTokenCustodyScope(scope SessionTokenCustodyScope) error {
	if scope.SchemaVersion != SchemaVersion || ValidateOrganizationID(scope.OrganizationID) != nil ||
		(scope.AccessPlane != AuthenticationPlaneUser && scope.AccessPlane != AuthenticationPlaneAdministration) ||
		!validHTTPSOrigin(scope.BrowserOrigin) || !tokenPattern.MatchString(scope.ProviderID) {
		return ErrInvalidContract
	}
	return nil
}

type SessionTokenMaterialReference struct {
	Adapter string
	Value   string
	Version uint64
}

// SessionTokenMaterialAuthority binds confidential tokens to deployment,
// session, provider, safe token profile and expiry metadata. It contains no
// token body.
type SessionTokenMaterialAuthority struct {
	Scope          SessionTokenCustodyScope
	Session        CustodyAuthority
	TokenType      string
	Scopes         []string
	TokenExpiresAt time.Time
}

func NewSessionTokenMaterialAuthority(scope SessionTokenCustodyScope, authority CustodyAuthority,
	bundle TokenBundle) (SessionTokenMaterialAuthority, error) {
	if ValidateSessionTokenCustodyScope(scope) != nil || ValidateCustodyAuthority(authority) != nil ||
		ValidateTokenBundle(bundle) != nil || scope.OrganizationID != authority.OrganizationID ||
		scope.ProviderID != authority.ProviderID {
		return SessionTokenMaterialAuthority{}, ErrInvalidContract
	}
	scopes := append([]string(nil), bundle.Scopes...)
	sort.Strings(scopes)
	materialAuthority := SessionTokenMaterialAuthority{Scope: scope, Session: authority,
		TokenType: bundle.TokenType, Scopes: scopes, TokenExpiresAt: bundle.ExpiresAt}
	if ValidateSessionTokenMaterialAuthority(materialAuthority) != nil {
		return SessionTokenMaterialAuthority{}, ErrInvalidContract
	}
	return materialAuthority, nil
}

func ValidateSessionTokenMaterialAuthority(authority SessionTokenMaterialAuthority) error {
	if ValidateSessionTokenCustodyScope(authority.Scope) != nil || ValidateCustodyAuthority(authority.Session) != nil ||
		authority.Scope.OrganizationID != authority.Session.OrganizationID || authority.Scope.ProviderID != authority.Session.ProviderID ||
		(authority.TokenType != "Bearer" && authority.TokenType != "DPoP") || !canonicalTime(authority.TokenExpiresAt) ||
		len(authority.Scopes) > 128 || !sort.StringsAreSorted(authority.Scopes) {
		return ErrInvalidContract
	}
	for index, value := range authority.Scopes {
		if !tokenPattern.MatchString(value) || (index != 0 && authority.Scopes[index-1] == value) {
			return ErrInvalidContract
		}
	}
	return nil
}

func (authority SessionTokenMaterialAuthority) DefensiveCopy() SessionTokenMaterialAuthority {
	copyAuthority := authority
	copyAuthority.Scopes = append([]string(nil), authority.Scopes...)
	return copyAuthority
}

func ValidateTokenBundleForMaterialAuthority(bundle TokenBundle, authority SessionTokenMaterialAuthority) error {
	if ValidateTokenBundle(bundle) != nil || ValidateSessionTokenMaterialAuthority(authority) != nil ||
		bundle.TokenType != authority.TokenType || !bundle.ExpiresAt.Equal(authority.TokenExpiresAt) {
		return ErrUnauthenticated
	}
	scopes := append([]string(nil), bundle.Scopes...)
	sort.Strings(scopes)
	if strings.Join(scopes, "\x00") != strings.Join(authority.Scopes, "\x00") {
		return ErrUnauthenticated
	}
	return nil
}

func ValidateSessionTokenMaterialReference(reference SessionTokenMaterialReference) error {
	if !tokenPattern.MatchString(reference.Adapter) || !referencePattern.MatchString(reference.Value) || reference.Version == 0 {
		return ErrInvalidContract
	}
	return nil
}

// SessionTokenMaterialCustody is the external confidential-material boundary.
// TokenBundle formatting is redacted; implementations alone may reveal token
// values for exact protected serialization.
type SessionTokenMaterialCustody interface {
	Descriptor() AdapterDescriptor
	Put(context.Context, SessionTokenMaterialAuthority, SessionTokenMaterialReference, TokenBundle) error
	Validate(context.Context, SessionTokenMaterialAuthority, SessionTokenMaterialReference, time.Time) error
	Load(context.Context, SessionTokenMaterialAuthority, SessionTokenMaterialReference, time.Time) (TokenBundle, error)
	Delete(context.Context, SessionTokenMaterialAuthority, SessionTokenMaterialReference) error
}

func ValidateSessionTokenMaterialCustody(custody SessionTokenMaterialCustody) error {
	if interfaceIsNil(custody) {
		return ErrInvalidContract
	}
	descriptor := custody.Descriptor()
	if ValidateAdapterDescriptor(descriptor) != nil || descriptor.Class != ClassProduction ||
		strings.TrimSpace(descriptor.Name) != descriptor.Name {
		return ErrInvalidContract
	}
	return nil
}

// BoundTokenCustody is required for production BFF construction. Bind is
// called only after exact session metadata has committed and before cookies are
// issued.
type BoundTokenCustody interface {
	TokenCustody
	Scope() SessionTokenCustodyScope
	Bind(context.Context, CustodyAuthority, CustodyReference, time.Time) error
}
