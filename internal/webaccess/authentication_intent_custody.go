package webaccess

import (
	"context"
	"reflect"
	"strings"
	"time"
)

type AuthenticationAccessPlane string

const (
	AuthenticationPlaneUser           AuthenticationAccessPlane = "USER"
	AuthenticationPlaneAdministration AuthenticationAccessPlane = "ADMINISTRATION"
)

// AuthenticationIntentScope is immutable deployment authority for one
// production browser login boundary. It is never derived from callback input.
type AuthenticationIntentScope struct {
	SchemaVersion  string
	OrganizationID string
	AccessPlane    AuthenticationAccessPlane
	BrowserOrigin  string
	ProviderID     string
}

func ValidateAuthenticationIntentScope(scope AuthenticationIntentScope) error {
	if scope.SchemaVersion != SchemaVersion || ValidateOrganizationID(scope.OrganizationID) != nil ||
		(scope.AccessPlane != AuthenticationPlaneUser && scope.AccessPlane != AuthenticationPlaneAdministration) ||
		!validHTTPSOrigin(scope.BrowserOrigin) || !tokenPattern.MatchString(scope.ProviderID) {
		return ErrInvalidContract
	}
	return nil
}

// ScopedAuthenticationIntentStore exposes immutable deployment binding so a
// production BFF can reject tenant, plane, origin or provider substitution.
type ScopedAuthenticationIntentStore interface {
	AuthenticationIntentStore
	Scope() AuthenticationIntentScope
}

type AuthenticationIntentCustodyReference struct {
	Adapter string
	Value   string
	Version uint64
}

func ValidateAuthenticationIntentCustodyReference(reference AuthenticationIntentCustodyReference) error {
	if !tokenPattern.MatchString(reference.Adapter) || !referencePattern.MatchString(reference.Value) || reference.Version == 0 {
		return ErrInvalidContract
	}
	return nil
}

// AuthenticationIntentMaterialAuthority contains only safe metadata and
// digests. It binds external custody without containing nonce or verifier
// bodies.
type AuthenticationIntentMaterialAuthority struct {
	Scope         AuthenticationIntentScope
	RequestID     string
	CallbackID    string
	ReturnRouteID string
	StateDigest   CorrelationDigest
	NonceDigest   CorrelationDigest
	LoginBinding  CorrelationDigest
	CodeChallenge PKCEChallenge
	RequestedAt   time.Time
	ExpiresAt     time.Time
}

func IntentMaterialAuthority(scope AuthenticationIntentScope, intent AuthenticationIntent) (AuthenticationIntentMaterialAuthority, error) {
	if ValidateAuthenticationIntentScope(scope) != nil || ValidateAuthenticationIntent(intent) != nil || intent.ProviderID != scope.ProviderID {
		return AuthenticationIntentMaterialAuthority{}, ErrInvalidContract
	}
	authority := AuthenticationIntentMaterialAuthority{Scope: scope, RequestID: intent.RequestID,
		CallbackID: intent.CallbackID, ReturnRouteID: intent.ReturnRouteID, StateDigest: intent.StateDigest,
		NonceDigest: intent.NonceDigest, LoginBinding: intent.LoginBinding, CodeChallenge: intent.CodeChallenge,
		RequestedAt: intent.RequestedAt, ExpiresAt: intent.ExpiresAt}
	return authority, nil
}

func ValidateAuthenticationIntentMaterialAuthority(authority AuthenticationIntentMaterialAuthority) error {
	if ValidateAuthenticationIntentScope(authority.Scope) != nil || !tokenPattern.MatchString(authority.RequestID) ||
		!tokenPattern.MatchString(authority.CallbackID) || !tokenPattern.MatchString(authority.ReturnRouteID) ||
		authority.StateDigest.Purpose != PurposeOAuthState || ValidateCorrelationDigest(authority.StateDigest) != nil ||
		authority.NonceDigest.Purpose != PurposeOIDCNonce || ValidateCorrelationDigest(authority.NonceDigest) != nil ||
		authority.LoginBinding.Purpose != PurposeLoginBinding || ValidateCorrelationDigest(authority.LoginBinding) != nil ||
		authority.CodeChallenge.ProfileVersion != PKCEProfileVersion || authority.CodeChallenge.Method != PKCEMethodS256 ||
		!pkceValuePattern.MatchString(authority.CodeChallenge.Value) || !canonicalTime(authority.RequestedAt) ||
		!canonicalTime(authority.ExpiresAt) || !authority.ExpiresAt.After(authority.RequestedAt) ||
		authority.ExpiresAt.Sub(authority.RequestedAt) > 10*time.Minute {
		return ErrInvalidContract
	}
	return nil
}

// AuthenticationIntentMaterial contains the minimum confidential material
// needed after the authorization redirect. Its formatting is always redacted.
type AuthenticationIntentMaterial struct {
	nonce        OpaqueValue
	codeVerifier PKCEVerifier
}

func IntentMaterialFromIntent(intent AuthenticationIntent) (AuthenticationIntentMaterial, error) {
	if ValidateAuthenticationIntent(intent) != nil {
		return AuthenticationIntentMaterial{}, ErrInvalidContract
	}
	return AuthenticationIntentMaterial{nonce: intent.Nonce, codeVerifier: intent.CodeVerifier}, nil
}

func NewAuthenticationIntentMaterial(nonce, codeVerifier string,
	authority AuthenticationIntentMaterialAuthority) (AuthenticationIntentMaterial, error) {
	parsedNonce, err := ParseOpaqueValue(nonce)
	if err != nil || !pkceValuePattern.MatchString(codeVerifier) {
		return AuthenticationIntentMaterial{}, ErrInvalidContract
	}
	material := AuthenticationIntentMaterial{nonce: parsedNonce, codeVerifier: PKCEVerifier{value: codeVerifier}}
	if ValidateAuthenticationIntentMaterial(material, authority) != nil {
		return AuthenticationIntentMaterial{}, ErrInvalidContract
	}
	return material, nil
}

func ValidateAuthenticationIntentMaterial(material AuthenticationIntentMaterial,
	authority AuthenticationIntentMaterialAuthority) error {
	if ValidateAuthenticationIntentMaterialAuthority(authority) != nil ||
		!MatchCorrelation(material.nonce, authority.NonceDigest) ||
		ValidatePKCE(material.codeVerifier, authority.CodeChallenge) != nil {
		return ErrInvalidContract
	}
	return nil
}

// RevealNonce and RevealCodeVerifier are reserved for the exact external
// custody serialization boundary. Callers must not log or persist the values.
func (material AuthenticationIntentMaterial) RevealNonce() string { return material.nonce.Reveal() }
func (material AuthenticationIntentMaterial) RevealCodeVerifier() string {
	return material.codeVerifier.Reveal()
}
func (AuthenticationIntentMaterial) String() string   { return "[REDACTED]" }
func (AuthenticationIntentMaterial) GoString() string { return "[REDACTED]" }

func RestoreAuthenticationIntent(authority AuthenticationIntentMaterialAuthority, state OpaqueValue,
	material AuthenticationIntentMaterial) (AuthenticationIntent, error) {
	if ValidateAuthenticationIntentMaterial(material, authority) != nil || !MatchCorrelation(state, authority.StateDigest) {
		return AuthenticationIntent{}, ErrUnauthenticated
	}
	intent := AuthenticationIntent{SchemaVersion: SchemaVersion, ProviderID: authority.Scope.ProviderID,
		RequestID: authority.RequestID, CallbackID: authority.CallbackID, ReturnRouteID: authority.ReturnRouteID,
		State: state, StateDigest: authority.StateDigest, Nonce: material.nonce, NonceDigest: authority.NonceDigest,
		LoginBinding: authority.LoginBinding, CodeVerifier: material.codeVerifier, CodeChallenge: authority.CodeChallenge,
		RequestedAt: authority.RequestedAt, ExpiresAt: authority.ExpiresAt}
	if ValidateAuthenticationIntent(intent) != nil {
		return AuthenticationIntent{}, ErrUnauthenticated
	}
	return intent, nil
}

type AuthenticationIntentMaterialCustody interface {
	Descriptor() AdapterDescriptor
	Put(context.Context, AuthenticationIntentMaterialAuthority, AuthenticationIntentCustodyReference, AuthenticationIntentMaterial) error
	Take(context.Context, AuthenticationIntentMaterialAuthority, AuthenticationIntentCustodyReference) (AuthenticationIntentMaterial, error)
	Delete(context.Context, AuthenticationIntentMaterialAuthority, AuthenticationIntentCustodyReference) error
}

func ValidateAuthenticationIntentMaterialCustody(custody AuthenticationIntentMaterialCustody) error {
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

func interfaceIsNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
