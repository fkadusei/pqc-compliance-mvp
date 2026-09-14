package webaccess

import (
	"context"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

type IdentityProtocol string

const (
	ProtocolOIDC         IdentityProtocol = "OIDC"
	ProtocolSAMLBrokered IdentityProtocol = "SAML_BROKERED_TO_OIDC"
	ProtocolSAMLDirect   IdentityProtocol = "SAML_DIRECT"
)

type IdentityProviderDescriptor struct {
	Name                string
	Class               AdapterClass
	Protocol            IdentityProtocol
	Issuer              string
	AuthorizationOrigin string
}

func ValidateIdentityProviderDescriptor(descriptor IdentityProviderDescriptor) error {
	if !tokenPattern.MatchString(descriptor.Name) || (descriptor.Class != ClassEvaluation && descriptor.Class != ClassProduction) ||
		!validIdentityProtocol(descriptor.Protocol) || !validHTTPSIssuer(descriptor.Issuer) || !validHTTPSOrigin(descriptor.AuthorizationOrigin) {
		return ErrInvalidContract
	}
	return nil
}

type AuthenticationIntent struct {
	SchemaVersion string
	ProviderID    string
	RequestID     string
	CallbackID    string
	ReturnRouteID string
	State         OpaqueValue
	StateDigest   CorrelationDigest
	Nonce         OpaqueValue
	NonceDigest   CorrelationDigest
	LoginBinding  CorrelationDigest
	CodeVerifier  PKCEVerifier
	CodeChallenge PKCEChallenge
	RequestedAt   time.Time
	ExpiresAt     time.Time
}

func ValidateAuthenticationIntent(intent AuthenticationIntent) error {
	if intent.SchemaVersion != SchemaVersion || !tokenPattern.MatchString(intent.ProviderID) || !tokenPattern.MatchString(intent.RequestID) ||
		!tokenPattern.MatchString(intent.CallbackID) || !tokenPattern.MatchString(intent.ReturnRouteID) ||
		intent.StateDigest.Purpose != PurposeOAuthState || intent.NonceDigest.Purpose != PurposeOIDCNonce ||
		intent.LoginBinding.Purpose != PurposeLoginBinding || ValidateCorrelationDigest(intent.LoginBinding) != nil ||
		!MatchCorrelation(intent.State, intent.StateDigest) || !MatchCorrelation(intent.Nonce, intent.NonceDigest) ||
		ValidatePKCE(intent.CodeVerifier, intent.CodeChallenge) != nil ||
		!canonicalTime(intent.RequestedAt) || !canonicalTime(intent.ExpiresAt) || !intent.ExpiresAt.After(intent.RequestedAt) ||
		intent.ExpiresAt.Sub(intent.RequestedAt) > 10*time.Minute {
		return ErrInvalidContract
	}
	return nil
}

type AuthorizationPlan struct {
	ProviderID       string
	AuthorizationURL AuthorizationURL
	RequestID        string
}

type AuthorizationURL struct{ value string }

func NewAuthorizationURL(value string) (AuthorizationURL, error) {
	if !validHTTPSURL(value) || len(value) > 8192 {
		return AuthorizationURL{}, ErrInvalidContract
	}
	return AuthorizationURL{value: value}, nil
}

func (value AuthorizationURL) Reveal() string { return value.value }
func (AuthorizationURL) String() string       { return "[REDACTED]" }
func (AuthorizationURL) GoString() string     { return "[REDACTED]" }

func ValidateAuthorizationPlan(plan AuthorizationPlan) error {
	if !tokenPattern.MatchString(plan.ProviderID) || !tokenPattern.MatchString(plan.RequestID) || !validHTTPSURL(plan.AuthorizationURL.value) {
		return ErrInvalidContract
	}
	return nil
}

func ValidateAuthorizationPlanForIntent(descriptor IdentityProviderDescriptor, intent AuthenticationIntent, plan AuthorizationPlan) error {
	if ValidateIdentityProviderDescriptor(descriptor) != nil || ValidateAuthenticationIntent(intent) != nil || ValidateAuthorizationPlan(plan) != nil ||
		intent.ProviderID != descriptor.Name || plan.ProviderID != descriptor.Name || plan.RequestID != intent.RequestID ||
		!sameOrigin(plan.AuthorizationURL.value, descriptor.AuthorizationOrigin) {
		return ErrInvalidContract
	}
	return nil
}

type CallbackKind string

const (
	CallbackOIDCCode     CallbackKind = "OIDC_CODE"
	CallbackSAMLResponse CallbackKind = "SAML_RESPONSE"
)

type CallbackPayload struct{ value string }

func NewCallbackPayload(value string) (CallbackPayload, error) {
	if len(value) < 1 || len(value) > 2<<20 || !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\r\n") {
		return CallbackPayload{}, ErrInvalidContract
	}
	return CallbackPayload{value: value}, nil
}

func (payload CallbackPayload) Reveal() string { return payload.value }
func (CallbackPayload) String() string         { return "[REDACTED]" }
func (CallbackPayload) GoString() string       { return "[REDACTED]" }

type AuthenticationCallback struct {
	SchemaVersion string
	RequestID     string
	Kind          CallbackKind
	Payload       CallbackPayload
	State         OpaqueValue
	ReceivedAt    time.Time
}

func ValidateAuthenticationCallback(callback AuthenticationCallback) error {
	if callback.SchemaVersion != SchemaVersion || !tokenPattern.MatchString(callback.RequestID) ||
		(callback.Kind != CallbackOIDCCode && callback.Kind != CallbackSAMLResponse) || callback.Payload.value == "" ||
		callback.State.value == "" || !canonicalTime(callback.ReceivedAt) {
		return ErrInvalidContract
	}
	return nil
}

func ValidateCallbackAgainstIntent(intent AuthenticationIntent, callback AuthenticationCallback) error {
	if ValidateAuthenticationIntent(intent) != nil || ValidateAuthenticationCallback(callback) != nil ||
		callback.RequestID != intent.RequestID || !MatchCorrelation(callback.State, intent.StateDigest) ||
		callback.ReceivedAt.Before(intent.RequestedAt) || callback.ReceivedAt.After(intent.ExpiresAt) {
		return ErrUnauthenticated
	}
	return nil
}

func ValidateCallbackForProvider(descriptor IdentityProviderDescriptor, intent AuthenticationIntent, callback AuthenticationCallback) error {
	if ValidateIdentityProviderDescriptor(descriptor) != nil || intent.ProviderID != descriptor.Name || ValidateCallbackAgainstIntent(intent, callback) != nil {
		return ErrUnauthenticated
	}
	want := CallbackOIDCCode
	if descriptor.Protocol == ProtocolSAMLDirect {
		want = CallbackSAMLResponse
	}
	if callback.Kind != want {
		return ErrUnauthenticated
	}
	return nil
}

// ExternalIdentity deliberately contains no organization or role authority.
// GovernanceResolver maps this authenticated provider identity to server-owned
// organization membership and effective roles.
type ExternalIdentity struct {
	ProviderID      string
	Protocol        IdentityProtocol
	Issuer          string
	Subject         SensitiveValue
	ProviderSession *CorrelationDigest
	AuthenticatedAt time.Time
	Strength        AuthenticationStrength
}

func ValidateExternalIdentity(identity ExternalIdentity) error {
	if !tokenPattern.MatchString(identity.ProviderID) || !validIdentityProtocol(identity.Protocol) ||
		!validHTTPSIssuer(identity.Issuer) || identity.Subject.value == "" ||
		!canonicalTime(identity.AuthenticatedAt) || !validStrength(identity.Strength) {
		return ErrInvalidContract
	}
	if identity.ProviderSession != nil && (identity.ProviderSession.Purpose != PurposeProviderSession || ValidateCorrelationDigest(*identity.ProviderSession) != nil) {
		return ErrInvalidContract
	}
	return nil
}

type AuthenticationResult struct {
	Identity ExternalIdentity
	Tokens   TokenBundle
}

func ValidateAuthenticationResult(result AuthenticationResult) error {
	if ValidateExternalIdentity(result.Identity) != nil || ValidateTokenBundle(result.Tokens) != nil ||
		result.Tokens.ExpiresAt.Before(result.Identity.AuthenticatedAt) {
		return ErrInvalidContract
	}
	return nil
}

func ValidateAuthenticationResultForProvider(descriptor IdentityProviderDescriptor, result AuthenticationResult) error {
	if ValidateIdentityProviderDescriptor(descriptor) != nil || ValidateAuthenticationResult(result) != nil ||
		result.Identity.ProviderID != descriptor.Name || result.Identity.Protocol != descriptor.Protocol || result.Identity.Issuer != descriptor.Issuer {
		return ErrUnauthenticated
	}
	return nil
}

type IdentityProvider interface {
	Descriptor() IdentityProviderDescriptor
	Begin(context.Context, AuthenticationIntent) (AuthorizationPlan, error)
	Complete(context.Context, AuthenticationIntent, AuthenticationCallback) (AuthenticationResult, error)
	Logout(context.Context, ExternalIdentity, CustodyReference) error
}

type AuthenticationIntentStore interface {
	Descriptor() AdapterDescriptor
	Put(context.Context, AuthenticationIntent) error
	Consume(context.Context, OpaqueValue, OpaqueValue, time.Time) (AuthenticationIntent, error)
}

func SelectAuthenticationIntentStore(name string, mode DeploymentMode, stores []AuthenticationIntentStore) (AuthenticationIntentStore, error) {
	if !tokenPattern.MatchString(name) || (mode != ModeEvaluation && mode != ModeProduction) || len(stores) == 0 || len(stores) > 32 {
		return nil, ErrInvalidContract
	}
	var selected AuthenticationIntentStore
	seen := map[string]struct{}{}
	for _, store := range stores {
		if interfaceIsNil(store) || ValidateAdapterDescriptor(store.Descriptor()) != nil {
			return nil, ErrInvalidContract
		}
		descriptor := store.Descriptor()
		if _, exists := seen[descriptor.Name]; exists {
			return nil, ErrInvalidContract
		}
		seen[descriptor.Name] = struct{}{}
		if descriptor.Name == name {
			selected = store
		}
	}
	if selected == nil || (mode == ModeProduction && selected.Descriptor().Class != ClassProduction) {
		return nil, ErrUnavailable
	}
	if mode == ModeProduction {
		scoped, ok := selected.(ScopedAuthenticationIntentStore)
		if !ok || ValidateAuthenticationIntentScope(scoped.Scope()) != nil {
			return nil, ErrUnavailable
		}
	}
	return selected, nil
}

// SessionPrincipalResolver revalidates current governance authority on every
// authenticated browser request. Stored roles are never treated as evergreen.
type SessionPrincipalResolver interface {
	ResolveSession(context.Context, string, string) (GovernedPrincipal, error)
}

type GovernedPrincipal struct {
	OrganizationID    string
	Subject           string
	Roles             []Role
	RevocationVersion uint64
}

func ValidateGovernedPrincipal(principal GovernedPrincipal) error {
	if !organizationPattern.MatchString(principal.OrganizationID) || !subjectPattern.MatchString(principal.Subject) ||
		len(principal.Roles) == 0 || ValidateRoles(principal.Roles) != nil || principal.RevocationVersion == 0 {
		return ErrInvalidContract
	}
	return nil
}

type GovernanceResolver interface {
	Resolve(context.Context, ExternalIdentity) (GovernedPrincipal, error)
}

func SelectIdentityProvider(name string, mode DeploymentMode, providers []IdentityProvider) (IdentityProvider, error) {
	if !tokenPattern.MatchString(name) || (mode != ModeEvaluation && mode != ModeProduction) || len(providers) == 0 || len(providers) > 32 {
		return nil, ErrInvalidContract
	}
	var selected IdentityProvider
	seen := map[string]struct{}{}
	for _, provider := range providers {
		if provider == nil {
			return nil, ErrInvalidContract
		}
		descriptor := provider.Descriptor()
		if ValidateIdentityProviderDescriptor(descriptor) != nil {
			return nil, ErrInvalidContract
		}
		if _, exists := seen[descriptor.Name]; exists {
			return nil, ErrInvalidContract
		}
		seen[descriptor.Name] = struct{}{}
		if descriptor.Name == name {
			selected = provider
		}
	}
	if selected == nil || (mode == ModeProduction && selected.Descriptor().Class != ClassProduction) {
		return nil, ErrUnavailable
	}
	return selected, nil
}

func validIdentityProtocol(protocol IdentityProtocol) bool {
	return protocol == ProtocolOIDC || protocol == ProtocolSAMLBrokered || protocol == ProtocolSAMLDirect
}

func validHTTPSOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == "" && (parsed.Path == "" || parsed.Path == "/")
}

func validHTTPSIssuer(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == "" &&
		!strings.Contains(parsed.Path, "//")
}

func validHTTPSURL(value string) bool {
	if len(value) < 1 || len(value) > 8192 {
		return false
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Fragment == ""
}

func sameOrigin(rawURL, rawOrigin string) bool {
	value, valueErr := url.Parse(rawURL)
	origin, originErr := url.Parse(rawOrigin)
	return valueErr == nil && originErr == nil && value.Scheme == origin.Scheme && value.Host == origin.Host
}
