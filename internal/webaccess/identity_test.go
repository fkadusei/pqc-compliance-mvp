package webaccess

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func authenticationIntent(t *testing.T) AuthenticationIntent {
	t.Helper()
	state, stateDigest, err := issueCorrelation(bytes.NewReader(bytes.Repeat([]byte{0x31}, opaqueBytes)), PurposeOAuthState)
	if err != nil {
		t.Fatal(err)
	}
	nonce, nonceDigest, err := issueCorrelation(bytes.NewReader(bytes.Repeat([]byte{0x32}, opaqueBytes)), PurposeOIDCNonce)
	if err != nil {
		t.Fatal(err)
	}
	_, bindingDigest, err := issueCorrelation(bytes.NewReader(bytes.Repeat([]byte{0x33}, opaqueBytes)), PurposeLoginBinding)
	if err != nil {
		t.Fatal(err)
	}
	verifier, challenge, err := issuePKCE(bytes.NewReader(bytes.Repeat([]byte{0x34}, opaqueBytes)))
	if err != nil {
		t.Fatal(err)
	}
	now := testTime()
	return AuthenticationIntent{SchemaVersion: SchemaVersion, ProviderID: "oidc-main", RequestID: "login-001", CallbackID: "oidc-main-callback",
		ReturnRouteID: "portfolio", State: state, StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest,
		LoginBinding: bindingDigest, CodeVerifier: verifier, CodeChallenge: challenge,
		RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
}

func TestAuthenticationIntentAndCallbackCloseReplayAndSubstitution(t *testing.T) {
	intent := authenticationIntent(t)
	if err := ValidateAuthenticationIntent(intent); err != nil {
		t.Fatal(err)
	}
	payload, err := NewCallbackPayload("authorization-code-canary")
	if err != nil {
		t.Fatal(err)
	}
	callback := AuthenticationCallback{SchemaVersion: SchemaVersion, RequestID: intent.RequestID, Kind: CallbackOIDCCode,
		Payload: payload, State: intent.State, ReceivedAt: intent.RequestedAt.Add(time.Minute)}
	if err := ValidateCallbackAgainstIntent(intent, callback); err != nil {
		t.Fatal(err)
	}
	descriptor := IdentityProviderDescriptor{Name: "oidc-main", Class: ClassProduction, Protocol: ProtocolOIDC, Issuer: "https://id.example.com", AuthorizationOrigin: "https://id.example.com"}
	if err := ValidateCallbackForProvider(descriptor, intent, callback); err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*AuthenticationCallback){
		"request": func(v *AuthenticationCallback) { v.RequestID = "login-002" },
		"expired": func(v *AuthenticationCallback) { v.ReceivedAt = intent.ExpiresAt.Add(time.Second) },
		"early":   func(v *AuthenticationCallback) { v.ReceivedAt = intent.RequestedAt.Add(-time.Second) },
		"state": func(v *AuthenticationCallback) {
			other, _, _ := issueCorrelation(bytes.NewReader(bytes.Repeat([]byte{0x44}, opaqueBytes)), PurposeOAuthState)
			v.State = other
		},
	}
	directSAML := descriptor
	directSAML.Protocol = ProtocolSAMLDirect
	if !errors.Is(ValidateCallbackForProvider(directSAML, intent, callback), ErrUnauthenticated) {
		t.Fatal("OIDC callback accepted by direct SAML provider")
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := callback
			mutate(&candidate)
			if !errors.Is(ValidateCallbackAgainstIntent(intent, candidate), ErrUnauthenticated) {
				t.Fatal("substituted callback accepted")
			}
		})
	}
}

func TestExternalIdentityCannotCarryTenantOrRoles(t *testing.T) {
	providerSession, _ := NewSensitiveValue("provider-session-001")
	providerSessionDigest, err := CorrelateSensitive(providerSession, PurposeProviderSession)
	if err != nil {
		t.Fatal(err)
	}
	externalSubject, _ := NewSensitiveValue("auth0|idp-user-001")
	identity := ExternalIdentity{ProviderID: "oidc-main", Protocol: ProtocolOIDC, Issuer: "https://id.example.com",
		Subject: externalSubject, ProviderSession: &providerSessionDigest, AuthenticatedAt: testTime(), Strength: StrengthAAL2}
	if err := ValidateExternalIdentity(identity); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(identity)
	if err != nil || bytes.Contains(encoded, []byte(externalSubject.Reveal())) || strings.Contains(fmt.Sprintf("%v", identity), externalSubject.Reveal()) {
		t.Fatalf("external subject leaked: json=%s formatted=%v", encoded, identity)
	}
	principal := GovernedPrincipal{OrganizationID: "org-001", Subject: "user-001", Roles: []Role{RoleSecurityAnalyst}, RevocationVersion: 1}
	if err := ValidateGovernedPrincipal(principal); err != nil {
		t.Fatal(err)
	}
	identity.Issuer = "http://id.example.com"
	if ValidateExternalIdentity(identity) == nil {
		t.Fatal("plaintext identity issuer accepted")
	}
}

type fakeIdentityProvider struct{ descriptor IdentityProviderDescriptor }

func (f *fakeIdentityProvider) Descriptor() IdentityProviderDescriptor { return f.descriptor }
func (*fakeIdentityProvider) Begin(context.Context, AuthenticationIntent) (AuthorizationPlan, error) {
	return AuthorizationPlan{}, ErrUnavailable
}
func (*fakeIdentityProvider) Complete(context.Context, AuthenticationIntent, AuthenticationCallback) (AuthenticationResult, error) {
	return AuthenticationResult{}, ErrUnavailable
}
func (*fakeIdentityProvider) Logout(context.Context, ExternalIdentity, CustodyReference) error {
	return ErrUnavailable
}

func TestIdentityProviderSelectionHasNoFallback(t *testing.T) {
	evaluation := &fakeIdentityProvider{descriptor: IdentityProviderDescriptor{Name: "development-oidc", Class: ClassEvaluation, Protocol: ProtocolOIDC, Issuer: "https://localhost", AuthorizationOrigin: "https://localhost"}}
	production := &fakeIdentityProvider{descriptor: IdentityProviderDescriptor{Name: "enterprise-oidc", Class: ClassProduction, Protocol: ProtocolSAMLBrokered, Issuer: "https://id.example.com", AuthorizationOrigin: "https://id.example.com"}}
	selected, err := SelectIdentityProvider(production.descriptor.Name, ModeProduction, []IdentityProvider{evaluation, production})
	if err != nil || selected != production {
		t.Fatalf("production identity selection=%v error=%v", selected, err)
	}
	if _, err := SelectIdentityProvider(evaluation.descriptor.Name, ModeProduction, []IdentityProvider{evaluation, production}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("production selected evaluation identity: %v", err)
	}
	if _, err := SelectIdentityProvider("missing", ModeProduction, []IdentityProvider{evaluation, production}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing identity provider fell back: %v", err)
	}
}

func TestAuthorizationPlanAndAuthenticationResultAreStrict(t *testing.T) {
	intent := authenticationIntent(t)
	descriptor := IdentityProviderDescriptor{Name: "oidc-main", Class: ClassProduction, Protocol: ProtocolOIDC, Issuer: "https://id.example.com", AuthorizationOrigin: "https://id.example.com"}
	authorizationURL, err := NewAuthorizationURL("https://id.example.com/authorize?client_id=pqcscan&state=state-canary")
	if err != nil {
		t.Fatal(err)
	}
	plan := AuthorizationPlan{ProviderID: "oidc-main", AuthorizationURL: authorizationURL, RequestID: "login-001"}
	if err := ValidateAuthorizationPlanForIntent(descriptor, intent, plan); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAuthorizationURL("https://user@id.example.com/authorize"); err == nil {
		t.Fatal("authorization URL with userinfo accepted")
	}
	substitutedPlan := plan
	substitutedPlan.AuthorizationURL, _ = NewAuthorizationURL("https://attacker.example.com/authorize")
	if ValidateAuthorizationPlanForIntent(descriptor, intent, substitutedPlan) == nil {
		t.Fatal("authorization origin substitution accepted")
	}
	if strings.Contains(fmt.Sprintf("%v", plan), "state-canary") {
		t.Fatal("authorization URL leaked through formatting")
	}
	access, _ := NewSensitiveValue("access-token-canary")
	externalSubject, _ := NewSensitiveValue("idp-user-001")
	result := AuthenticationResult{Identity: ExternalIdentity{ProviderID: "oidc-main", Protocol: ProtocolOIDC, Issuer: "https://id.example.com",
		Subject: externalSubject, AuthenticatedAt: testTime(), Strength: StrengthAAL2},
		Tokens: TokenBundle{AccessToken: access, TokenType: "Bearer", Scopes: []string{"openid"}, ExpiresAt: testTime().Add(time.Hour)}}
	if err := ValidateAuthenticationResult(result); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAuthenticationResultForProvider(descriptor, result); err != nil {
		t.Fatal(err)
	}
	result.Identity.Issuer = "https://substituted.example.com"
	if !errors.Is(ValidateAuthenticationResultForProvider(descriptor, result), ErrUnauthenticated) {
		t.Fatal("substituted identity issuer accepted")
	}
}
