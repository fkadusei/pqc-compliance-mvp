package oidc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/federatedproof"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
	jose "github.com/go-jose/go-jose/v4"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

type oidcProofConfigurationReader struct{ configuration federatedproof.Configuration }

func (reader oidcProofConfigurationReader) ResolveFederatedConfiguration(_ context.Context,
	expectation federatedproof.ConfigurationExpectation) (federatedproof.Configuration, error) {
	if reader.configuration.OrganizationID != expectation.OrganizationID ||
		reader.configuration.IdentityProfile != expectation.IdentityProfile || reader.configuration.ProviderID != expectation.ProviderID ||
		reader.configuration.ProviderConfigVersion != expectation.ProviderConfigVersion ||
		reader.configuration.ProviderConfigDigest != expectation.ProviderConfigDigest {
		return federatedproof.Configuration{}, federatedproof.ErrConflict
	}
	return reader.configuration.DefensiveCopy(), nil
}

type oidcProofGroupReader struct{ group adminauthority.Group }

func (reader oidcProofGroupReader) ResolveFederatedAdministratorGroup(_ context.Context, organizationID, groupID string,
	version uint64) (adminauthority.Group, error) {
	if reader.group.OrganizationID != organizationID || reader.group.GroupID != groupID || reader.group.Version != version {
		return adminauthority.Group{}, federatedproof.ErrConflict
	}
	return reader.group.DefensiveCopy(), nil
}

func TestOIDCProviderProducesTwoIdentityFederatedProofWithoutTokenPersistence(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "proof-key-001"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	nonces, challenges := map[string]string{}, map[string]string{}
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(writer).Encode(map[string]any{"issuer": server.URL,
				"authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token",
				"jwks_uri": server.URL + "/jwks", "code_challenge_methods_supported": []string{"S256"},
				"id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/jwks":
			_ = json.NewEncoder(writer).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey,
				KeyID: "proof-key-001", Algorithm: "RS256", Use: "sig"}}})
		case "/token":
			clientID, clientSecret, basic := request.BasicAuth()
			if !basic || clientID != "proof-client" || clientSecret != "proof-client-secret-canary" || request.ParseForm() != nil {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			code := request.Form.Get("code")
			subject := map[string]string{"code-primary": "issuer-primary-subject", "code-recovery": "issuer-recovery-subject", "code-candidate": "issuer-candidate-subject"}[code]
			digest := sha256.Sum256([]byte(request.Form.Get("code_verifier")))
			if subject == "" || base64.RawURLEncoding.EncodeToString(digest[:]) != challenges[code] {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			claims, _ := json.Marshal(map[string]any{"iss": server.URL, "sub": subject, "aud": "proof-client",
				"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(), "auth_time": now.Add(-time.Minute).Unix(),
				"nonce": nonces[code], "acr": "urn:pqcscan:test:mfa", "amr": []string{"pwd", "mfa"},
				"groups": []string{"immutable-admin-group-001", "unrelated-group"}})
			signed, _ := signer.Sign(claims)
			compact, _ := signed.CompactSerialize()
			_ = json.NewEncoder(writer).Encode(map[string]any{"access_token": "proof-access-token-canary-" + code,
				"refresh_token": "proof-refresh-token-canary-" + code, "token_type": "Bearer", "expires_in": 3600,
				"id_token": compact})
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	secret, _ := webaccess.NewSensitiveValue("proof-client-secret-canary")
	provider, err := New(t.Context(), Config{Name: "enterprise-oidc", Issuer: server.URL,
		AuthorizationEndpoint: server.URL + "/authorize", TokenEndpoint: server.URL + "/token",
		JWKSURI: server.URL + "/jwks", ClientID: "proof-client", ClientSecret: secret,
		RedirectURI: server.URL + "/callback", Scopes: []string{"openid", "profile"},
		SupportedSigningAlgorithms: []string{"RS256"}, Strength: webaccess.StrengthAAL2}, client,
		func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	ceremony := func(id, code string) federatedproof.Ceremony {
		intent := proofProviderIntent(t, "enterprise-oidc", id, now)
		plan, err := provider.Begin(t.Context(), intent)
		if err != nil {
			t.Fatal(err)
		}
		parsed, _ := url.Parse(plan.AuthorizationURL.Reveal())
		nonces[code], challenges[code] = intent.Nonce.Reveal(), parsed.Query().Get("code_challenge")
		payload, _ := webaccess.NewCallbackPayload(code)
		return federatedproof.Ceremony{Intent: intent, Callback: webaccess.AuthenticationCallback{
			SchemaVersion: webaccess.SchemaVersion, RequestID: id, Kind: webaccess.CallbackOIDCCode,
			Payload: payload, State: intent.State, ReceivedAt: now}}
	}
	configuration := federatedproof.Configuration{SchemaVersion: federatedproof.SchemaVersion,
		OrganizationID: "org-001", IdentityProfile: identityprofile.IdentityOIDC, ProviderID: "enterprise-oidc",
		AdapterClass: webaccess.ClassEvaluation, ProviderConfigVersion: 1,
		ProviderConfigDigest: "sha3-384:" + strings.Repeat("b", 96), Issuer: server.URL,
		ClientID: "proof-client", GroupClaim: "groups", ExternalGroupID: "immutable-admin-group-001",
		RequiredACR: "urn:pqcscan:test:mfa", RequiredAMR: []string{"mfa", "pwd"},
		MFA: identityprofile.MFAIdentityProvider, Assurance: identityprofile.AssuranceEnhanced,
		MaximumAuthAge: 5 * time.Minute, CreatedAt: now.Add(-time.Minute)}
	group := adminauthority.Group{SchemaVersion: adminauthority.SchemaVersion, OrganizationID: "org-001",
		GroupID: adminauthority.BuiltInGroupID, DisplayName: adminauthority.DefaultDisplayName,
		Source: adminauthority.Source{Kind: adminauthority.SourceExternalProviderGroup, ProviderID: "enterprise-oidc",
			ExternalGroupID: "immutable-admin-group-001"}, Role: webaccess.RoleOrganizationAdministrator,
		State: adminauthority.GroupStaged, Version: 1, CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute)}
	recorder, _ := federatedproof.NewMemoryRecorder(8)
	service, err := federatedproof.NewService(webaccess.ModeEvaluation, provider,
		oidcProofConfigurationReader{configuration}, oidcProofGroupReader{group}, recorder)
	if err != nil {
		t.Fatal(err)
	}
	request := federatedproof.Request{SchemaVersion: federatedproof.SchemaVersion, RequestID: "oidc-proof-request",
		ProofSetID: "oidc-proof-set", OrganizationID: "org-001", IdentityProfile: identityprofile.IdentityOIDC,
		ProviderID: "enterprise-oidc", ProviderConfigVersion: 1,
		ProviderConfigDigest: configuration.ProviderConfigDigest, GroupID: adminauthority.BuiltInGroupID,
		ExpectedGroupVersion: 1, Primary: ceremony("primary-proof-login", "code-primary"),
		Recovery: ceremony("recovery-proof-login", "code-recovery"), RequestedAt: now,
		ExpiresAt: now.Add(5 * time.Minute)}
	result, err := service.Prove(t.Context(), request)
	if err != nil || result.Set.PrimarySubject != "issuer-primary-subject" ||
		result.Set.RecoverySubject != "issuer-recovery-subject" || result.Set.Strength != webaccess.StrengthAAL2 ||
		result.Set.ExternalGroupID != "immutable-admin-group-001" {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	body, _ := json.Marshal(result.Set)
	candidate := providermanagement.Candidate{SchemaVersion: providermanagement.SchemaVersion,
		OrganizationID: "org-001", ProviderID: "enterprise-oidc", DisplayName: "Candidate test",
		Plane: identityprofile.PlaneAdministration, State: providermanagement.StateDraft, Version: 1,
		CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute),
		Configuration: providermanagement.Configuration{IdentityProfile: identityprofile.IdentityOIDC,
			MFA: configuration.MFA, Assurance: configuration.Assurance, AuthorityURL: server.URL,
			RelyingPartyID: "proof-client", CallbackURL: server.URL + "/callback", GroupClaim: "groups",
			ExternalGroupID: configuration.ExternalGroupID, RequiredACR: configuration.RequiredACR,
			RequiredAMR: configuration.RequiredAMR, MaximumAuthAgeSecs: 300, PublicTrustReference: "trust:test-oidc:v1"}}
	candidate.ConfigurationDigest, err = providermanagement.ConfigurationDigest(candidate.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	candidateRequest := providermanagement.TestRequest{SchemaVersion: providermanagement.SchemaVersion,
		RequestID: "candidate-request", TestID: "candidate-ceremony", ProviderID: candidate.ProviderID, ExpectedProviderVersion: 1}
	candidateProof, err := providermanagement.VerifyTestCeremony(t.Context(), webaccess.ModeEvaluation, candidate,
		candidateRequest, provider, ceremony(candidateRequest.TestID, "code-candidate"), now)
	if err != nil || candidateProof.Subject != "issuer-candidate-subject" ||
		providermanagement.ValidateTestProofAgainstCandidate(candidateProof, candidate, candidateRequest, now) != nil {
		t.Fatalf("single-subject OIDC candidate test failed: %v", err)
	}
	candidateBody, _ := json.Marshal(candidateProof)
	body = append(body, candidateBody...)
	for _, canary := range []string{"proof-client-secret-canary", "proof-access-token-canary",
		"proof-refresh-token-canary", "code-primary", "code-recovery", "code-candidate"} {
		if strings.Contains(string(body), canary) {
			t.Fatalf("federated proof retained secret %q", canary)
		}
	}
}

func proofProviderIntent(t *testing.T, providerID, requestID string, now time.Time) webaccess.AuthenticationIntent {
	t.Helper()
	state, stateDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	nonce, nonceDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	_, bindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	verifier, challenge, _ := webaccess.IssuePKCE()
	return webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: providerID,
		RequestID: requestID, CallbackID: "federated-proof-callback", ReturnRouteID: "setup",
		State: state, StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest,
		LoginBinding: bindingDigest, CodeVerifier: verifier, CodeChallenge: challenge,
		RequestedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}
}

func TestOIDCProviderPinsDiscoveryUsesPKCEAndVerifiesNonce(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "key-001"))
	if err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	var expectedChallenge string
	var issuedNonce string
	var duplicateClaims bool
	now := time.Now().UTC().Truncate(time.Microsecond)
	server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(writer).Encode(map[string]any{"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize",
				"token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/jwks", "code_challenge_methods_supported": []string{"S256"},
				"id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/jwks":
			_ = json.NewEncoder(writer).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "key-001", Algorithm: "RS256", Use: "sig"}}})
		case "/token":
			clientID, clientSecret, basic := request.BasicAuth()
			if !basic || clientID != "client-001" || clientSecret != "client-secret-canary" || request.ParseForm() != nil ||
				request.Form.Get("grant_type") != "authorization_code" || request.Form.Get("code") != "code-001" || request.Form.Get("redirect_uri") != server.URL+"/callback" {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			digest := sha256.Sum256([]byte(request.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(digest[:]) != expectedChallenge {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			claims, _ := json.Marshal(map[string]any{"iss": server.URL, "sub": "provider-user-001", "aud": "client-001",
				"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(), "nonce": issuedNonce, "sid": "provider-session-001"})
			if duplicateClaims {
				claims = bytes.Replace(claims, []byte(`"sub":"provider-user-001"`),
					[]byte(`"sub":"provider-user-001","sub":"attacker-subject"`), 1)
			}
			signed, _ := signer.Sign(claims)
			compact, _ := signed.CompactSerialize()
			_ = json.NewEncoder(writer).Encode(map[string]any{"access_token": "access-token-canary", "refresh_token": "refresh-token-canary",
				"token_type": "Bearer", "expires_in": 3600, "id_token": compact})
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	secret, _ := webaccess.NewSensitiveValue("client-secret-canary")
	config := Config{Name: AdapterName, Issuer: server.URL, AuthorizationEndpoint: server.URL + "/authorize", TokenEndpoint: server.URL + "/token",
		JWKSURI: server.URL + "/jwks", ClientID: "client-001", ClientSecret: secret, RedirectURI: server.URL + "/callback",
		Scopes: []string{"openid", "profile"}, SupportedSigningAlgorithms: []string{"RS256"}, Strength: webaccess.StrengthAAL2}
	provider, err := New(t.Context(), config, client, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	intent := providerIntent(t, now)
	plan, err := provider.Begin(t.Context(), intent)
	if err != nil {
		t.Fatal(err)
	}
	authorizationURL, _ := url.Parse(plan.AuthorizationURL.Reveal())
	if authorizationURL.Query().Get("code_challenge_method") != "S256" || authorizationURL.Query().Get("state") != intent.State.Reveal() ||
		authorizationURL.Query().Get("nonce") != intent.Nonce.Reveal() || strings.Contains(plan.AuthorizationURL.String(), intent.State.Reveal()) {
		t.Fatalf("unsafe authorization plan=%s", plan.AuthorizationURL.Reveal())
	}
	expectedChallenge = authorizationURL.Query().Get("code_challenge")
	issuedNonce = intent.Nonce.Reveal()
	code, _ := webaccess.NewCallbackPayload("code-001")
	callback := webaccess.AuthenticationCallback{SchemaVersion: webaccess.SchemaVersion, RequestID: intent.RequestID, Kind: webaccess.CallbackOIDCCode,
		Payload: code, State: intent.State, ReceivedAt: now.Add(time.Minute)}
	result, err := provider.Complete(t.Context(), intent, callback)
	if err != nil || result.Identity.Subject.Reveal() != "provider-user-001" || result.Tokens.AccessToken.Reveal() != "access-token-canary" ||
		result.Identity.ProviderSession == nil || result.Identity.ProviderSession.Purpose != webaccess.PurposeProviderSession {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	duplicateClaims = true
	if _, err := provider.Complete(t.Context(), intent, callback); err == nil {
		t.Fatal("duplicate ID-token claim accepted")
	}
	duplicateClaims = false
	issuedNonce = "substituted-nonce"
	if _, err := provider.Complete(t.Context(), intent, callback); err == nil {
		t.Fatal("substituted nonce accepted")
	}

	substituted := config
	substituted.TokenEndpoint = server.URL + "/substituted-token"
	if _, err := New(t.Context(), substituted, client, func() time.Time { return now }); err == nil {
		t.Fatal("discovery endpoint substitution accepted")
	}
}

func TestOIDCProviderRejectsUnsafeAlgorithmsAndProductionSelection(t *testing.T) {
	secret, _ := webaccess.NewSensitiveValue("client-secret-canary")
	config := Config{Name: AdapterName, Issuer: "https://id.example.com/tenant", AuthorizationEndpoint: "https://id.example.com/authorize",
		TokenEndpoint: "https://id.example.com/token", JWKSURI: "https://id.example.com/jwks", ClientID: "client-001", ClientSecret: secret,
		RedirectURI: "https://pqcscan.example.com/auth/callback", Scopes: []string{"openid"}, SupportedSigningAlgorithms: []string{"none"}, Strength: webaccess.StrengthAAL2}
	client := &http.Client{Transport: http.DefaultTransport, Timeout: 5 * time.Second}
	if err := validateConfig(config, client, time.Now); err == nil {
		t.Fatal("unsigned ID token algorithm accepted")
	}
}

func TestOIDCTransportDeniesUnknownEgressAndOversizedResponses(t *testing.T) {
	transport := &boundedTransport{next: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader([]byte("12345"))), ContentLength: -1}, nil
	}), requests: map[string]boundedRequest{"https://id.example.com/jwks": {method: http.MethodGet, maximum: 4}}}
	denied, _ := http.NewRequest(http.MethodGet, "https://attacker.example.com/jwks", nil)
	if _, err := transport.RoundTrip(denied); err == nil {
		t.Fatal("unknown OIDC egress accepted")
	}
	allowed, _ := http.NewRequest(http.MethodGet, "https://id.example.com/jwks", nil)
	response, err := transport.RoundTrip(allowed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Fatal("oversized unknown-length OIDC response accepted")
	}
	response.Body.Close()
}

func providerIntent(t *testing.T, now time.Time) webaccess.AuthenticationIntent {
	t.Helper()
	state, stateDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	nonce, nonceDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	_, bindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	verifier, challenge, _ := webaccess.IssuePKCE()
	return webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: AdapterName, RequestID: "login-001", CallbackID: "oidc-callback",
		ReturnRouteID: "portfolio", State: state, StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest, LoginBinding: bindingDigest,
		CodeVerifier: verifier, CodeChallenge: challenge, RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
}
