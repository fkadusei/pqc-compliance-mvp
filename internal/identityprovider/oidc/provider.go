// Package oidc implements the first strict OIDC authorization-code plus
// PKCE-S256 identity adapter. The initial adapter is evaluation-only because
// production client authentication and live provider qualification remain open.
package oidc

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/example/pqcscan/internal/federatedproof"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
	"golang.org/x/oauth2"
)

const AdapterName = "evaluation-oidc-code-pkce"

const maximumJWTClaimDepth = 64

type Config struct {
	Name                       string
	Issuer                     string
	AuthorizationEndpoint      string
	TokenEndpoint              string
	JWKSURI                    string
	ClientID                   string
	ClientSecret               webaccess.SensitiveValue
	RedirectURI                string
	Scopes                     []string
	SupportedSigningAlgorithms []string
	Strength                   webaccess.AuthenticationStrength
}

type Provider struct {
	descriptor webaccess.IdentityProviderDescriptor
	config     Config
	oauth      oauth2.Config
	verifier   *coreoidc.IDTokenVerifier
	client     *http.Client
	now        func() time.Time
}

type discoveryMetadata struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	JWKSURI                       string   `json:"jwks_uri"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	IDTokenSigningAlgorithms      []string `json:"id_token_signing_alg_values_supported"`
}

func New(ctx context.Context, config Config, client *http.Client, now func() time.Time) (*Provider, error) {
	if err := validateConfig(config, client, now); err != nil {
		return nil, err
	}
	closedClient := *client
	closedClient.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("oidc: redirects are disabled") }
	closedClient.Transport = &boundedTransport{next: client.Transport, requests: map[string]boundedRequest{
		discoveryURL(config.Issuer): {method: http.MethodGet, maximum: 1 << 20},
		config.JWKSURI:              {method: http.MethodGet, maximum: 1 << 20},
		config.TokenEndpoint:        {method: http.MethodPost, maximum: 256 << 10},
	}}
	discoveryContext := coreoidc.ClientContext(ctx, &closedClient)
	discovered, err := coreoidc.NewProvider(discoveryContext, config.Issuer)
	if err != nil {
		return nil, webaccess.ErrUnavailable
	}
	var metadata discoveryMetadata
	if err := discovered.Claims(&metadata); err != nil || validateDiscovery(config, metadata) != nil {
		return nil, webaccess.ErrUnauthenticated
	}
	verifier := discovered.Verifier(&coreoidc.Config{
		ClientID:             config.ClientID,
		SupportedSigningAlgs: append([]string(nil), config.SupportedSigningAlgorithms...),
		Now:                  func() time.Time { return now().UTC() },
	})
	authorizationOrigin, _ := origin(config.AuthorizationEndpoint)
	provider := &Provider{
		descriptor: webaccess.IdentityProviderDescriptor{Name: config.Name, Class: webaccess.ClassEvaluation, Protocol: webaccess.ProtocolOIDC, Issuer: config.Issuer, AuthorizationOrigin: authorizationOrigin},
		config:     cloneConfig(config),
		verifier:   verifier,
		client:     &closedClient,
		now:        now,
	}
	provider.oauth = oauth2.Config{ClientID: config.ClientID, ClientSecret: config.ClientSecret.Reveal(), RedirectURL: config.RedirectURI,
		Endpoint: oauth2.Endpoint{AuthURL: config.AuthorizationEndpoint, TokenURL: config.TokenEndpoint, AuthStyle: oauth2.AuthStyleInHeader}, Scopes: append([]string(nil), config.Scopes...)}
	return provider, nil
}

func (provider *Provider) Descriptor() webaccess.IdentityProviderDescriptor {
	return provider.descriptor
}

func (provider *Provider) ProofClientID() string {
	if provider == nil {
		return ""
	}
	return provider.config.ClientID
}

func (provider *Provider) Begin(_ context.Context, intent webaccess.AuthenticationIntent) (webaccess.AuthorizationPlan, error) {
	if webaccess.ValidateAuthenticationIntent(intent) != nil || intent.ProviderID != provider.descriptor.Name {
		return webaccess.AuthorizationPlan{}, webaccess.ErrInvalidContract
	}
	raw := provider.oauth.AuthCodeURL(intent.State.Reveal(), oauth2.S256ChallengeOption(intent.CodeVerifier.Reveal()), coreoidc.Nonce(intent.Nonce.Reveal()))
	authorizationURL, err := webaccess.NewAuthorizationURL(raw)
	if err != nil {
		return webaccess.AuthorizationPlan{}, err
	}
	plan := webaccess.AuthorizationPlan{ProviderID: provider.descriptor.Name, AuthorizationURL: authorizationURL, RequestID: intent.RequestID}
	if webaccess.ValidateAuthorizationPlanForIntent(provider.descriptor, intent, plan) != nil {
		return webaccess.AuthorizationPlan{}, webaccess.ErrUnauthenticated
	}
	return plan, nil
}

func (provider *Provider) Complete(ctx context.Context, intent webaccess.AuthenticationIntent, callback webaccess.AuthenticationCallback) (webaccess.AuthenticationResult, error) {
	result, _, err := provider.completeVerified(ctx, intent, callback)
	return result, err
}

func (provider *Provider) CompleteProof(ctx context.Context, intent webaccess.AuthenticationIntent,
	callback webaccess.AuthenticationCallback, groupClaim string) (federatedproof.Assertion, error) {
	if federatedproof.ValidateGroupClaimName(groupClaim) != nil {
		return federatedproof.Assertion{}, webaccess.ErrUnauthenticated
	}
	result, idToken, err := provider.completeVerified(ctx, intent, callback)
	if err != nil || idToken == nil || result.Identity.Protocol != webaccess.ProtocolOIDC ||
		result.Identity.ProviderID != provider.descriptor.Name || result.Identity.Issuer != provider.config.Issuer {
		return federatedproof.Assertion{}, webaccess.ErrUnauthenticated
	}
	var fixed struct {
		ACR      string   `json:"acr"`
		AMR      []string `json:"amr"`
		AuthTime int64    `json:"auth_time"`
	}
	var claims map[string]json.RawMessage
	if idToken.Claims(&fixed) != nil || idToken.Claims(&claims) != nil || fixed.ACR == "" ||
		len(fixed.AMR) == 0 || fixed.AuthTime <= 0 {
		return federatedproof.Assertion{}, webaccess.ErrUnauthenticated
	}
	rawGroups, found := claims[groupClaim]
	if !found {
		return federatedproof.Assertion{}, webaccess.ErrUnauthenticated
	}
	var groups []string
	if json.Unmarshal(rawGroups, &groups) != nil {
		return federatedproof.Assertion{}, webaccess.ErrUnauthenticated
	}
	sort.Strings(groups)
	sort.Strings(fixed.AMR)
	authenticatedAt := time.Unix(fixed.AuthTime, 0).UTC()
	if authenticatedAt.After(result.Identity.AuthenticatedAt) || authenticatedAt.After(provider.now().UTC()) {
		return federatedproof.Assertion{}, webaccess.ErrUnauthenticated
	}
	assertion := federatedproof.Assertion{SchemaVersion: federatedproof.SchemaVersion,
		ProviderID: provider.descriptor.Name, IdentityProfile: identityprofile.IdentityOIDC,
		Issuer: provider.config.Issuer, Subject: result.Identity.Subject.Reveal(), Groups: groups,
		ACR: fixed.ACR, AMR: fixed.AMR, AuthenticatedAt: authenticatedAt,
		Strength: result.Identity.Strength}
	if federatedproof.ValidateAssertion(assertion) != nil {
		return federatedproof.Assertion{}, webaccess.ErrUnauthenticated
	}
	return assertion.DefensiveCopy(), nil
}

func (provider *Provider) completeVerified(ctx context.Context, intent webaccess.AuthenticationIntent,
	callback webaccess.AuthenticationCallback) (webaccess.AuthenticationResult, *coreoidc.IDToken, error) {
	if webaccess.ValidateCallbackForProvider(provider.descriptor, intent, callback) != nil {
		return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
	}
	exchangeContext := coreoidc.ClientContext(ctx, provider.client)
	token, err := provider.oauth.Exchange(exchangeContext, callback.Payload.Reveal(), oauth2.VerifierOption(intent.CodeVerifier.Reveal()))
	if err != nil {
		return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
	}
	if validateUniqueJWTClaims(rawIDToken) != nil {
		return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
	}
	idToken, err := provider.verifier.Verify(exchangeContext, rawIDToken)
	if err != nil || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(intent.Nonce.Reveal())) != 1 || idToken.Issuer != provider.config.Issuer {
		return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
	}
	if idToken.AccessTokenHash != "" && idToken.VerifyAccessToken(token.AccessToken) != nil {
		return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
	}
	if token.AccessToken == "" || !strings.EqualFold(token.TokenType, "Bearer") || token.Expiry.IsZero() {
		return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
	}
	access, err := webaccess.NewSensitiveValue(token.AccessToken)
	if err != nil {
		return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
	}
	var refresh webaccess.SensitiveValue
	if token.RefreshToken != "" {
		refresh, err = webaccess.NewSensitiveValue(token.RefreshToken)
		if err != nil {
			return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
		}
	}
	subject, err := webaccess.NewSensitiveValue(idToken.Subject)
	if err != nil {
		return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
	}
	var claims struct {
		SessionID string `json:"sid"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
	}
	var providerSession *webaccess.CorrelationDigest
	if claims.SessionID != "" {
		value, valueErr := webaccess.NewSensitiveValue(claims.SessionID)
		if valueErr != nil {
			return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
		}
		digest, digestErr := webaccess.CorrelateSensitive(value, webaccess.PurposeProviderSession)
		if digestErr != nil {
			return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
		}
		providerSession = &digest
	}
	authenticatedAt := idToken.IssuedAt.UTC().Truncate(time.Microsecond)
	result := webaccess.AuthenticationResult{
		Identity: webaccess.ExternalIdentity{ProviderID: provider.descriptor.Name, Protocol: webaccess.ProtocolOIDC, Issuer: provider.config.Issuer,
			Subject: subject, ProviderSession: providerSession, AuthenticatedAt: authenticatedAt, Strength: provider.config.Strength},
		Tokens: webaccess.TokenBundle{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer", Scopes: append([]string(nil), provider.config.Scopes...), ExpiresAt: token.Expiry.UTC().Truncate(time.Microsecond)},
	}
	if webaccess.ValidateAuthenticationResultForProvider(provider.descriptor, result) != nil {
		return webaccess.AuthenticationResult{}, nil, webaccess.ErrUnauthenticated
	}
	return result, idToken, nil
}

func (*Provider) Logout(context.Context, webaccess.ExternalIdentity, webaccess.CustodyReference) error {
	return webaccess.ErrUnavailable
}

func validateConfig(config Config, client *http.Client, now func() time.Time) error {
	if config.Name == "" || config.ClientID == "" || config.ClientSecret.Reveal() == "" || client == nil || client.Transport == nil ||
		client.Timeout < time.Second || client.Timeout > 30*time.Second || now == nil ||
		!exactHTTPSURL(config.Issuer, true) || !exactHTTPSURL(config.AuthorizationEndpoint, false) || !exactHTTPSURL(config.TokenEndpoint, false) ||
		!exactHTTPSURL(config.JWKSURI, false) || !exactHTTPSURL(config.RedirectURI, false) || !validStrength(config.Strength) ||
		len(config.Scopes) < 1 || len(config.Scopes) > 32 || !sort.StringsAreSorted(config.Scopes) ||
		len(config.SupportedSigningAlgorithms) < 1 || len(config.SupportedSigningAlgorithms) > 8 || !sort.StringsAreSorted(config.SupportedSigningAlgorithms) {
		return webaccess.ErrInvalidContract
	}
	if !slices.Contains(config.Scopes, coreoidc.ScopeOpenID) || duplicates(config.Scopes) || duplicates(config.SupportedSigningAlgorithms) {
		return webaccess.ErrInvalidContract
	}
	for _, algorithm := range config.SupportedSigningAlgorithms {
		switch algorithm {
		case "RS256", "PS256", "ES256", "EdDSA":
		default:
			return webaccess.ErrInvalidContract
		}
	}
	return nil
}

func validateDiscovery(config Config, metadata discoveryMetadata) error {
	if metadata.Issuer != config.Issuer || metadata.AuthorizationEndpoint != config.AuthorizationEndpoint || metadata.TokenEndpoint != config.TokenEndpoint || metadata.JWKSURI != config.JWKSURI ||
		!slices.Contains(metadata.CodeChallengeMethodsSupported, webaccess.PKCEMethodS256) {
		return webaccess.ErrUnauthenticated
	}
	for _, algorithm := range config.SupportedSigningAlgorithms {
		if !slices.Contains(metadata.IDTokenSigningAlgorithms, algorithm) {
			return webaccess.ErrUnauthenticated
		}
	}
	return nil
}

func exactHTTPSURL(value string, issuer bool) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || (issuer && parsed.RawQuery != "") {
		return false
	}
	return parsed.String() == value
}

func origin(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return "", err
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

func duplicates(values []string) bool {
	for index := 1; index < len(values); index++ {
		if values[index] == values[index-1] {
			return true
		}
	}
	return false
}

func validateUniqueJWTClaims(value string) error {
	parts := strings.Split(value, ".")
	if len(parts) != 3 || len(parts[1]) == 0 || len(parts[1]) > 512<<10 {
		return webaccess.ErrUnauthenticated
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(body) == 0 || len(body) > 256<<10 {
		zeroOIDCBytes(body)
		return webaccess.ErrUnauthenticated
	}
	defer zeroOIDCBytes(body)
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if consumeUniqueClaimValue(decoder, 0) != nil {
		return webaccess.ErrUnauthenticated
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return webaccess.ErrUnauthenticated
	}
	return nil
}

func consumeUniqueClaimValue(decoder *json.Decoder, depth int) error {
	if depth > maximumJWTClaimDepth {
		return webaccess.ErrUnauthenticated
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return webaccess.ErrUnauthenticated
			}
			if _, duplicate := seen[key]; duplicate {
				return webaccess.ErrUnauthenticated
			}
			seen[key] = struct{}{}
			if err := consumeUniqueClaimValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return webaccess.ErrUnauthenticated
		}
	case '[':
		for decoder.More() {
			if err := consumeUniqueClaimValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return webaccess.ErrUnauthenticated
		}
	default:
		return webaccess.ErrUnauthenticated
	}
	return nil
}

func zeroOIDCBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func validStrength(value webaccess.AuthenticationStrength) bool {
	return value == webaccess.StrengthAAL1 || value == webaccess.StrengthAAL2 || value == webaccess.StrengthAAL3
}

func cloneConfig(config Config) Config {
	copyConfig := config
	copyConfig.Scopes = append([]string(nil), config.Scopes...)
	copyConfig.SupportedSigningAlgorithms = append([]string(nil), config.SupportedSigningAlgorithms...)
	return copyConfig
}

type boundedRequest struct {
	method  string
	maximum int64
}

type boundedTransport struct {
	next     http.RoundTripper
	requests map[string]boundedRequest
}

func (transport *boundedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	policy, allowed := transport.requests[request.URL.String()]
	if !allowed || request.Method != policy.method {
		return nil, errors.New("oidc: outbound request denied")
	}
	response, err := transport.next.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	if response.ContentLength > policy.maximum {
		response.Body.Close()
		return nil, errors.New("oidc: response exceeds bound")
	}
	response.Body = &boundedBody{source: response.Body, remaining: policy.maximum}
	return response, nil
}

type boundedBody struct {
	source    io.ReadCloser
	remaining int64
}

func (body *boundedBody) Read(buffer []byte) (int, error) {
	if body.remaining == 0 {
		var extra [1]byte
		count, err := body.source.Read(extra[:])
		if count > 0 {
			return 0, errors.New("oidc: response exceeds bound")
		}
		return 0, err
	}
	if int64(len(buffer)) > body.remaining {
		buffer = buffer[:body.remaining]
	}
	count, err := body.source.Read(buffer)
	body.remaining -= int64(count)
	return count, err
}

func (body *boundedBody) Close() error { return body.source.Close() }

func discoveryURL(issuer string) string {
	return strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
}
