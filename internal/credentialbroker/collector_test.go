package credentialbroker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/providerauth"
)

type collectorAuthorizerFunc func(context.Context, discovery.CollectorCredentialAuthorization) (discovery.CollectorCredentialAuthorizationGrant, error)

func (function collectorAuthorizerFunc) AuthorizeCollector(ctx context.Context, value discovery.CollectorCredentialAuthorization) (discovery.CollectorCredentialAuthorizationGrant, error) {
	return function(ctx, value)
}
func (collectorAuthorizerFunc) RecordCollectorIssued(context.Context, discovery.CollectorCredentialIssuance) error {
	return nil
}
func (collectorAuthorizerFunc) RecordCollectorNotIssued(context.Context, discovery.CollectorCredentialNonIssuance) error {
	return nil
}
func (collectorAuthorizerFunc) AuthorizeCollectorCleanup(context.Context, discovery.CollectorCredentialCleanup) error {
	return nil
}
func (collectorAuthorizerFunc) ConfirmCollectorCleanup(context.Context, discovery.CollectorCredentialCleanup) error {
	return nil
}

type collectorIssuerFunc func(context.Context, discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error)

func (function collectorIssuerFunc) Credential(ctx context.Context, value discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error) {
	return function(ctx, value)
}
func (collectorIssuerFunc) RevokeCredential(context.Context, string) error { return nil }

type recordingCollectorAuthorizer struct {
	grant             discovery.CollectorCredentialAuthorizationGrant
	issued            []discovery.CollectorCredentialIssuance
	notIssued         []discovery.CollectorCredentialNonIssuance
	cleanupAuthorized []discovery.CollectorCredentialCleanup
	cleanupConfirmed  []discovery.CollectorCredentialCleanup
	err               error
}

func (authorizer *recordingCollectorAuthorizer) AuthorizeCollector(context.Context,
	discovery.CollectorCredentialAuthorization) (discovery.CollectorCredentialAuthorizationGrant, error) {
	return authorizer.grant, authorizer.err
}
func (authorizer *recordingCollectorAuthorizer) RecordCollectorIssued(_ context.Context,
	value discovery.CollectorCredentialIssuance) error {
	authorizer.issued = append(authorizer.issued, value)
	return authorizer.err
}
func (authorizer *recordingCollectorAuthorizer) RecordCollectorNotIssued(_ context.Context,
	value discovery.CollectorCredentialNonIssuance) error {
	authorizer.notIssued = append(authorizer.notIssued, value)
	return authorizer.err
}
func (authorizer *recordingCollectorAuthorizer) AuthorizeCollectorCleanup(_ context.Context,
	value discovery.CollectorCredentialCleanup) error {
	authorizer.cleanupAuthorized = append(authorizer.cleanupAuthorized, value)
	if len(authorizer.issued) == 0 || value.CollectorID != authorizer.issued[len(authorizer.issued)-1].CollectorID ||
		!providerauth.EqualCredentialFingerprint(value.TokenFingerprint, authorizer.issued[len(authorizer.issued)-1].TokenFingerprint) {
		return ErrLeaseNotAuthorized
	}
	return authorizer.err
}
func (authorizer *recordingCollectorAuthorizer) ConfirmCollectorCleanup(_ context.Context,
	value discovery.CollectorCredentialCleanup) error {
	authorizer.cleanupConfirmed = append(authorizer.cleanupConfirmed, value)
	return authorizer.err
}

type recordingCollectorIssuer struct {
	credential providerauth.ShortLivedCredential
	err        error
	revokeErr  error
	revoked    []string
}

func (issuer *recordingCollectorIssuer) Credential(context.Context,
	discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error) {
	return issuer.credential, issuer.err
}
func (issuer *recordingCollectorIssuer) RevokeCredential(_ context.Context, token string) error {
	issuer.revoked = append(issuer.revoked, token)
	return issuer.revokeErr
}

type collectorAuditFunc func(context.Context, CollectorAuditEvent) error

func (function collectorAuditFunc) RecordCollector(ctx context.Context, value CollectorAuditEvent) error {
	return function(ctx, value)
}

type collectorPeerFunc func(context.Context, *tls.ConnectionState) (string, string, error)

func (function collectorPeerFunc) AuthenticateCollector(ctx context.Context, state *tls.ConnectionState) (string, string, error) {
	return function(ctx, state)
}

func exactCollectorPeer(authority discovery.CollectorAuthority) CollectorPeerAuthenticator {
	return collectorPeerFunc(func(context.Context, *tls.ConnectionState) (string, string, error) {
		return authority.OrganizationID, authority.CollectorID, nil
	})
}

func TestCollectorBrokerIssuesOnlyAfterExactAuthorizationAndAudit(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := brokerCollectorAuthority(now)
	audited := false
	handler, err := NewCollectorBrokerHandler(
		collectorIssuerFunc(func(_ context.Context, got discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error) {
			if got != authority {
				t.Fatal("authority substitution")
			}
			return providerauth.ShortLivedCredential{AccessToken: "opaque-provider-token", ExpiresAt: now.Add(4 * time.Minute)}, nil
		}),
		collectorAuthorizerFunc(func(_ context.Context, got discovery.CollectorCredentialAuthorization) (discovery.CollectorCredentialAuthorizationGrant, error) {
			if got.Authority != authority {
				t.Fatal("authorization substitution")
			}
			return collectorAuthorizationGrant(authority, now), nil
		}),
		collectorAuditFunc(func(_ context.Context, event CollectorAuditEvent) error {
			audited = event.RunID == authority.RunID
			return nil
		}), exactCollectorPeer(authority),
		func() time.Time { return now }, 1)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority})
	request := httptest.NewRequest(http.MethodPost, "/v1/collector-repository-credentials", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !audited || strings.Contains(response.Body.String(), authority.RepositoryID) {
		t.Fatalf("status=%d audited=%v body=%s", response.Code, audited, response.Body.String())
	}
}

func TestCollectorBrokerPersistsIssuanceAndOwnsAuthorizedCleanup(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := brokerCollectorAuthority(now)
	token := "ghs_collector-broker-lifecycle-canary"
	grant := collectorAuthorizationGrant(authority, now)
	authorizer := &recordingCollectorAuthorizer{grant: grant}
	issuer := &recordingCollectorIssuer{credential: providerauth.ShortLivedCredential{AccessToken: token, ExpiresAt: now.Add(time.Hour)}}
	handler, err := NewCollectorBrokerHandler(issuer, authorizer,
		collectorAuditFunc(func(context.Context, CollectorAuditEvent) error { return nil }), exactCollectorPeer(authority),
		func() time.Time { return now }, 1)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority})
	request := httptest.NewRequest(http.MethodPost, "/v1/collector-repository-credentials", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || len(authorizer.issued) != 1 || strings.Contains(authorizer.issued[0].TokenFingerprint, token) {
		t.Fatalf("issuance status=%d lifecycle=%+v body=%s", response.Code, authorizer.issued, response.Body.String())
	}
	var credential providerauth.ShortLivedCredential
	if err := json.Unmarshal(response.Body.Bytes(), &credential); err != nil || credential.CredentialID != grant.CredentialID {
		t.Fatalf("credential id retained=%t error=%v", credential.CredentialID == grant.CredentialID, err)
	}
	substitutedBody, _ := json.Marshal(providerauth.RepositoryCredentialCleanupRequest{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: grant.CredentialID,
		AccessToken: "ghs_collector-substituted-cleanup",
	})
	request = httptest.NewRequest(http.MethodPost, "/v1/collector-repository-credential-cleanups", bytes.NewReader(substitutedBody))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || len(issuer.revoked) != 0 {
		t.Fatalf("substituted cleanup reached provider status=%d revoked=%d", response.Code, len(issuer.revoked))
	}
	cleanupBody, _ := json.Marshal(providerauth.RepositoryCredentialCleanupRequest{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: grant.CredentialID,
		AccessToken: token,
	})
	request = httptest.NewRequest(http.MethodPost, "/v1/collector-repository-credential-cleanups", bytes.NewReader(cleanupBody))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || len(issuer.revoked) != 1 || issuer.revoked[0] != token ||
		len(authorizer.cleanupConfirmed) != 1 {
		t.Fatalf("cleanup status=%d revoked=%d confirmed=%d", response.Code, len(issuer.revoked), len(authorizer.cleanupConfirmed))
	}
}

func TestCollectorBrokerLeavesUncertainLifecycleOnProviderCleanupFailure(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := brokerCollectorAuthority(now)
	token := "ghs_collector-cleanup-failure-canary"
	grant := collectorAuthorizationGrant(authority, now)
	authorizer := &recordingCollectorAuthorizer{grant: grant}
	issuer := &recordingCollectorIssuer{credential: providerauth.ShortLivedCredential{AccessToken: token, ExpiresAt: now.Add(time.Hour)},
		revokeErr: errors.New("provider cleanup failed " + token)}
	handler, err := NewCollectorBrokerHandler(issuer, authorizer,
		collectorAuditFunc(func(context.Context, CollectorAuditEvent) error { return nil }), exactCollectorPeer(authority),
		func() time.Time { return now }, 1)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority})
	request := httptest.NewRequest(http.MethodPost, "/v1/collector-repository-credentials", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	issued := httptest.NewRecorder()
	handler.ServeHTTP(issued, request)
	cleanupBody, _ := json.Marshal(providerauth.RepositoryCredentialCleanupRequest{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: grant.CredentialID,
		AccessToken: token,
	})
	request = httptest.NewRequest(http.MethodPost, "/v1/collector-repository-credential-cleanups", bytes.NewReader(cleanupBody))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if issued.Code != http.StatusOK || response.Code != http.StatusBadGateway || len(authorizer.cleanupConfirmed) != 0 ||
		strings.Contains(response.Body.String(), token) {
		t.Fatalf("issued=%d cleanup=%d confirmed=%d body=%s", issued.Code, response.Code,
			len(authorizer.cleanupConfirmed), response.Body.String())
	}
}

func TestCollectorBrokerFailsClosedWithoutIssuerOrSecretErrors(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := brokerCollectorAuthority(now)
	handler, _ := NewCollectorBrokerHandler(
		collectorIssuerFunc(func(context.Context, discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error) {
			return providerauth.ShortLivedCredential{}, errors.New("provider-secret-canary")
		}),
		collectorAuthorizerFunc(func(context.Context, discovery.CollectorCredentialAuthorization) (discovery.CollectorCredentialAuthorizationGrant, error) {
			return collectorAuthorizationGrant(authority, now), nil
		}),
		collectorAuditFunc(func(context.Context, CollectorAuditEvent) error { return nil }), exactCollectorPeer(authority), func() time.Time { return now }, 1)
	body, _ := json.Marshal(discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority})
	request := httptest.NewRequest(http.MethodPost, "/v1/collector-repository-credentials", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadGateway || strings.Contains(response.Body.String(), "provider-secret-canary") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestCollectorBrokerNeverCallsIssuerBeforeAuthorization(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := brokerCollectorAuthority(now)
	issuerCalled := false
	handler, _ := NewCollectorBrokerHandler(
		collectorIssuerFunc(func(context.Context, discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error) {
			issuerCalled = true
			return providerauth.ShortLivedCredential{}, nil
		}),
		collectorAuthorizerFunc(func(context.Context, discovery.CollectorCredentialAuthorization) (discovery.CollectorCredentialAuthorizationGrant, error) {
			return discovery.CollectorCredentialAuthorizationGrant{}, ErrLeaseNotAuthorized
		}), collectorAuditFunc(func(context.Context, CollectorAuditEvent) error { return nil }), exactCollectorPeer(authority), func() time.Time { return now }, 1)
	body, _ := json.Marshal(discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority})
	request := httptest.NewRequest(http.MethodPost, "/v1/collector-repository-credentials", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || issuerCalled {
		t.Fatalf("status=%d issuer_called=%v", response.Code, issuerCalled)
	}
}

func TestCollectorBrokerRejectsMissingAndSubstitutedPeerBeforeAuthorityRedemption(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := brokerCollectorAuthority(now)
	body, _ := json.Marshal(discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority})
	for name, testCase := range map[string]struct {
		peer   CollectorPeerAuthenticator
		status int
	}{
		"missing transport identity": {collectorPeerFunc(func(context.Context, *tls.ConnectionState) (string, string, error) {
			return "", "", errors.New("certificate-canary")
		}), http.StatusUnauthorized},
		"wrong organization": {collectorPeerFunc(func(context.Context, *tls.ConnectionState) (string, string, error) {
			return "org-002", authority.CollectorID, nil
		}), http.StatusForbidden},
		"wrong collector": {collectorPeerFunc(func(context.Context, *tls.ConnectionState) (string, string, error) {
			return authority.OrganizationID, "collector-002", nil
		}), http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			authorizerCalled := false
			handler, err := NewCollectorBrokerHandler(
				collectorIssuerFunc(func(context.Context, discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error) {
					t.Fatal("issuer called for rejected peer")
					return providerauth.ShortLivedCredential{}, nil
				}),
				collectorAuthorizerFunc(func(context.Context, discovery.CollectorCredentialAuthorization) (discovery.CollectorCredentialAuthorizationGrant, error) {
					authorizerCalled = true
					return collectorAuthorizationGrant(authority, now), nil
				}),
				collectorAuditFunc(func(context.Context, CollectorAuditEvent) error { return nil }), testCase.peer,
				func() time.Time { return now }, 1)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/v1/collector-repository-credentials", bytes.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != testCase.status || authorizerCalled || strings.Contains(response.Body.String(), "canary") {
				t.Fatalf("status=%d authorizer_called=%v body=%s", response.Code, authorizerCalled, response.Body.String())
			}
		})
	}
}

func TestHTTPCollectorAuthorizerBindsExactRun(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := brokerCollectorAuthority(now)
	token := strings.Repeat("b", 32)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/credential-broker/collector-authorizations" || request.Header.Get("Authorization") != "Bearer "+token {
			t.Fatalf("unexpected authorizer request %s", request.URL.Path)
		}
		var got discovery.CollectorCredentialAuthorization
		if err := json.NewDecoder(request.Body).Decode(&got); err != nil || got.Authority != authority {
			t.Fatalf("authorization=%+v error=%v", got, err)
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(collectorAuthorizationGrant(authority, now))
	}))
	defer server.Close()
	authorizer, err := NewHTTPCollectorAuthorizer(HTTPLeaseAuthorizerConfig{BaseURL: server.URL,
		AllowPlaintextLoopback: true, Client: &http.Client{Timeout: time.Second},
		Authentication: ControlPlaneAuthenticationDevelopmentBearer,
		TokenSource:    func(context.Context) (string, error) { return token, nil }, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := authorizer.AuthorizeCollector(t.Context(),
		discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority})
	if err != nil || !grant.AuthorizedUntil.Equal(authority.ExpiresAt) {
		t.Fatalf("authorization=%+v error=%v", grant, err)
	}
}

func TestHTTPCollectorAuthorizerRecordsSecretFreeLifecycle(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	token := strings.Repeat("b", 32)
	credentialID := "credential-" + strings.Repeat("a", 96)
	fingerprint, err := providerauth.CredentialFingerprint("ghs_collector-authorizer-canary")
	if err != nil {
		t.Fatal(err)
	}
	wantRoutes := []string{"/v1/credential-broker/collector-issuances", "/v1/credential-broker/collector-non-issuances",
		"/v1/credential-broker/collector-cleanup-authorizations", "/v1/credential-broker/collector-cleanups"}
	var routes []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		if request.Header.Get("Authorization") != "Bearer "+token || strings.Contains(string(body), "ghs_collector") {
			t.Error("collector lifecycle request exposed secret authority")
		}
		routes = append(routes, request.URL.Path)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	authorizer, err := NewHTTPCollectorAuthorizer(HTTPLeaseAuthorizerConfig{BaseURL: server.URL,
		AllowPlaintextLoopback: true, Client: &http.Client{Timeout: time.Second},
		Authentication: ControlPlaneAuthenticationDevelopmentBearer,
		TokenSource:    func(context.Context) (string, error) { return token, nil }, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	issuance := discovery.CollectorCredentialIssuance{SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion,
		CredentialID: credentialID, CollectorID: "collector-001", TokenFingerprint: fingerprint,
		ProviderExpiresAt: now.Add(time.Hour)}
	if err := authorizer.RecordCollectorIssued(t.Context(), issuance); err != nil {
		t.Fatal(err)
	}
	if err := authorizer.RecordCollectorNotIssued(t.Context(), discovery.CollectorCredentialNonIssuance{
		SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion, CredentialID: credentialID,
		CollectorID: "collector-001"}); err != nil {
		t.Fatal(err)
	}
	cleanup := discovery.CollectorCredentialCleanup{SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion,
		CredentialID: credentialID, CollectorID: "collector-001", TokenFingerprint: fingerprint}
	if err := authorizer.AuthorizeCollectorCleanup(t.Context(), cleanup); err != nil {
		t.Fatal(err)
	}
	if err := authorizer.ConfirmCollectorCleanup(t.Context(), cleanup); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(routes, wantRoutes) {
		t.Fatalf("routes=%v", routes)
	}
}

func collectorAuthorizationGrant(authority discovery.CollectorAuthority, now time.Time) discovery.CollectorCredentialAuthorizationGrant {
	return discovery.CollectorCredentialAuthorizationGrant{SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion,
		CredentialID: "credential-" + strings.Repeat("a", 96), AuthorizedUntil: authority.ExpiresAt,
		QuarantineUntil: now.Add(65 * time.Minute)}
}

func brokerCollectorAuthority(now time.Time) discovery.CollectorAuthority {
	return discovery.CollectorAuthority{SchemaVersion: discovery.CollectorAuthoritySchemaVersion,
		OrganizationID: "org-001", CollectorID: "collector-001", IntegrationID: "github-001", ScopeID: "payments-main",
		RunID: "run-0123456789abcdef0123456789abcdef", AssetID: "payments", RepositoryID: "example/payments",
		Ref: "refs/heads/main", AuthorizedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
}
