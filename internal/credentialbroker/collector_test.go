package credentialbroker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/providerauth"
)

type collectorAuthorizerFunc func(context.Context, discovery.CollectorCredentialAuthorization) (time.Time, error)

func (function collectorAuthorizerFunc) AuthorizeCollector(ctx context.Context, value discovery.CollectorCredentialAuthorization) (time.Time, error) {
	return function(ctx, value)
}

type collectorIssuerFunc func(context.Context, discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error)

func (function collectorIssuerFunc) Credential(ctx context.Context, value discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error) {
	return function(ctx, value)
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
		collectorAuthorizerFunc(func(_ context.Context, got discovery.CollectorCredentialAuthorization) (time.Time, error) {
			if got.Authority != authority {
				t.Fatal("authorization substitution")
			}
			return authority.ExpiresAt, nil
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

func TestCollectorBrokerFailsClosedWithoutIssuerOrSecretErrors(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := brokerCollectorAuthority(now)
	handler, _ := NewCollectorBrokerHandler(
		collectorIssuerFunc(func(context.Context, discovery.CollectorAuthority) (providerauth.ShortLivedCredential, error) {
			return providerauth.ShortLivedCredential{}, errors.New("provider-secret-canary")
		}),
		collectorAuthorizerFunc(func(context.Context, discovery.CollectorCredentialAuthorization) (time.Time, error) {
			return authority.ExpiresAt, nil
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
		collectorAuthorizerFunc(func(context.Context, discovery.CollectorCredentialAuthorization) (time.Time, error) {
			return time.Time{}, ErrLeaseNotAuthorized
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
				collectorAuthorizerFunc(func(context.Context, discovery.CollectorCredentialAuthorization) (time.Time, error) {
					authorizerCalled = true
					return authority.ExpiresAt, nil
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
		_ = json.NewEncoder(writer).Encode(map[string]any{"authorized_until": authority.ExpiresAt})
	}))
	defer server.Close()
	authorizer, err := NewHTTPCollectorAuthorizer(HTTPLeaseAuthorizerConfig{BaseURL: server.URL,
		AllowPlaintextLoopback: true, Client: &http.Client{Timeout: time.Second},
		Authentication: ControlPlaneAuthenticationDevelopmentBearer,
		TokenSource:    func(context.Context) (string, error) { return token, nil }})
	if err != nil {
		t.Fatal(err)
	}
	until, err := authorizer.AuthorizeCollector(t.Context(),
		discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority})
	if err != nil || !until.Equal(authority.ExpiresAt) {
		t.Fatalf("authorized_until=%s error=%v", until, err)
	}
}

func brokerCollectorAuthority(now time.Time) discovery.CollectorAuthority {
	return discovery.CollectorAuthority{SchemaVersion: discovery.CollectorAuthoritySchemaVersion,
		OrganizationID: "org-001", CollectorID: "collector-001", IntegrationID: "github-001", ScopeID: "payments-main",
		RunID: "run-0123456789abcdef0123456789abcdef", AssetID: "payments", RepositoryID: "example/payments",
		Ref: "refs/heads/main", AuthorizedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
}
