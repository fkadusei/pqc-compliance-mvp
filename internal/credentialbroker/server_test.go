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
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/providerauth"
)

type fakeCredentialSource struct {
	credential providerauth.ShortLivedCredential
	err        error
	started    chan struct{}
	release    chan struct{}
	once       sync.Once
	revokeErr  error
	revoked    []string
	calls      int
}

func (source *fakeCredentialSource) RevokeCredential(_ context.Context, token string) error {
	source.revoked = append(source.revoked, token)
	return source.revokeErr
}

func (source *fakeCredentialSource) Credential(ctx context.Context, _ providerauth.RepositoryCredentialRequest) (providerauth.ShortLivedCredential, error) {
	source.calls++
	if source.started != nil {
		source.once.Do(func() { close(source.started) })
		select {
		case <-source.release:
		case <-ctx.Done():
			return providerauth.ShortLivedCredential{}, ctx.Err()
		}
	}
	return source.credential, source.err
}

type workerPeerFunc func(context.Context, *tls.ConnectionState) (string, string, error)

func (function workerPeerFunc) AuthenticateWorker(ctx context.Context, state *tls.ConnectionState) (string, string, error) {
	return function(ctx, state)
}

type recordingAuditSink struct {
	events []AuditEvent
	err    error
}

type fakeLeaseAuthorizer struct {
	expiresAt    time.Time
	err          error
	lifecycleErr error
}

func (authorizer fakeLeaseAuthorizer) Authorize(context.Context, providerauth.RepositoryCredentialRequest) (providerauth.RepositoryCredentialAuthorization, error) {
	return providerauth.RepositoryCredentialAuthorization{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: "credential-" + strings.Repeat("a", 96), AuthorizedUntil: authorizer.expiresAt,
		QuarantineUntil: authorizer.expiresAt}, authorizer.err
}
func (authorizer fakeLeaseAuthorizer) RecordIssued(context.Context, providerauth.RepositoryCredentialIssuance) error {
	return authorizer.lifecycleErr
}
func (authorizer fakeLeaseAuthorizer) RecordNotIssued(context.Context, providerauth.RepositoryCredentialNonIssuance) error {
	return authorizer.lifecycleErr
}
func (authorizer fakeLeaseAuthorizer) AuthorizeCleanup(context.Context, providerauth.RepositoryCredentialCleanup) error {
	return authorizer.lifecycleErr
}
func (authorizer fakeLeaseAuthorizer) ConfirmCleanup(context.Context, providerauth.RepositoryCredentialCleanup) error {
	return authorizer.lifecycleErr
}

type recordingLifecycleAuthorizer struct {
	authorization         providerauth.RepositoryCredentialAuthorization
	issued                []providerauth.RepositoryCredentialIssuance
	notIssued             []providerauth.RepositoryCredentialNonIssuance
	cleanups              []providerauth.RepositoryCredentialCleanup
	cleanupAuthorizations []providerauth.RepositoryCredentialCleanup
	err                   error
}

func (authorizer *recordingLifecycleAuthorizer) Authorize(context.Context, providerauth.RepositoryCredentialRequest) (providerauth.RepositoryCredentialAuthorization, error) {
	return authorizer.authorization, authorizer.err
}
func (authorizer *recordingLifecycleAuthorizer) RecordIssued(_ context.Context, value providerauth.RepositoryCredentialIssuance) error {
	authorizer.issued = append(authorizer.issued, value)
	return authorizer.err
}
func (authorizer *recordingLifecycleAuthorizer) RecordNotIssued(_ context.Context, value providerauth.RepositoryCredentialNonIssuance) error {
	authorizer.notIssued = append(authorizer.notIssued, value)
	return authorizer.err
}
func (authorizer *recordingLifecycleAuthorizer) AuthorizeCleanup(_ context.Context, value providerauth.RepositoryCredentialCleanup) error {
	authorizer.cleanupAuthorizations = append(authorizer.cleanupAuthorizations, value)
	if len(authorizer.issued) == 0 || !providerauth.EqualCredentialFingerprint(authorizer.issued[len(authorizer.issued)-1].TokenFingerprint, value.TokenFingerprint) {
		return ErrLeaseNotAuthorized
	}
	return authorizer.err
}
func (authorizer *recordingLifecycleAuthorizer) ConfirmCleanup(_ context.Context, value providerauth.RepositoryCredentialCleanup) error {
	authorizer.cleanups = append(authorizer.cleanups, value)
	return authorizer.err
}

func (sink *recordingAuditSink) Record(_ context.Context, event AuditEvent) error {
	sink.events = append(sink.events, event)
	return sink.err
}

func validBrokerBody(t *testing.T) []byte {
	t.Helper()
	body, err := json.Marshal(governedRequest())
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestBrokerHandlerReturnsAuditedCredentialWithSecurityHeaders(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	credential := providerauth.ShortLivedCredential{AccessToken: "ghs_broker-response-token", ExpiresAt: now.Add(time.Hour)}
	audit := &recordingAuditSink{}
	handler, err := NewBrokerHandler(&fakeCredentialSource{credential: credential}, fakeLeaseAuthorizer{expiresAt: now.Add(30 * time.Minute)}, audit, func() time.Time { return now }, 2)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/repository-credentials", bytes.NewReader(validBrokerBody(t)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	var got providerauth.ShortLivedCredential
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil || got.AccessToken != credential.AccessToken {
		t.Fatalf("credential=%+v error=%v", got, err)
	}
	if len(audit.events) != 1 || audit.events[0].RepositoryID != "acme/payments" || !audit.events[0].ExpiresAt.Equal(now.Add(30*time.Minute)) || audit.events[0].LeaseID != "lease-001" {
		t.Fatalf("audit=%+v", audit.events)
	}
}

func TestAuthenticatedBrokerBindsMTLSRunnerBeforeLeaseOrIssuer(t *testing.T) {
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	credential := providerauth.ShortLivedCredential{AccessToken: "ghs_worker-mtls-canary", ExpiresAt: now.Add(time.Hour)}
	for name, testCase := range map[string]struct {
		organizationID string
		runnerID       string
		peerErr        error
		wantStatus     int
		wantCalls      int
	}{
		"exact runner":               {organizationID: "org-001", runnerID: "runner-001", wantStatus: http.StatusOK, wantCalls: 1},
		"wrong tenant":               {organizationID: "org-other", runnerID: "runner-001", wantStatus: http.StatusForbidden},
		"wrong runner":               {organizationID: "org-001", runnerID: "runner-other", wantStatus: http.StatusForbidden},
		"missing transport identity": {peerErr: errors.New("private-peer-canary"), wantStatus: http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			source := &fakeCredentialSource{credential: credential}
			handler, err := NewAuthenticatedBrokerHandler(source, fakeLeaseAuthorizer{expiresAt: now.Add(5 * time.Minute)},
				&recordingAuditSink{}, workerPeerFunc(func(context.Context, *tls.ConnectionState) (string, string, error) {
					return testCase.organizationID, testCase.runnerID, testCase.peerErr
				}), func() time.Time { return now }, 1)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/v1/repository-credentials", bytes.NewReader(validBrokerBody(t)))
			request.Header.Set("Content-Type", "application/json")
			request.TLS = &tls.ConnectionState{}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != testCase.wantStatus || source.calls != testCase.wantCalls {
				t.Fatalf("status=%d calls=%d body=%s", response.Code, source.calls, response.Body.String())
			}
			if strings.Contains(response.Body.String(), "private-peer-canary") {
				t.Fatal("peer authentication error leaked")
			}
		})
	}
	if _, err := NewAuthenticatedBrokerHandler(&fakeCredentialSource{}, fakeLeaseAuthorizer{}, &recordingAuditSink{}, nil,
		time.Now, 1); err == nil {
		t.Fatal("authenticated broker accepted missing peer authenticator")
	}
}

func TestAuthenticatedBrokerRejectsCleanupBeforeTokenOrProviderUse(t *testing.T) {
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	source := &fakeCredentialSource{}
	handler, err := NewAuthenticatedBrokerHandler(source, fakeLeaseAuthorizer{expiresAt: now.Add(5 * time.Minute)},
		&recordingAuditSink{}, workerPeerFunc(func(context.Context, *tls.ConnectionState) (string, string, error) {
			return "", "", errors.New("private-cleanup-peer-canary")
		}), func() time.Time { return now }, 1)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(providerauth.RepositoryCredentialCleanupRequest{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID:  "credential-" + strings.Repeat("a", 96), AccessToken: "ghs_cleanup-mtls-canary",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/repository-credential-cleanups", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || len(source.revoked) != 0 ||
		strings.Contains(response.Body.String(), "cleanup-mtls-canary") || strings.Contains(response.Body.String(), "private-cleanup") {
		t.Fatalf("status=%d revoked=%d body=%s", response.Code, len(source.revoked), response.Body.String())
	}
}

func TestBrokerHandlerFailsClosedWithoutExposingSecrets(t *testing.T) {
	now := time.Now().UTC()
	secret := "ghs_never-return-on-error"
	tests := []struct {
		name         string
		method       string
		path         string
		mediaType    string
		body         []byte
		sourceErr    error
		auditErr     error
		authorizeErr error
		lifecycleErr error
		wantStatus   int
	}{
		{name: "method", method: http.MethodGet, path: "/v1/repository-credentials", mediaType: "application/json", body: validBrokerBody(t), wantStatus: http.StatusNotFound},
		{name: "query", method: http.MethodPost, path: "/v1/repository-credentials?debug=true", mediaType: "application/json", body: validBrokerBody(t), wantStatus: http.StatusNotFound},
		{name: "media", method: http.MethodPost, path: "/v1/repository-credentials", mediaType: "text/plain", body: validBrokerBody(t), wantStatus: http.StatusUnsupportedMediaType},
		{name: "unknown field", method: http.MethodPost, path: "/v1/repository-credentials", mediaType: "application/json", body: []byte(`{"provider":"github","unknown":true}`), wantStatus: http.StatusBadRequest},
		{name: "extra permission", method: http.MethodPost, path: "/v1/repository-credentials", mediaType: "application/json", body: []byte(`{"provider":"github","integration_id":"github-001","repository_id":"acme/payments","permission":"administration:write"}`), wantStatus: http.StatusBadRequest},
		{name: "unknown mapping", method: http.MethodPost, path: "/v1/repository-credentials", mediaType: "application/json", body: validBrokerBody(t), sourceErr: ErrRepositoryNotGoverned, wantStatus: http.StatusForbidden},
		{name: "inactive lease", method: http.MethodPost, path: "/v1/repository-credentials", mediaType: "application/json", body: validBrokerBody(t), authorizeErr: ErrLeaseNotAuthorized, wantStatus: http.StatusForbidden},
		{name: "issuer error", method: http.MethodPost, path: "/v1/repository-credentials", mediaType: "application/json", body: validBrokerBody(t), sourceErr: errors.New("provider error " + secret), wantStatus: http.StatusBadGateway},
		{name: "lifecycle error", method: http.MethodPost, path: "/v1/repository-credentials", mediaType: "application/json", body: validBrokerBody(t), lifecycleErr: errors.New("ledger unavailable " + secret), wantStatus: http.StatusServiceUnavailable},
		{name: "audit error", method: http.MethodPost, path: "/v1/repository-credentials", mediaType: "application/json", body: validBrokerBody(t), auditErr: errors.New("audit error " + secret), wantStatus: http.StatusServiceUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			audit := &recordingAuditSink{err: test.auditErr}
			credential := providerauth.ShortLivedCredential{AccessToken: secret, ExpiresAt: now.Add(time.Hour)}
			if errors.Is(test.sourceErr, ErrRepositoryNotGoverned) {
				credential = providerauth.ShortLivedCredential{}
			}
			handler, err := NewBrokerHandler(&fakeCredentialSource{credential: credential, err: test.sourceErr}, fakeLeaseAuthorizer{expiresAt: now.Add(time.Hour), err: test.authorizeErr, lifecycleErr: test.lifecycleErr}, audit, func() time.Time { return now }, 1)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(test.method, test.path, bytes.NewReader(test.body))
			request.Header.Set("Content-Type", test.mediaType)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus || strings.Contains(response.Body.String(), secret) {
				t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
			}
		})
	}
}

func TestBrokerHandlerRejectsExcessConcurrency(t *testing.T) {
	now := time.Now().UTC()
	source := &fakeCredentialSource{credential: providerauth.ShortLivedCredential{AccessToken: "ghs_concurrency-token", ExpiresAt: now.Add(time.Hour)}, started: make(chan struct{}), release: make(chan struct{})}
	handler, err := NewBrokerHandler(source, fakeLeaseAuthorizer{expiresAt: now.Add(time.Hour)}, &recordingAuditSink{}, func() time.Time { return now }, 1)
	if err != nil {
		t.Fatal(err)
	}
	body := validBrokerBody(t)
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		request := httptest.NewRequest(http.MethodPost, "/v1/repository-credentials", bytes.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}()
	<-source.started
	request := httptest.NewRequest(http.MethodPost, "/v1/repository-credentials", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "busy") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	close(source.release)
	<-firstDone
}

func TestBrokerHandlerPersistsIssuanceAndConfirmsProviderCleanup(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	token := "ghs_broker-lifecycle-canary"
	credentialID := "credential-" + strings.Repeat("a", 96)
	authorizer := &recordingLifecycleAuthorizer{authorization: providerauth.RepositoryCredentialAuthorization{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: credentialID,
		AuthorizedUntil: now.Add(5 * time.Minute), QuarantineUntil: now.Add(65 * time.Minute),
	}}
	source := &fakeCredentialSource{credential: providerauth.ShortLivedCredential{AccessToken: token, ExpiresAt: now.Add(time.Hour)}}
	handler, err := NewBrokerHandler(source, authorizer, &recordingAuditSink{}, func() time.Time { return now }, 1)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/repository-credentials", bytes.NewReader(validBrokerBody(t)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Count(response.Body.String(), token) != 1 ||
		len(authorizer.issued) != 1 || strings.Contains(authorizer.issued[0].TokenFingerprint, token) {
		t.Fatalf("issuance status=%d body=%s lifecycle=%+v", response.Code, response.Body.String(), authorizer.issued)
	}
	var credential providerauth.ShortLivedCredential
	if err := json.Unmarshal(response.Body.Bytes(), &credential); err != nil || credential.CredentialID != credentialID {
		t.Fatalf("credential=%+v error=%v", credential, err)
	}
	substitutedBody, _ := json.Marshal(providerauth.RepositoryCredentialCleanupRequest{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: credentialID,
		AccessToken: "ghs_substituted-cleanup-canary",
	})
	request = httptest.NewRequest(http.MethodPost, "/v1/repository-credential-cleanups", bytes.NewReader(substitutedBody))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || len(source.revoked) != 0 || strings.Contains(response.Body.String(), "substituted") {
		t.Fatalf("substituted cleanup reached provider status=%d revoked=%v body=%s", response.Code, source.revoked, response.Body.String())
	}
	cleanupBody, err := json.Marshal(providerauth.RepositoryCredentialCleanupRequest{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: credentialID, AccessToken: token,
	})
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/v1/repository-credential-cleanups", bytes.NewReader(cleanupBody))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || len(source.revoked) != 1 || source.revoked[0] != token || len(authorizer.cleanupAuthorizations) != 2 ||
		len(authorizer.cleanups) != 1 || authorizer.cleanups[0].TokenFingerprint != authorizer.issued[0].TokenFingerprint {
		t.Fatalf("cleanup status=%d revoked=%v lifecycle=%+v", response.Code, source.revoked, authorizer.cleanups)
	}
}

func TestBrokerHandlerLeavesQuarantineOpenWhenCleanupCannotBeProved(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	token := "ghs_broker-uncertain-canary"
	credentialID := "credential-" + strings.Repeat("a", 96)
	authorizer := &recordingLifecycleAuthorizer{authorization: providerauth.RepositoryCredentialAuthorization{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: credentialID,
		AuthorizedUntil: now.Add(5 * time.Minute), QuarantineUntil: now.Add(65 * time.Minute),
	}}
	source := &fakeCredentialSource{credential: providerauth.ShortLivedCredential{AccessToken: token, ExpiresAt: now.Add(time.Hour)},
		revokeErr: errors.New("provider unavailable " + token)}
	handler, err := NewBrokerHandler(source, authorizer, &recordingAuditSink{}, func() time.Time { return now }, 1)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/repository-credentials", bytes.NewReader(validBrokerBody(t)))
	request.Header.Set("Content-Type", "application/json")
	issued := httptest.NewRecorder()
	handler.ServeHTTP(issued, request)
	cleanupBody, _ := json.Marshal(providerauth.RepositoryCredentialCleanupRequest{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: credentialID, AccessToken: token,
	})
	request = httptest.NewRequest(http.MethodPost, "/v1/repository-credential-cleanups", bytes.NewReader(cleanupBody))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if issued.Code != http.StatusOK || response.Code != http.StatusBadGateway || len(authorizer.cleanups) != 0 ||
		strings.Contains(response.Body.String(), token) {
		t.Fatalf("issued=%d cleanup=%d lifecycle=%+v body=%s", issued.Code, response.Code, authorizer.cleanups, response.Body.String())
	}
}

func TestBrokerHandlerKeepsAmbiguousIssuerFailureQuarantined(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	token := "ghs_broker-ambiguous-issuer-canary"
	credentialID := "credential-" + strings.Repeat("a", 96)
	authorizer := &recordingLifecycleAuthorizer{authorization: providerauth.RepositoryCredentialAuthorization{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: credentialID,
		AuthorizedUntil: now.Add(5 * time.Minute), QuarantineUntil: now.Add(65 * time.Minute),
	}}
	source := &fakeCredentialSource{credential: providerauth.ShortLivedCredential{AccessToken: token, ExpiresAt: now.Add(time.Hour)},
		err: errors.New("ambiguous provider response " + token)}
	handler, err := NewBrokerHandler(source, authorizer, &recordingAuditSink{}, func() time.Time { return now }, 1)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/repository-credentials", bytes.NewReader(validBrokerBody(t)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadGateway || len(authorizer.issued) != 1 || len(authorizer.notIssued) != 0 ||
		strings.Contains(response.Body.String(), token) {
		t.Fatalf("status=%d issued=%d not_issued=%d body=%s", response.Code, len(authorizer.issued), len(authorizer.notIssued), response.Body.String())
	}
}
