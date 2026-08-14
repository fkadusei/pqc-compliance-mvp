package credentialbroker

import (
	"bytes"
	"context"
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
}

func (source *fakeCredentialSource) Credential(ctx context.Context, _ providerauth.RepositoryCredentialRequest) (providerauth.ShortLivedCredential, error) {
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

type recordingAuditSink struct {
	events []AuditEvent
	err    error
}

type fakeLeaseAuthorizer struct {
	expiresAt time.Time
	err       error
}

func (authorizer fakeLeaseAuthorizer) Authorize(context.Context, providerauth.RepositoryCredentialRequest) (time.Time, error) {
	return authorizer.expiresAt, authorizer.err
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
		{name: "audit error", method: http.MethodPost, path: "/v1/repository-credentials", mediaType: "application/json", body: validBrokerBody(t), auditErr: errors.New("audit error " + secret), wantStatus: http.StatusServiceUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			audit := &recordingAuditSink{err: test.auditErr}
			handler, err := NewBrokerHandler(&fakeCredentialSource{credential: providerauth.ShortLivedCredential{AccessToken: secret, ExpiresAt: now.Add(time.Hour)}, err: test.sourceErr}, fakeLeaseAuthorizer{expiresAt: now.Add(time.Hour), err: test.authorizeErr}, audit, func() time.Time { return now }, 1)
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
