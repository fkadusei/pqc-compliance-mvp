package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

func TestHTTPControlPlaneReconcile(t *testing.T) {
	now := time.Date(2026, time.August, 16, 2, 0, 0, 0, time.UTC)
	event := discovery.LifecycleEvent{SchemaVersion: discovery.LifecycleEventSchemaVersion, OrganizationID: "org-001",
		AssetID: "payments", ConfigVersion: 1, State: discovery.VisibilityStale, Reason: discovery.ReasonFreshnessExpired,
		BasisAt: now.Add(-3 * time.Hour), EffectiveAt: now.Add(-time.Hour)}
	digest, err := discovery.DigestLifecycleEvent(event)
	if err != nil {
		t.Fatal(err)
	}
	record := discovery.LifecycleEventRecord{Event: event, Digest: digest, RecordedAt: now, RecordedBy: discovery.LifecycleSystemActorID}
	token := strings.Repeat("t", 32)
	requests := 0
	client := &http.Client{Timeout: time.Second, Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.URL.Path != "/v1/controller/discovery/lifecycle/reconcile" || request.Method != http.MethodPost ||
			request.Header.Get("Authorization") != "Bearer "+token || request.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("unexpected request: method=%s path=%s auth=%q", request.Method, request.URL.Path, request.Header.Get("Authorization"))
		}
		if requests == 1 {
			body, encodeErr := json.Marshal(record)
			if encodeErr != nil {
				t.Fatal(encodeErr)
			}
			return response(http.StatusOK, "application/json", string(body)), nil
		}
		return response(http.StatusNoContent, "", ""), nil
	})}
	control, err := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: "http://127.0.0.1:8080", ExpectedOrganizationID: "org-001",
		Client: client, Authentication: HTTPAuthenticationDevelopmentBearer,
		TokenSource: func(context.Context) (string, error) { return token, nil }, AllowPlaintextLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	result, err := control.Reconcile(t.Context())
	if err != nil || !result.Transitioned || result.State != discovery.VisibilityStale {
		t.Fatalf("transition result=%+v error=%v", result, err)
	}
	result, err = control.Reconcile(t.Context())
	if err != nil || result.Transitioned {
		t.Fatalf("empty result=%+v error=%v", result, err)
	}
}

func TestHTTPControlPlaneRejectsUnsafeAuthorityAndResponses(t *testing.T) {
	client := &http.Client{Timeout: time.Second}
	token := TokenSource(func(context.Context) (string, error) { return strings.Repeat("t", 32), nil })
	valid := HTTPControlPlaneConfig{BaseURL: "http://127.0.0.1:8080", ExpectedOrganizationID: "org-001", Client: client,
		Authentication: HTTPAuthenticationDevelopmentBearer, TokenSource: token, AllowPlaintextLoopback: true}
	for name, mutate := range map[string]func(*HTTPControlPlaneConfig){
		"remote plaintext":     func(config *HTTPControlPlaneConfig) { config.BaseURL = "http://example.com" },
		"embedded credentials": func(config *HTTPControlPlaneConfig) { config.BaseURL = "https://user@example.com" },
		"path":                 func(config *HTTPControlPlaneConfig) { config.BaseURL = "https://example.com/api" },
		"missing organization": func(config *HTTPControlPlaneConfig) { config.ExpectedOrganizationID = "" },
		"missing token":        func(config *HTTPControlPlaneConfig) { config.TokenSource = nil },
		"mTLS bearer mix": func(config *HTTPControlPlaneConfig) {
			config.BaseURL = "https://example.com"
			config.Authentication = HTTPAuthenticationMTLS
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := valid
			mutate(&config)
			if _, err := NewHTTPControlPlane(config); err == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}

	now := time.Date(2026, time.August, 16, 2, 0, 0, 0, time.UTC)
	baseEvent := discovery.LifecycleEvent{SchemaVersion: discovery.LifecycleEventSchemaVersion, OrganizationID: "org-001", AssetID: "payments",
		ConfigVersion: 1, State: discovery.VisibilityCurrent, Reason: discovery.ReasonObservationCurrent, BasisAt: now, EffectiveAt: now}
	for name, responder := range map[string]func() *http.Response{
		"wrong tenant": func() *http.Response {
			event := baseEvent
			event.OrganizationID = "org-002"
			return recordResponse(t, event, now)
		},
		"retirement substitution": func() *http.Response {
			event := baseEvent
			event.State = discovery.VisibilityRetired
			event.Reason = discovery.ReasonAdministratorRetired
			event.RequestID = "retire-001"
			event.RetirementCode = discovery.RetirementDecommissioned
			return recordResponse(t, event, now)
		},
		"wrong content type": func() *http.Response { return response(http.StatusOK, "text/plain", "{}") },
		"trailing JSON":      func() *http.Response { return response(http.StatusOK, "application/json", "{}{}") },
		"redirect": func() *http.Response {
			result := response(http.StatusTemporaryRedirect, "text/plain", "redirect")
			result.Header.Set("Location", "http://127.0.0.1/other")
			return result
		},
		"server error canary": func() *http.Response { return response(http.StatusInternalServerError, "text/plain", "SECRET_CANARY") },
	} {
		t.Run(name, func(t *testing.T) {
			client := &http.Client{Timeout: time.Second, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return responder(), nil })}
			control, err := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: "http://127.0.0.1:8080", ExpectedOrganizationID: "org-001", Client: client,
				Authentication: HTTPAuthenticationDevelopmentBearer, TokenSource: token, AllowPlaintextLoopback: true})
			if err != nil {
				t.Fatal(err)
			}
			_, err = control.Reconcile(t.Context())
			if err == nil || strings.Contains(err.Error(), "SECRET_CANARY") {
				t.Fatalf("unsafe response error=%v", err)
			}
		})
	}
}

func TestHTTPControlPlaneDoesNotExposeTokenSourceError(t *testing.T) {
	control, err := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: "http://127.0.0.1:8080", ExpectedOrganizationID: "org-001",
		Client: &http.Client{Timeout: time.Second}, Authentication: HTTPAuthenticationDevelopmentBearer, AllowPlaintextLoopback: true,
		TokenSource: func(context.Context) (string, error) { return "", errors.New("SECRET_CANARY") }})
	if err != nil {
		t.Fatal(err)
	}
	_, err = control.Reconcile(t.Context())
	if err == nil || strings.Contains(err.Error(), "SECRET_CANARY") {
		t.Fatalf("secret-bearing error escaped: %v", err)
	}
}

func TestHTTPControlPlaneDisablesAmbientProxyForDefaultTransport(t *testing.T) {
	control, err := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: "http://127.0.0.1:8080", ExpectedOrganizationID: "org-001",
		Client: &http.Client{Timeout: time.Second}, Authentication: HTTPAuthenticationDevelopmentBearer, AllowPlaintextLoopback: true,
		TokenSource: func(context.Context) (string, error) { return strings.Repeat("t", 32), nil }})
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := control.client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Fatal("default discovery controller transport permits ambient proxying")
	}
}

func TestHTTPControlPlaneMTLSModeSendsNoBearerAuthority(t *testing.T) {
	now := time.Date(2026, time.August, 16, 2, 0, 0, 0, time.UTC)
	event := discovery.LifecycleEvent{SchemaVersion: discovery.LifecycleEventSchemaVersion, OrganizationID: "org-001",
		AssetID: "payments", ConfigVersion: 1, State: discovery.VisibilityCurrent, Reason: discovery.ReasonObservationCurrent,
		BasisAt: now, EffectiveAt: now}
	client := &http.Client{Timeout: time.Second, Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Scheme != "https" || request.Header.Get("Authorization") != "" {
			t.Fatalf("mTLS request used unsafe transport authority: scheme=%q authorization=%q", request.URL.Scheme, request.Header.Get("Authorization"))
		}
		return recordResponse(t, event, now), nil
	})}
	control, err := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: "https://control.example", ExpectedOrganizationID: "org-001",
		Client: client, Authentication: HTTPAuthenticationMTLS})
	if err != nil {
		t.Fatal(err)
	}
	result, err := control.Reconcile(t.Context())
	if err != nil || !result.Transitioned || result.State != discovery.VisibilityCurrent {
		t.Fatalf("mTLS transition result=%+v error=%v", result, err)
	}
}

func recordResponse(t *testing.T, event discovery.LifecycleEvent, recordedAt time.Time) *http.Response {
	t.Helper()
	digest, err := discovery.DigestLifecycleEvent(event)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(discovery.LifecycleEventRecord{Event: event, Digest: digest, RecordedAt: recordedAt, RecordedBy: discovery.LifecycleSystemActorID})
	if err != nil {
		t.Fatal(err)
	}
	return response(http.StatusOK, "application/json", string(body))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func response(status int, contentType, body string) *http.Response {
	header := make(http.Header)
	if contentType != "" {
		header.Set("Content-Type", contentType)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}
