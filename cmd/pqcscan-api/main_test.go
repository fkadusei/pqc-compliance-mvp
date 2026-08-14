package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type probePinger struct {
	err   error
	calls *atomic.Int32
}

func (pinger probePinger) PingContext(context.Context) error {
	if pinger.calls != nil {
		pinger.calls.Add(1)
	}
	return pinger.err
}

func TestLoadCredentialsRequiresPrivateRegularFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "credentials.json")
	body := `{"credentials":[{"token":"` + strings.Repeat("a", 32) + `","organization_id":"org-001","subject":"user-001","principal_type":"user","roles":["organization-admin"]}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	credentials, err := loadCredentials(path)
	if err != nil || len(credentials) != 1 || credentials[0].Principal.OrganizationID != "org-001" {
		t.Fatalf("valid credentials rejected: credentials=%+v err=%v", credentials, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCredentials(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("public credentials file accepted: %v", err)
	}
}

func TestLoadCredentialsRejectsUnknownFieldsAndWeakTokens(t *testing.T) {
	for _, body := range []string{
		`{"credentials":[{"token":"short","organization_id":"org-001","subject":"user-001","principal_type":"user","roles":["organization-admin"]}]}`,
		`{"credentials":[],"unexpected":true}`,
	} {
		path := filepath.Join(t.TempDir(), "credentials.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadCredentials(path); err == nil {
			t.Fatalf("invalid credentials accepted: %s", body)
		}
	}
}

func TestValidateListenAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8080", "[::1]:8080"} {
		if err := validateListenAddress(address, false); err != nil {
			t.Fatalf("loopback address %q rejected: %v", address, err)
		}
	}
	if err := validateListenAddress("0.0.0.0:8080", false); err == nil {
		t.Fatal("non-loopback plaintext binding accepted implicitly")
	}
	if err := validateListenAddress("0.0.0.0:8080", true); err != nil {
		t.Fatalf("explicit non-loopback binding rejected: %v", err)
	}
	if err := validateListenAddress("localhost:8080", false); err == nil {
		t.Fatal("hostname listener accepted without explicit trusted-boundary acknowledgement")
	}
}

func TestServiceHealthReadinessAndMetricsAreMinimal(t *testing.T) {
	api := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusTeapot) })
	for _, test := range []struct {
		path       string
		pinger     probePinger
		wantStatus int
		wantBody   string
	}{
		{"/livez", probePinger{err: errors.New("database secret")}, http.StatusOK, `{"status":"live"}`},
		{"/readyz", probePinger{}, http.StatusOK, `{"status":"ready"}`},
		{"/readyz", probePinger{err: errors.New("password=secret")}, http.StatusServiceUnavailable, `{"status":"unavailable"}`},
		{"/metrics", probePinger{}, http.StatusOK, "pqcscan_api_ready 1"},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		response := httptest.NewRecorder()
		newServiceHandler(api, test.pinger).ServeHTTP(response, request)
		if response.Code != test.wantStatus || !strings.Contains(response.Body.String(), test.wantBody) || strings.Contains(response.Body.String(), "secret") {
			t.Fatalf("path=%s status=%d body=%q", test.path, response.Code, response.Body.String())
		}
		if response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("path=%s missing no-store", test.path)
		}
	}
	response := httptest.NewRecorder()
	newServiceHandler(api, probePinger{}).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/readyz", nil))
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsafe probe method status=%d", response.Code)
	}
	var calls atomic.Int32
	cached := newServiceHandler(api, probePinger{calls: &calls})
	for _, path := range []string{"/readyz", "/metrics", "/readyz"} {
		cached.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	if calls.Load() != 1 {
		t.Fatalf("readiness probe amplified database pings: %d", calls.Load())
	}
}
