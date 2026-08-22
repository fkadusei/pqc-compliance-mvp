package vaultkvv2

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func TestResolverUsesCertAuthTokenAndExactKVVersion(t *testing.T) {
	now := time.Date(2026, time.August, 22, 12, 0, 0, 0, time.UTC)
	secret := []byte("0123456789abcdef0123456789abcdef")
	var loginCount, secretCount atomic.Int64
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch request.URL.Path {
		case "/v1/auth/pqcscan-cert/login":
			loginCount.Add(1)
			body, _ := io.ReadAll(request.Body)
			if request.Method != http.MethodPost || string(body) != `{"name":"pqcscan-api"}` || request.Header.Get("X-Vault-Token") != "" {
				t.Fatal("invalid certificate login request")
			}
			return jsonResponse(http.StatusOK, `{"auth":{"client_token":"vault-token-canary-0000000001","lease_duration":300}}`), nil
		case "/v1/secret/data/github/main":
			secretCount.Add(1)
			if request.Method != http.MethodGet || request.URL.Query().Get("version") != "7" ||
				request.Header.Get("X-Vault-Token") != "vault-token-canary-0000000001" {
				t.Fatal("invalid KV v2 read request")
			}
			return jsonResponse(http.StatusOK, `{"data":{"data":{"secret_base64":"`+base64.StdEncoding.EncodeToString(secret)+`"},"metadata":{"version":7,"destroyed":false,"deletion_time":""}}}`), nil
		default:
			t.Fatalf("unexpected Vault path %s", request.URL.Path)
			return nil, nil
		}
	})
	resolver, err := New(testConfig(), transport, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resolver.Destroy)
	first, err := resolver.ResolveWebhookSecret(t.Context(), "vaultkvv2://github-main/v7")
	if err != nil || string(first) != string(secret) {
		t.Fatalf("first secret=%q error=%v", first, err)
	}
	first[0] = 'x'
	second, err := resolver.ResolveWebhookSecret(t.Context(), "vaultkvv2://github-main/v7")
	if err != nil || string(second) != string(secret) || loginCount.Load() != 1 || secretCount.Load() != 2 {
		t.Fatalf("second secret=%q login=%d read=%d error=%v", second, loginCount.Load(), secretCount.Load(), err)
	}
	zero(first)
	zero(second)
}

func TestResolverCoalescesLoginAndRefreshesBeforeExpiry(t *testing.T) {
	now := time.Date(2026, time.August, 22, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	current := now
	var loginCount atomic.Int64
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/v1/auth/pqcscan-cert/login" {
			loginCount.Add(1)
			return jsonResponse(http.StatusOK, `{"auth":{"client_token":"vault-token-canary-0000000001","lease_duration":60}}`), nil
		}
		return jsonResponse(http.StatusOK, validSecretResponse(7)), nil
	})
	resolver, err := New(testConfig(), transport, func() time.Time { mu.Lock(); defer mu.Unlock(); return current })
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Destroy()
	var wait sync.WaitGroup
	for range 20 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			secret, resolveErr := resolver.ResolveWebhookSecret(context.Background(), "vaultkvv2://github-main/v7")
			if resolveErr != nil {
				t.Errorf("concurrent resolve: %v", resolveErr)
			}
			zero(secret)
		}()
	}
	wait.Wait()
	if loginCount.Load() != 1 {
		t.Fatalf("login count=%d want=1", loginCount.Load())
	}
	mu.Lock()
	current = current.Add(56 * time.Second)
	mu.Unlock()
	secret, err := resolver.ResolveWebhookSecret(t.Context(), "vaultkvv2://github-main/v7")
	zero(secret)
	if err != nil || loginCount.Load() != 2 {
		t.Fatalf("refresh login count=%d error=%v", loginCount.Load(), err)
	}
}

func TestResolverFailsClosedWithoutProviderDetail(t *testing.T) {
	canary := "SECRET-PROVIDER-CANARY"
	for name, transport := range map[string]http.RoundTripper{
		"login error": roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New(canary) }),
		"login status": roundTripFunc(func(*http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusForbidden, `{"errors":["`+canary+`"]}`), nil
		}),
		"wrong version": loginThenSecret(t, `{"data":{"data":{"secret_base64":"`+testSecretBase64()+`"},"metadata":{"version":8,"destroyed":false,"deletion_time":""}}}`),
		"destroyed":     loginThenSecret(t, `{"data":{"data":{"secret_base64":"`+testSecretBase64()+`"},"metadata":{"version":7,"destroyed":true,"deletion_time":""}}}`),
		"extra field":   loginThenSecret(t, `{"data":{"data":{"secret_base64":"`+testSecretBase64()+`","other":"`+canary+`"},"metadata":{"version":7,"destroyed":false,"deletion_time":""}}}`),
		"duplicate key": loginThenSecret(t, `{"data":{"data":{"secret_base64":"`+testSecretBase64()+`","secret_base64":"`+testSecretBase64()+`"},"metadata":{"version":7,"destroyed":false,"deletion_time":""}}}`),
		"bad material":  loginThenSecret(t, `{"data":{"data":{"secret_base64":"short"},"metadata":{"version":7,"destroyed":false,"deletion_time":""}}}`),
	} {
		t.Run(name, func(t *testing.T) {
			resolver, err := New(testConfig(), transport, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Destroy()
			_, err = resolver.ResolveWebhookSecret(t.Context(), "vaultkvv2://github-main/v7")
			if !errors.Is(err, discovery.ErrWebhookSecretUnavailable) || strings.Contains(err.Error(), canary) {
				t.Fatalf("closed error=%v", err)
			}
		})
	}
	resolver, err := New(testConfig(), roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unknown reference reached provider")
		return nil, nil
	}), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Destroy()
	if _, err := resolver.ResolveWebhookSecret(t.Context(), "vaultkvv2://unknown/v1"); !errors.Is(err, discovery.ErrWebhookSecretUnavailable) {
		t.Fatalf("unknown reference error=%v", err)
	}
}

func TestResolverInvalidatesDeniedTokenAndDestroyClearsCache(t *testing.T) {
	var loginCount, readCount atomic.Int64
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/v1/auth/pqcscan-cert/login" {
			loginCount.Add(1)
			return jsonResponse(http.StatusOK, `{"auth":{"client_token":"vault-token-canary-0000000001","lease_duration":300}}`), nil
		}
		if readCount.Add(1) == 1 {
			return jsonResponse(http.StatusForbidden, `{"errors":["denied"]}`), nil
		}
		return jsonResponse(http.StatusOK, validSecretResponse(7)), nil
	})
	resolver, err := New(testConfig(), transport, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.ResolveWebhookSecret(t.Context(), "vaultkvv2://github-main/v7"); !errors.Is(err, discovery.ErrWebhookSecretUnavailable) {
		t.Fatalf("denied token error=%v", err)
	}
	secret, err := resolver.ResolveWebhookSecret(t.Context(), "vaultkvv2://github-main/v7")
	zero(secret)
	if err != nil || loginCount.Load() != 2 {
		t.Fatalf("reauth login=%d error=%v", loginCount.Load(), err)
	}
	resolver.Destroy()
	if len(resolver.token.value) != 0 || !resolver.token.expiresAt.IsZero() {
		t.Fatal("destroy retained cached token")
	}
}

func TestResolverConfigurationIsClosed(t *testing.T) {
	valid := testConfig()
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("unused") })
	mutations := map[string]func(*Config){
		"plaintext remote":  func(config *Config) { config.BaseURL = "http://example.com" },
		"path base":         func(config *Config) { config.BaseURL = "https://vault.example/v1" },
		"query base":        func(config *Config) { config.BaseURL = "https://vault.example?token=x" },
		"unsafe mount":      func(config *Config) { config.Mappings[0].Mount = "../secret" },
		"unsafe path":       func(config *Config) { config.Mappings[0].Path = "github/../admin" },
		"duplicate":         func(config *Config) { config.Mappings = append(config.Mappings, config.Mappings[0]) },
		"version zero":      func(config *Config) { config.Mappings[0].Version = 0 },
		"missing transport": func(config *Config) { _ = config },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			config := valid
			config.Mappings = append([]Mapping(nil), valid.Mappings...)
			mutate(&config)
			candidateTransport := http.RoundTripper(transport)
			if name == "missing transport" {
				candidateTransport = nil
			}
			if _, err := New(config, candidateTransport, time.Now); err == nil {
				t.Fatal("unsafe Vault resolver configuration accepted")
			}
		})
	}
	loopback := valid
	loopback.BaseURL = "http://127.0.0.1:8200"
	loopback.AllowPlaintextLoopback = true
	if _, err := New(loopback, transport, time.Now); err != nil {
		t.Fatalf("explicit loopback evaluation rejected: %v", err)
	}
}

func testConfig() Config {
	return Config{BaseURL: "https://vault.example", AuthMount: "pqcscan-cert", Role: "pqcscan-api",
		Mappings:       []Mapping{{Reference: "vaultkvv2://github-main/v7", Mount: "secret", Path: "github/main", Field: "secret_base64", Version: 7}},
		RequestTimeout: 2 * time.Second, MaximumResponseBytes: DefaultMaximumResponseBytes, TokenRefreshBefore: 5 * time.Second}
}

func loginThenSecret(t *testing.T, secretResponse string) http.RoundTripper {
	t.Helper()
	return roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/v1/auth/pqcscan-cert/login" {
			return jsonResponse(http.StatusOK, `{"auth":{"client_token":"vault-token-canary-0000000001","lease_duration":300}}`), nil
		}
		return jsonResponse(http.StatusOK, secretResponse), nil
	})
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

func validSecretResponse(version int) string {
	return `{"data":{"data":{"secret_base64":"` + testSecretBase64() + `"},"metadata":{"version":` +
		strconv.Itoa(version) + `,"destroyed":false,"deletion_time":""}}}`
}

func testSecretBase64() string {
	return base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}
