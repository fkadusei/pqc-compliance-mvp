package vaulttransitkv

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

type transitValue struct {
	plaintext string
	aad       string
}

type fakeVault struct {
	mu              sync.Mutex
	records         map[string]vaultRecord
	transit         map[string]transitValue
	counter         uint64
	loginCount      atomic.Int64
	requestCount    atomic.Int64
	kvRequestBodies [][]byte
}

func newFakeVault() *fakeVault {
	return &fakeVault{records: map[string]vaultRecord{}, transit: map[string]transitValue{}}
}

func (vault *fakeVault) RoundTrip(request *http.Request) (*http.Response, error) {
	vault.requestCount.Add(1)
	if request.URL.Scheme != "https" || request.URL.Host != "vault.example" || request.URL.RawQuery != "" ||
		request.Header.Get("Accept") != "application/json" {
		return nil, errors.New("unexpected request authority")
	}
	if request.URL.Path == "/v1/auth/pqcscan-cert/login" {
		vault.loginCount.Add(1)
		body, _ := io.ReadAll(request.Body)
		if request.Method != http.MethodPost || request.Header.Get("X-Vault-Token") != "" ||
			request.Header.Get("Content-Type") != "application/json" || string(body) != `{"name":"pqcscan-web"}` {
			return nil, errors.New("invalid certificate login")
		}
		return jsonResponse(http.StatusOK, `{"request_id":"safe","auth":{"client_token":"vault-memory-token-000000000001","accessor":"ignored","lease_duration":300,"renewable":true,"policies":["default","pqcscan-web-custody"],"token_policies":["pqcscan-web-custody","default"],"token_type":"service"}}`), nil
	}
	if request.Header.Get("X-Vault-Token") != "vault-memory-token-000000000001" {
		return jsonResponse(http.StatusForbidden, `{"errors":["denied"]}`), nil
	}
	switch request.URL.Path {
	case "/v1/transit/keys/pqcscan-web-material":
		return jsonResponse(http.StatusOK, `{"data":{"type":"aes256-gcm96","derived":false,"exportable":false,"allow_plaintext_backup":false,"deletion_allowed":false,"supports_encryption":true,"supports_decryption":true,"keys":{"1":1}}}`), nil
	case "/v1/secret/config":
		return jsonResponse(http.StatusOK, `{"data":{"max_versions":1,"cas_required":true,"delete_version_after":"0s"}}`), nil
	case "/v1/transit/encrypt/pqcscan-web-material":
		return vault.encrypt(request)
	case "/v1/transit/decrypt/pqcscan-web-material":
		return vault.decrypt(request)
	}
	if strings.HasPrefix(request.URL.Path, "/v1/secret/data/pqcscan/web/") {
		return vault.data(request)
	}
	if strings.HasPrefix(request.URL.Path, "/v1/secret/metadata/pqcscan/web/") {
		return vault.metadata(request)
	}
	return nil, errors.New("unexpected Vault endpoint")
}

func (vault *fakeVault) encrypt(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodPost {
		return jsonResponse(http.StatusMethodNotAllowed, `{}`), nil
	}
	var input struct {
		Plaintext      string `json:"plaintext"`
		AssociatedData string `json:"associated_data"`
	}
	if decodeStrictRequest(request, &input) != nil || input.Plaintext == "" || input.AssociatedData == "" {
		return jsonResponse(http.StatusBadRequest, `{"errors":["invalid"]}`), nil
	}
	vault.mu.Lock()
	defer vault.mu.Unlock()
	vault.counter++
	ciphertext := "vault:v1:" + base64.StdEncoding.EncodeToString([]byte("ciphertext-"+strconv.FormatUint(vault.counter, 10)))
	vault.transit[ciphertext] = transitValue{plaintext: input.Plaintext, aad: input.AssociatedData}
	return jsonResponse(http.StatusOK, `{"data":{"ciphertext":"`+ciphertext+`"},"request_id":"safe"}`), nil
}

func (vault *fakeVault) decrypt(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodPost {
		return jsonResponse(http.StatusMethodNotAllowed, `{}`), nil
	}
	var input struct {
		Ciphertext     string `json:"ciphertext"`
		AssociatedData string `json:"associated_data"`
	}
	if decodeStrictRequest(request, &input) != nil {
		return jsonResponse(http.StatusBadRequest, `{"errors":["invalid"]}`), nil
	}
	vault.mu.Lock()
	value, found := vault.transit[input.Ciphertext]
	vault.mu.Unlock()
	if !found || value.aad != input.AssociatedData {
		return jsonResponse(http.StatusBadRequest, `{"errors":["invalid ciphertext"]}`), nil
	}
	return jsonResponse(http.StatusOK, `{"data":{"plaintext":"`+value.plaintext+`"}}`), nil
}

func (vault *fakeVault) data(request *http.Request) (*http.Response, error) {
	vault.mu.Lock()
	defer vault.mu.Unlock()
	switch request.Method {
	case http.MethodPost:
		body, _ := io.ReadAll(request.Body)
		vault.kvRequestBodies = append(vault.kvRequestBodies, append([]byte(nil), body...))
		var input struct {
			Data    vaultRecord `json:"data"`
			Options struct {
				CAS int `json:"cas"`
			} `json:"options"`
		}
		if decodeStrictBytes(body, &input) != nil || input.Options.CAS != 0 {
			return jsonResponse(http.StatusBadRequest, `{"errors":["invalid"]}`), nil
		}
		if _, exists := vault.records[request.URL.Path]; exists {
			return jsonResponse(http.StatusBadRequest, `{"errors":["check-and-set parameter did not match"]}`), nil
		}
		vault.records[request.URL.Path] = input.Data
		return jsonResponse(http.StatusOK, `{"data":{"created_time":"2026-09-14T00:00:00Z","custom_metadata":null,"deletion_time":"","destroyed":false,"version":1}}`), nil
	case http.MethodGet:
		record, exists := vault.records[request.URL.Path]
		if !exists {
			return jsonResponse(http.StatusNotFound, `{"errors":[]}`), nil
		}
		encoded, _ := json.Marshal(record)
		return jsonResponse(http.StatusOK, `{"data":{"data":`+string(encoded)+`,"metadata":{"created_time":"2026-09-14T00:00:00Z","custom_metadata":null,"deletion_time":"","destroyed":false,"version":1}},"request_id":"safe"}`), nil
	default:
		return jsonResponse(http.StatusMethodNotAllowed, `{}`), nil
	}
}

func (vault *fakeVault) metadata(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodDelete {
		return jsonResponse(http.StatusMethodNotAllowed, `{}`), nil
	}
	dataPath := strings.Replace(request.URL.Path, "/metadata/", "/data/", 1)
	vault.mu.Lock()
	defer vault.mu.Unlock()
	if _, exists := vault.records[dataPath]; !exists {
		return jsonResponse(http.StatusNotFound, `{"errors":[]}`), nil
	}
	delete(vault.records, dataPath)
	return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func TestIntentCustodyEncryptsBindsAndConsumesOnce(t *testing.T) {
	now := canonicalTestTime()
	vault := newFakeVault()
	store := newTestStore(t, vault, now)
	defer store.Destroy()
	intent := testIntent(t, now)
	authority, err := webaccess.IntentMaterialAuthority(testIntentScope(), intent)
	if err != nil {
		t.Fatal(err)
	}
	material, _ := webaccess.IntentMaterialFromIntent(intent)
	reference := webaccess.AuthenticationIntentCustodyReference{Adapter: AdapterName,
		Value: "auth-intent:" + authority.StateDigest.Value, Version: 1}
	if err := store.Put(t.Context(), authority, reference, material); err != nil {
		t.Fatal(err)
	}
	assertKVHasNoMaterial(t, vault, intent.Nonce.Reveal(), intent.CodeVerifier.Reveal())
	reconstructed := newTestStore(t, vault, now.Add(time.Minute))
	defer reconstructed.Destroy()
	consumed, err := reconstructed.Take(t.Context(), authority, reference)
	if err != nil || consumed.RevealNonce() != intent.Nonce.Reveal() || consumed.RevealCodeVerifier() != intent.CodeVerifier.Reveal() {
		t.Fatalf("consumed=%v error=%v", consumed, err)
	}
	if _, err := reconstructed.Take(t.Context(), authority, reference); !errors.Is(err, webaccess.ErrNotFound) {
		t.Fatalf("second take error=%v", err)
	}
	if vault.loginCount.Load() != 2 {
		t.Fatalf("login count=%d want=2 reconstructed clients", vault.loginCount.Load())
	}
}

func TestSessionCustodyValidatesLoadsAndDeletes(t *testing.T) {
	now := canonicalTestTime()
	vault := newFakeVault()
	base := newTestStore(t, vault, now)
	sessions, err := NewSessionStore(base)
	if err != nil {
		t.Fatal(err)
	}
	defer base.Destroy()
	authority, reference, bundle := testSession(t, now)
	if err := sessions.Put(t.Context(), authority, reference, bundle); err != nil {
		t.Fatal(err)
	}
	assertKVHasNoMaterial(t, vault, bundle.AccessToken.Reveal(), bundle.RefreshToken.Reveal())
	if err := sessions.Validate(t.Context(), authority, reference, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	loaded, err := sessions.Load(t.Context(), authority, reference, now.Add(time.Minute))
	if err != nil || loaded.AccessToken.Reveal() != bundle.AccessToken.Reveal() ||
		loaded.RefreshToken.Reveal() != bundle.RefreshToken.Reveal() {
		t.Fatalf("loaded=%v error=%v", loaded, err)
	}
	mutations := map[string]func(*webaccess.SessionTokenMaterialAuthority){
		"organization": func(value *webaccess.SessionTokenMaterialAuthority) {
			value.Scope.OrganizationID = "org-002"
			value.Session.OrganizationID = "org-002"
		},
		"plane": func(value *webaccess.SessionTokenMaterialAuthority) {
			value.Scope.AccessPlane = webaccess.AuthenticationPlaneAdministration
		},
		"origin": func(value *webaccess.SessionTokenMaterialAuthority) {
			value.Scope.BrowserOrigin = "https://other.example.test"
		},
		"provider": func(value *webaccess.SessionTokenMaterialAuthority) {
			value.Scope.ProviderID = "oidc-other"
			value.Session.ProviderID = "oidc-other"
		},
		"token type": func(value *webaccess.SessionTokenMaterialAuthority) { value.TokenType = "DPoP" },
	}
	for name, mutate := range mutations {
		changed := authority.DefensiveCopy()
		mutate(&changed)
		if err := sessions.Validate(t.Context(), changed, reference, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrForbidden) {
			t.Fatalf("%s substituted authority error=%v", name, err)
		}
	}
	if err := sessions.Delete(t.Context(), authority, reference); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Load(t.Context(), authority, reference, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrNotFound) {
		t.Fatalf("deleted load error=%v", err)
	}
}

func TestSessionValidationDetectsCiphertextSubstitution(t *testing.T) {
	now := canonicalTestTime()
	vault := newFakeVault()
	base := newTestStore(t, vault, now)
	sessions, _ := NewSessionStore(base)
	authority, reference, bundle := testSession(t, now)
	if err := sessions.Put(t.Context(), authority, reference, bundle); err != nil {
		t.Fatal(err)
	}
	path := "/v1/secret/data/pqcscan/web/session-tokens/" + authority.Session.SessionKey.Value
	vault.mu.Lock()
	record := vault.records[path]
	record.Ciphertext = "vault:v1:" + base64.StdEncoding.EncodeToString([]byte("unknown"))
	vault.records[path] = record
	vault.mu.Unlock()
	if err := sessions.Validate(t.Context(), authority, reference, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("substituted ciphertext error=%v", err)
	}
}

func TestConcurrentCreateHasOneWinner(t *testing.T) {
	now := canonicalTestTime()
	vault := newFakeVault()
	store := newTestStore(t, vault, now)
	intent := testIntent(t, now)
	authority, _ := webaccess.IntentMaterialAuthority(testIntentScope(), intent)
	material, _ := webaccess.IntentMaterialFromIntent(intent)
	reference := webaccess.AuthenticationIntentCustodyReference{Adapter: AdapterName,
		Value: "auth-intent:" + authority.StateDigest.Value, Version: 1}
	errorsFound := make(chan error, 2)
	for range 2 {
		go func() { errorsFound <- store.Put(context.Background(), authority, reference, material) }()
	}
	var success, conflict int
	for range 2 {
		switch err := <-errorsFound; {
		case err == nil:
			success++
		case errors.Is(err, webaccess.ErrConflict):
			conflict++
		default:
			t.Fatalf("unexpected create error=%v", err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("success=%d conflict=%d", success, conflict)
	}
}

func TestWrongReferencesAndExpiredUseFailBeforeVault(t *testing.T) {
	now := canonicalTestTime()
	vault := newFakeVault()
	store := newTestStore(t, vault, now)
	intent := testIntent(t, now)
	authority, _ := webaccess.IntentMaterialAuthority(testIntentScope(), intent)
	material, _ := webaccess.IntentMaterialFromIntent(intent)
	bad := webaccess.AuthenticationIntentCustodyReference{Adapter: AdapterName, Value: "auth-intent:wrong", Version: 1}
	before := vault.requestCount.Load()
	if err := store.Put(t.Context(), authority, bad, material); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("bad intent reference error=%v", err)
	}
	if vault.requestCount.Load() != before {
		t.Fatal("invalid intent reached Vault")
	}
	sessions, _ := NewSessionStore(store)
	sessionAuthority, reference, _ := testSession(t, now)
	if err := sessions.Validate(t.Context(), sessionAuthority, reference, sessionAuthority.TokenExpiresAt); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("expired validation error=%v", err)
	}
	if vault.requestCount.Load() != before {
		t.Fatal("expired session reached Vault")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sessions.Validate(cancelled, sessionAuthority, reference, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("cancelled validation error=%v", err)
	}
	if vault.requestCount.Load() != before {
		t.Fatal("cancelled session reached Vault")
	}
}

func TestMaterialOperationsRequireSuccessfulPreflight(t *testing.T) {
	store, err := New(testConfig(), newFakeVault(), func() time.Time { return canonicalTestTime() })
	if err != nil {
		t.Fatal(err)
	}
	intent := testIntent(t, canonicalTestTime())
	authority, _ := webaccess.IntentMaterialAuthority(testIntentScope(), intent)
	material, _ := webaccess.IntentMaterialFromIntent(intent)
	reference := webaccess.AuthenticationIntentCustodyReference{Adapter: AdapterName,
		Value: "auth-intent:" + authority.StateDigest.Value, Version: 1}
	if err := store.Put(t.Context(), authority, reference, material); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("operation before preflight error=%v", err)
	}
}

func TestMaterialOperationsCloseWhenPreflightBecomesStale(t *testing.T) {
	current := canonicalTestTime()
	vault := newFakeVault()
	config := testConfig()
	config.MaximumPreflightAge = 5 * time.Second
	store, err := New(config, vault, func() time.Time { return current })
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Preflight(t.Context()); err != nil {
		t.Fatal(err)
	}
	intent := testIntent(t, current)
	authority, _ := webaccess.IntentMaterialAuthority(testIntentScope(), intent)
	material, _ := webaccess.IntentMaterialFromIntent(intent)
	reference := webaccess.AuthenticationIntentCustodyReference{Adapter: AdapterName,
		Value: "auth-intent:" + authority.StateDigest.Value, Version: 1}
	current = current.Add(5 * time.Second)
	before := vault.requestCount.Load()
	if err := store.Put(t.Context(), authority, reference, material); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("stale preflight error=%v", err)
	}
	if vault.requestCount.Load() != before {
		t.Fatal("stale preflight reached Vault")
	}
}

func TestDestroyIsTerminalAndClearsReadinessAndToken(t *testing.T) {
	store := newTestStore(t, newFakeVault(), canonicalTestTime())
	store.Destroy()
	store.Destroy()
	if !store.destroyed || store.isReady() || len(store.token.value) != 0 || !store.profileValidUntil.IsZero() {
		t.Fatal("destroy retained adapter authority")
	}
	if err := store.Preflight(t.Context()); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("preflight after destroy error=%v", err)
	}
}

func TestPreflightRetainsFreshAuthorityWhileCheckingAndClosesOnFailure(t *testing.T) {
	base := newFakeVault()
	var block, fail atomic.Bool
	entered, release := make(chan struct{}, 1), make(chan struct{})
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/v1/transit/keys/pqcscan-web-material" && block.Load() {
			entered <- struct{}{}
			<-release
		}
		if request.URL.Path == "/v1/transit/keys/pqcscan-web-material" && fail.Load() {
			return jsonResponse(http.StatusOK, `{"data":{"type":"chacha20-poly1305","derived":false,"exportable":false,"allow_plaintext_backup":false,"deletion_allowed":false,"supports_encryption":true,"supports_decryption":true}}`), nil
		}
		return base.RoundTrip(request)
	})
	store := newTestStore(t, transport, canonicalTestTime())
	block.Store(true)
	done := make(chan error, 1)
	go func() { done <- store.Preflight(context.Background()) }()
	<-entered
	if !store.isReady() {
		t.Fatal("fresh profile authority closed during successful refresh")
	}
	close(release)
	if err := <-done; err != nil || !store.isReady() {
		t.Fatalf("refresh error=%v ready=%t", err, store.isReady())
	}
	block.Store(false)
	fail.Store(true)
	if err := store.Preflight(t.Context()); !errors.Is(err, webaccess.ErrUnavailable) || store.isReady() {
		t.Fatalf("failed refresh error=%v ready=%t", err, store.isReady())
	}
}

func TestProviderErrorsAreClosedAndTokenIsInvalidated(t *testing.T) {
	canary := "RAW-VAULT-ERROR-CANARY"
	var attempts atomic.Int64
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/v1/auth/pqcscan-cert/login" {
			return jsonResponse(http.StatusOK, validLoginResponse()), nil
		}
		if request.URL.Path == "/v1/transit/keys/pqcscan-web-material" {
			return jsonResponse(http.StatusOK, `{"data":{"type":"aes256-gcm96","derived":false,"exportable":false,"allow_plaintext_backup":false,"deletion_allowed":false,"supports_encryption":true,"supports_decryption":true}}`), nil
		}
		if request.URL.Path == "/v1/secret/config" {
			return jsonResponse(http.StatusOK, `{"data":{"max_versions":1,"cas_required":true}}`), nil
		}
		attempts.Add(1)
		return jsonResponse(http.StatusForbidden, `{"errors":["`+canary+`"]}`), nil
	})
	store, err := New(testConfig(), transport, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Preflight(t.Context()); err != nil {
		t.Fatal(err)
	}
	intent := testIntent(t, canonicalTestTime())
	authority, _ := webaccess.IntentMaterialAuthority(testIntentScope(), intent)
	material, _ := webaccess.IntentMaterialFromIntent(intent)
	reference := webaccess.AuthenticationIntentCustodyReference{Adapter: AdapterName,
		Value: "auth-intent:" + authority.StateDigest.Value, Version: 1}
	err = store.Put(t.Context(), authority, reference, material)
	if !errors.Is(err, webaccess.ErrUnavailable) || strings.Contains(err.Error(), canary) || len(store.token.value) != 0 || attempts.Load() != 1 {
		t.Fatalf("closed error=%v cached-token=%d attempts=%d", err, len(store.token.value), attempts.Load())
	}
}

func TestPreflightRejectsWrongCryptographicOrStorageProfile(t *testing.T) {
	for name, response := range map[string]string{
		"wrong algorithm": `{"data":{"type":"chacha20-poly1305","derived":false,"exportable":false,"allow_plaintext_backup":false,"deletion_allowed":false,"supports_encryption":true,"supports_decryption":true}}`,
		"exportable":      `{"data":{"type":"aes256-gcm96","derived":false,"exportable":true,"allow_plaintext_backup":false,"deletion_allowed":false,"supports_encryption":true,"supports_decryption":true}}`,
		"backup allowed":  `{"data":{"type":"aes256-gcm96","derived":false,"exportable":false,"allow_plaintext_backup":true,"deletion_allowed":false,"supports_encryption":true,"supports_decryption":true}}`,
	} {
		t.Run(name, func(t *testing.T) {
			transport := preflightTransport(response, `{"data":{"max_versions":1,"cas_required":true}}`)
			store, err := New(testConfig(), transport, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Preflight(t.Context()); !errors.Is(err, webaccess.ErrUnavailable) || store.isReady() {
				t.Fatalf("preflight error=%v ready=%t", err, store.isReady())
			}
		})
	}
	transport := preflightTransport(`{"data":{"type":"aes256-gcm96","derived":false,"exportable":false,"allow_plaintext_backup":false,"deletion_allowed":false,"supports_encryption":true,"supports_decryption":true}}`,
		`{"data":{"max_versions":2,"cas_required":false}}`)
	store, err := New(testConfig(), transport, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Preflight(t.Context()); !errors.Is(err, webaccess.ErrUnavailable) || store.isReady() {
		t.Fatalf("unsafe KV preflight error=%v ready=%t", err, store.isReady())
	}
	wrongPolicy := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/v1/auth/pqcscan-cert/login" {
			return jsonResponse(http.StatusOK, `{"auth":{"client_token":"vault-memory-token-000000000001","lease_duration":300,"policies":["default","too-broad"],"token_policies":["default","too-broad"],"token_type":"service"}}`), nil
		}
		return nil, errors.New("wrong policy reached protected Vault endpoint")
	})
	store, err = New(testConfig(), wrongPolicy, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Preflight(t.Context()); !errors.Is(err, webaccess.ErrUnavailable) || store.isReady() {
		t.Fatalf("wrong token policy error=%v ready=%t", err, store.isReady())
	}
}

func TestConfigurationRejectsMutableOrInsecureAuthority(t *testing.T) {
	valid := testConfig()
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("unused") })
	mutations := map[string]func(*Config){
		"plaintext":        func(config *Config) { config.BaseURL = "http://127.0.0.1:8200" },
		"base path":        func(config *Config) { config.BaseURL = "https://vault.example/v1" },
		"base query":       func(config *Config) { config.BaseURL = "https://vault.example?token=secret" },
		"unsafe auth":      func(config *Config) { config.AuthMount = "../auth" },
		"unsafe transit":   func(config *Config) { config.TransitKey = "key/other" },
		"unsafe prefix":    func(config *Config) { config.KVPathPrefix = "pqcscan/../admin" },
		"short timeout":    func(config *Config) { config.RequestTimeout = time.Millisecond },
		"large response":   func(config *Config) { config.MaximumResponseBytes = 5 << 20 },
		"long preflight":   func(config *Config) { config.MaximumPreflightAge = 6 * time.Minute },
		"unsorted policy":  func(config *Config) { config.ExpectedTokenPolicies = []string{"pqcscan-web-custody", "default"} },
		"duplicate policy": func(config *Config) { config.ExpectedTokenPolicies = []string{"default", "default"} },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			config := valid
			mutate(&config)
			if _, err := New(config, transport, time.Now); err == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
	if _, err := New(valid, nil, time.Now); err == nil {
		t.Fatal("missing transport accepted")
	}
}

func TestOversizedAndDuplicateProviderResponsesFailClosed(t *testing.T) {
	config := testConfig()
	config.MaximumResponseBytes = 4096
	oversized := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusOK, `{"auth":{"client_token":"`+strings.Repeat("x", 5000)+`","lease_duration":300,"policies":["default","pqcscan-web-custody"],"token_policies":["default","pqcscan-web-custody"],"token_type":"service"}}`), nil
	})
	store, err := New(config, oversized, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Preflight(t.Context()); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("oversized response error=%v", err)
	}
	duplicate := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusOK, `{"auth":{"client_token":"vault-memory-token-000000000001","client_token":"vault-memory-token-000000000002","lease_duration":300,"policies":["default","pqcscan-web-custody"],"token_policies":["default","pqcscan-web-custody"],"token_type":"service"}}`), nil
	})
	store, err = New(testConfig(), duplicate, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Preflight(t.Context()); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("duplicate response error=%v", err)
	}
}

func newTestStore(t *testing.T, transport http.RoundTripper, now time.Time) *Store {
	t.Helper()
	store, err := New(testConfig(), transport, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Preflight(t.Context()); err != nil {
		t.Fatal(err)
	}
	return store
}

func testConfig() Config {
	return Config{BaseURL: "https://vault.example", AuthMount: "pqcscan-cert", Role: "pqcscan-web",
		TransitMount: "transit", TransitKey: "pqcscan-web-material", KVMount: "secret", KVPathPrefix: "pqcscan/web",
		ExpectedTokenPolicies: []string{"default", "pqcscan-web-custody"},
		MaximumPreflightAge:   2 * time.Minute, RequestTimeout: 2 * time.Second,
		MaximumResponseBytes: DefaultMaximumResponseBytes, TokenRefreshBefore: 5 * time.Second}
}

func canonicalTestTime() time.Time { return time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC) }

func testIntentScope() webaccess.AuthenticationIntentScope {
	return webaccess.AuthenticationIntentScope{SchemaVersion: webaccess.SchemaVersion, OrganizationID: "org-001",
		AccessPlane: webaccess.AuthenticationPlaneUser, BrowserOrigin: "https://users.example.test", ProviderID: "oidc-main"}
}

func testIntent(t *testing.T, now time.Time) webaccess.AuthenticationIntent {
	t.Helper()
	state, stateDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	nonce, nonceDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	_, bindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	verifier, challenge, _ := webaccess.IssuePKCE()
	return webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: "oidc-main",
		RequestID: "login-001", CallbackID: "oidc-callback", ReturnRouteID: "portfolio", State: state,
		StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest, LoginBinding: bindingDigest,
		CodeVerifier: verifier, CodeChallenge: challenge, RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
}

func testSession(t *testing.T, now time.Time) (webaccess.SessionTokenMaterialAuthority,
	webaccess.SessionTokenMaterialReference, webaccess.TokenBundle) {
	t.Helper()
	_, digest, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	scope := webaccess.SessionTokenCustodyScope{SchemaVersion: webaccess.SchemaVersion, OrganizationID: "org-001",
		AccessPlane: webaccess.AuthenticationPlaneUser, BrowserOrigin: "https://users.example.test", ProviderID: "oidc-main"}
	custodyAuthority := webaccess.CustodyAuthority{OrganizationID: "org-001", SessionKey: digest, ProviderID: "oidc-main"}
	access, _ := webaccess.NewSensitiveValue("access-token-canary-d4a")
	refresh, _ := webaccess.NewSensitiveValue("refresh-token-canary-d4a")
	bundle := webaccess.TokenBundle{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
		Scopes: []string{"openid", "profile"}, ExpiresAt: now.Add(time.Hour)}
	authority, err := webaccess.NewSessionTokenMaterialAuthority(scope, custodyAuthority, bundle)
	if err != nil {
		t.Fatal(err)
	}
	reference := webaccess.SessionTokenMaterialReference{Adapter: AdapterName,
		Value: "session-token:" + digest.Value, Version: 1}
	return authority, reference, bundle
}

func assertKVHasNoMaterial(t *testing.T, vault *fakeVault, values ...string) {
	t.Helper()
	vault.mu.Lock()
	defer vault.mu.Unlock()
	for _, body := range vault.kvRequestBodies {
		for _, value := range values {
			if value != "" && (bytes.Contains(body, []byte(value)) || bytes.Contains(body, []byte(base64.StdEncoding.EncodeToString([]byte(value))))) {
				t.Fatal("KV request retained confidential material")
			}
		}
	}
}

func decodeStrictRequest(request *http.Request, destination any) error {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return err
	}
	return decodeStrictBytes(body, destination)
}

func decodeStrictBytes(body []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
		Body: io.NopCloser(strings.NewReader(body))}
}

func preflightTransport(keyResponse, kvResponse string) http.RoundTripper {
	return roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch request.URL.Path {
		case "/v1/auth/pqcscan-cert/login":
			return jsonResponse(http.StatusOK, validLoginResponse()), nil
		case "/v1/transit/keys/pqcscan-web-material":
			return jsonResponse(http.StatusOK, keyResponse), nil
		case "/v1/secret/config":
			return jsonResponse(http.StatusOK, kvResponse), nil
		default:
			return nil, errors.New("unexpected endpoint")
		}
	})
}

func validLoginResponse() string {
	return `{"auth":{"client_token":"vault-memory-token-000000000001","lease_duration":300,"policies":["default","pqcscan-web-custody"],"token_policies":["pqcscan-web-custody","default"],"token_type":"service"}}`
}
