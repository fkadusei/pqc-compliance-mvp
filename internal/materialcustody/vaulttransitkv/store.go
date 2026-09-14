// Package vaulttransitkv keeps browser authentication intent and session token
// material outside PQCScan persistence. Vault Transit authenticates and
// encrypts the material; Vault KV v2 retains only the resulting ciphertext.
package vaulttransitkv

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

const (
	AdapterName                 = "vault-transit-kv-web-custody"
	ProfileVersion              = "vault-transit-aes256-gcm96-kvv2-v1"
	DefaultMaximumResponseBytes = int64(1 << 20)
	maximumTokenBytes           = 4096
	maximumCiphertextBytes      = 256 << 10
	maximumPlaintextBytes       = 96 << 10
)

const (
	purposeAuthenticationIntent = "AUTHENTICATION_INTENT"
	purposeSessionToken         = "SESSION_TOKEN"
)

var (
	segmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
	prefixPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_/-]{0,255}$`)
	cipherPattern  = regexp.MustCompile(`^vault:v[1-9][0-9]{0,9}:[A-Za-z0-9+/=_-]+$`)
)

// Config contains deployment authority only. Transport must carry the client
// certificate used by Vault's certificate auth method. A static Vault token is
// deliberately not accepted.
type Config struct {
	BaseURL               string
	AuthMount             string
	Role                  string
	TransitMount          string
	TransitKey            string
	KVMount               string
	KVPathPrefix          string
	ExpectedTokenPolicies []string
	MaximumPreflightAge   time.Duration
	RequestTimeout        time.Duration
	MaximumResponseBytes  int64
	TokenRefreshBefore    time.Duration
}

type tokenSnapshot struct {
	value     []byte
	expiresAt time.Time
}

// Store implements both production material-custody contracts. It contains no
// persistent secret state and can be reconstructed between operations.
type Store struct {
	baseURL             *url.URL
	authMount           string
	role                string
	transitMount        string
	transitKey          string
	kvMount             string
	kvPathPrefix        string
	expectedPolicies    []string
	maximumPreflightAge time.Duration
	client              *http.Client
	maximumResponse     int64
	tokenRefreshBefore  time.Duration
	now                 func() time.Time

	mu                sync.Mutex
	token             tokenSnapshot
	profileValidUntil time.Time
	destroyed         bool
}

func New(config Config, transport http.RoundTripper, now func() time.Time) (*Store, error) {
	baseURL, err := validateConfig(config, transport, now)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: transport, Timeout: config.RequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Store{baseURL: baseURL, authMount: config.AuthMount, role: config.Role,
		transitMount: config.TransitMount, transitKey: config.TransitKey, kvMount: config.KVMount,
		kvPathPrefix: strings.TrimSuffix(config.KVPathPrefix, "/"), expectedPolicies: append([]string(nil), config.ExpectedTokenPolicies...),
		maximumPreflightAge: config.MaximumPreflightAge, client: client,
		maximumResponse: config.MaximumResponseBytes, tokenRefreshBefore: config.TokenRefreshBefore, now: now}, nil
}

func (*Store) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: AdapterName, Class: webaccess.ClassProduction}
}

func (store *Store) MaximumPreflightAge() time.Duration {
	if store == nil {
		return 0
	}
	return store.maximumPreflightAge
}

func (store *Store) Ready() bool {
	return store != nil && store.isReady()
}

func (store *Store) Destroy() {
	if store == nil {
		return
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	zero(store.token.value)
	store.token = tokenSnapshot{}
	store.profileValidUntil = time.Time{}
	store.destroyed = true
}

// Preflight verifies the exact Vault cryptographic and storage profile before
// this adapter can handle confidential material. A later supervisor repeats
// this check to drive deployment readiness.
func (store *Store) Preflight(ctx context.Context) error {
	if store == nil || ctx == nil || ctx.Err() != nil {
		return closedInputError(ctx)
	}
	if store.isDestroyed() {
		return webaccess.ErrUnavailable
	}
	succeeded := false
	defer func() {
		if !succeeded {
			store.setProfileValidUntil(time.Time{})
		}
	}()
	keyResponse, status, err := store.request(ctx, http.MethodGet,
		store.endpoint("v1/"+store.transitMount+"/keys/"+store.transitKey), nil)
	defer zero(keyResponse)
	if err != nil || status != http.StatusOK {
		return webaccess.ErrUnavailable
	}
	var keyResult struct {
		Data *struct {
			Type                 string `json:"type"`
			Derived              bool   `json:"derived"`
			Exportable           bool   `json:"exportable"`
			AllowPlaintextBackup bool   `json:"allow_plaintext_backup"`
			DeletionAllowed      bool   `json:"deletion_allowed"`
			SupportsEncryption   bool   `json:"supports_encryption"`
			SupportsDecryption   bool   `json:"supports_decryption"`
		} `json:"data"`
	}
	if decodeOne(keyResponse, &keyResult) != nil || keyResult.Data == nil ||
		keyResult.Data.Type != "aes256-gcm96" || keyResult.Data.Derived || keyResult.Data.Exportable ||
		keyResult.Data.AllowPlaintextBackup || keyResult.Data.DeletionAllowed ||
		!keyResult.Data.SupportsEncryption || !keyResult.Data.SupportsDecryption {
		return webaccess.ErrUnavailable
	}
	kvResponse, status, err := store.request(ctx, http.MethodGet,
		store.endpoint("v1/"+store.kvMount+"/config"), nil)
	defer zero(kvResponse)
	if err != nil || status != http.StatusOK {
		return webaccess.ErrUnavailable
	}
	var kvResult struct {
		Data *struct {
			MaximumVersions int  `json:"max_versions"`
			CASRequired     bool `json:"cas_required"`
		} `json:"data"`
	}
	if decodeOne(kvResponse, &kvResult) != nil || kvResult.Data == nil ||
		kvResult.Data.MaximumVersions != 1 || !kvResult.Data.CASRequired {
		return webaccess.ErrUnavailable
	}
	validatedAt := store.now().UTC()
	if validatedAt.IsZero() {
		return webaccess.ErrUnavailable
	}
	if !store.setProfileValidUntil(validatedAt.Add(store.maximumPreflightAge)) {
		return webaccess.ErrUnavailable
	}
	succeeded = true
	return nil
}

func (store *Store) Put(ctx context.Context, authority webaccess.AuthenticationIntentMaterialAuthority,
	reference webaccess.AuthenticationIntentCustodyReference, material webaccess.AuthenticationIntentMaterial) error {
	if store == nil || ctx == nil || ctx.Err() != nil || validateIntentCall(authority, reference) != nil ||
		webaccess.ValidateAuthenticationIntentMaterial(material, authority) != nil {
		return closedInputError(ctx)
	}
	if !store.isReady() {
		return webaccess.ErrUnavailable
	}
	aad, err := marshalIntentAuthority(authority, reference)
	if err != nil {
		return webaccess.ErrInvalidContract
	}
	defer zero(aad)
	plaintext, err := json.Marshal(intentMaterialEnvelope{SchemaVersion: "1.0.0",
		Nonce: material.RevealNonce(), CodeVerifier: material.RevealCodeVerifier()})
	if err != nil || len(plaintext) > maximumPlaintextBytes {
		zero(plaintext)
		return webaccess.ErrInvalidContract
	}
	defer zero(plaintext)
	return store.put(ctx, purposeAuthenticationIntent, intentPath(authority), aad, plaintext)
}

func (store *Store) Take(ctx context.Context, authority webaccess.AuthenticationIntentMaterialAuthority,
	reference webaccess.AuthenticationIntentCustodyReference) (webaccess.AuthenticationIntentMaterial, error) {
	if store == nil || ctx == nil || ctx.Err() != nil || validateIntentCall(authority, reference) != nil {
		return webaccess.AuthenticationIntentMaterial{}, closedInputError(ctx)
	}
	if !store.isReady() {
		return webaccess.AuthenticationIntentMaterial{}, webaccess.ErrUnavailable
	}
	aad, err := marshalIntentAuthority(authority, reference)
	if err != nil {
		return webaccess.AuthenticationIntentMaterial{}, webaccess.ErrInvalidContract
	}
	defer zero(aad)
	plaintext, err := store.take(ctx, purposeAuthenticationIntent, intentPath(authority), aad)
	if err != nil {
		return webaccess.AuthenticationIntentMaterial{}, err
	}
	defer zero(plaintext)
	var envelope intentMaterialEnvelope
	if decodeStrictOne(plaintext, &envelope) != nil || envelope.SchemaVersion != "1.0.0" {
		return webaccess.AuthenticationIntentMaterial{}, webaccess.ErrUnauthenticated
	}
	material, err := webaccess.NewAuthenticationIntentMaterial(envelope.Nonce, envelope.CodeVerifier, authority)
	if err != nil {
		return webaccess.AuthenticationIntentMaterial{}, webaccess.ErrUnauthenticated
	}
	return material, nil
}

func (store *Store) Delete(ctx context.Context, authority webaccess.AuthenticationIntentMaterialAuthority,
	reference webaccess.AuthenticationIntentCustodyReference) error {
	if store == nil || ctx == nil || ctx.Err() != nil || validateIntentCall(authority, reference) != nil {
		return closedInputError(ctx)
	}
	if !store.isReady() {
		return webaccess.ErrUnavailable
	}
	aad, err := marshalIntentAuthority(authority, reference)
	if err != nil {
		return webaccess.ErrInvalidContract
	}
	defer zero(aad)
	return store.delete(ctx, purposeAuthenticationIntent, intentPath(authority), aad)
}

// PutSession stores a token bundle. It is named separately because Go cannot
// overload the intent Put method; SessionStore adapts it to the session
// material-custody interface.
func (store *Store) PutSession(ctx context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference, bundle webaccess.TokenBundle) error {
	if store == nil || ctx == nil || ctx.Err() != nil || validateSessionCall(authority, reference) != nil ||
		webaccess.ValidateTokenBundleForMaterialAuthority(bundle, authority) != nil {
		return closedInputError(ctx)
	}
	if !store.isReady() {
		return webaccess.ErrUnavailable
	}
	aad, err := marshalSessionAuthority(authority, reference)
	if err != nil {
		return webaccess.ErrInvalidContract
	}
	defer zero(aad)
	scopes := append([]string{}, authority.Scopes...)
	plaintext, err := json.Marshal(sessionMaterialEnvelope{SchemaVersion: "1.0.0",
		AccessToken: bundle.AccessToken.Reveal(), RefreshToken: bundle.RefreshToken.Reveal(),
		TokenType: bundle.TokenType, Scopes: scopes, ExpiresAt: bundle.ExpiresAt.Format(time.RFC3339Nano)})
	if err != nil || len(plaintext) > maximumPlaintextBytes {
		zero(plaintext)
		return webaccess.ErrInvalidContract
	}
	defer zero(plaintext)
	return store.put(ctx, purposeSessionToken, sessionPath(authority), aad, plaintext)
}

func (store *Store) ValidateSession(ctx context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference, at time.Time) error {
	if store == nil || ctx == nil || ctx.Err() != nil || validateSessionUse(authority, reference, at) != nil {
		return closedInputError(ctx)
	}
	if !store.isReady() {
		return webaccess.ErrUnavailable
	}
	aad, err := marshalSessionAuthority(authority, reference)
	if err != nil {
		return webaccess.ErrInvalidContract
	}
	defer zero(aad)
	record, err := store.read(ctx, purposeSessionToken, sessionPath(authority), aad)
	if err != nil {
		return err
	}
	plaintext, err := store.decrypt(ctx, record.Ciphertext, aad)
	if err != nil {
		return err
	}
	defer zero(plaintext)
	_, err = decodeSessionMaterial(plaintext, authority)
	return err
}

func (store *Store) LoadSession(ctx context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference, at time.Time) (webaccess.TokenBundle, error) {
	if store == nil || ctx == nil || ctx.Err() != nil || validateSessionUse(authority, reference, at) != nil {
		return webaccess.TokenBundle{}, closedInputError(ctx)
	}
	if !store.isReady() {
		return webaccess.TokenBundle{}, webaccess.ErrUnavailable
	}
	aad, err := marshalSessionAuthority(authority, reference)
	if err != nil {
		return webaccess.TokenBundle{}, webaccess.ErrInvalidContract
	}
	defer zero(aad)
	record, err := store.read(ctx, purposeSessionToken, sessionPath(authority), aad)
	if err != nil {
		return webaccess.TokenBundle{}, err
	}
	plaintext, err := store.decrypt(ctx, record.Ciphertext, aad)
	if err != nil {
		return webaccess.TokenBundle{}, err
	}
	defer zero(plaintext)
	return decodeSessionMaterial(plaintext, authority)
}

func (store *Store) DeleteSession(ctx context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference) error {
	if store == nil || ctx == nil || ctx.Err() != nil || validateSessionCall(authority, reference) != nil {
		return closedInputError(ctx)
	}
	if !store.isReady() {
		return webaccess.ErrUnavailable
	}
	aad, err := marshalSessionAuthority(authority, reference)
	if err != nil {
		return webaccess.ErrInvalidContract
	}
	defer zero(aad)
	return store.delete(ctx, purposeSessionToken, sessionPath(authority), aad)
}

// SessionStore exposes the same Vault client through the session material
// contract without weakening either interface.
type SessionStore struct{ store *Store }

func NewSessionStore(store *Store) (*SessionStore, error) {
	if store == nil {
		return nil, webaccess.ErrInvalidContract
	}
	return &SessionStore{store: store}, nil
}

func (*SessionStore) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: AdapterName, Class: webaccess.ClassProduction}
}
func (store *SessionStore) Put(ctx context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference, bundle webaccess.TokenBundle) error {
	if store == nil || store.store == nil {
		return webaccess.ErrUnavailable
	}
	return store.store.PutSession(ctx, authority, reference, bundle)
}
func (store *SessionStore) Validate(ctx context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference, at time.Time) error {
	if store == nil || store.store == nil {
		return webaccess.ErrUnavailable
	}
	return store.store.ValidateSession(ctx, authority, reference, at)
}
func (store *SessionStore) Load(ctx context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference, at time.Time) (webaccess.TokenBundle, error) {
	if store == nil || store.store == nil {
		return webaccess.TokenBundle{}, webaccess.ErrUnavailable
	}
	return store.store.LoadSession(ctx, authority, reference, at)
}
func (store *SessionStore) Delete(ctx context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference) error {
	if store == nil || store.store == nil {
		return webaccess.ErrUnavailable
	}
	return store.store.DeleteSession(ctx, authority, reference)
}

type vaultRecord struct {
	SchemaVersion  string `json:"schema_version"`
	ProfileVersion string `json:"profile_version"`
	Purpose        string `json:"purpose"`
	Authority      string `json:"authority_base64"`
	Ciphertext     string `json:"ciphertext"`
}

type intentMaterialEnvelope struct {
	SchemaVersion string `json:"schema_version"`
	Nonce         string `json:"nonce"`
	CodeVerifier  string `json:"code_verifier"`
}

type sessionMaterialEnvelope struct {
	SchemaVersion string   `json:"schema_version"`
	AccessToken   string   `json:"access_token"`
	RefreshToken  string   `json:"refresh_token"`
	TokenType     string   `json:"token_type"`
	Scopes        []string `json:"scopes"`
	ExpiresAt     string   `json:"expires_at"`
}

func (store *Store) put(ctx context.Context, purpose, path string, aad, plaintext []byte) error {
	ciphertext, err := store.encrypt(ctx, plaintext, aad)
	if err != nil {
		return err
	}
	record := vaultRecord{SchemaVersion: "1.0.0", ProfileVersion: ProfileVersion, Purpose: purpose,
		Authority: base64.StdEncoding.EncodeToString(aad), Ciphertext: ciphertext}
	body, err := json.Marshal(struct {
		Data    vaultRecord `json:"data"`
		Options struct {
			CAS int `json:"cas"`
		} `json:"options"`
	}{Data: record})
	if err != nil {
		return webaccess.ErrUnavailable
	}
	defer zero(body)
	response, status, err := store.request(ctx, http.MethodPost, store.kvDataEndpoint(path), body)
	defer zero(response)
	if err != nil {
		return err
	}
	if status == http.StatusBadRequest || status == http.StatusConflict {
		return webaccess.ErrConflict
	}
	if status != http.StatusOK {
		return webaccess.ErrUnavailable
	}
	var result struct {
		Data kvWriteMetadata `json:"data"`
	}
	if decodeOne(response, &result) != nil || result.Data.Version != 1 || result.Data.Destroyed || result.Data.DeletionTime != "" {
		return webaccess.ErrUnavailable
	}
	return nil
}

func (store *Store) take(ctx context.Context, purpose, path string, aad []byte) ([]byte, error) {
	record, err := store.read(ctx, purpose, path, aad)
	if err != nil {
		return nil, err
	}
	if err := store.deleteMetadata(ctx, path); err != nil {
		return nil, err
	}
	return store.decrypt(ctx, record.Ciphertext, aad)
}

func (store *Store) delete(ctx context.Context, purpose, path string, aad []byte) error {
	if _, err := store.read(ctx, purpose, path, aad); err != nil {
		return err
	}
	return store.deleteMetadata(ctx, path)
}

func (store *Store) read(ctx context.Context, purpose, path string, aad []byte) (vaultRecord, error) {
	response, status, err := store.request(ctx, http.MethodGet, store.kvDataEndpoint(path), nil)
	defer zero(response)
	if err != nil {
		return vaultRecord{}, err
	}
	if status == http.StatusNotFound {
		return vaultRecord{}, webaccess.ErrNotFound
	}
	if status != http.StatusOK {
		return vaultRecord{}, webaccess.ErrUnavailable
	}
	var result struct {
		Data *struct {
			Data     json.RawMessage `json:"data"`
			Metadata kvReadMetadata  `json:"metadata"`
		} `json:"data"`
	}
	if decodeOne(response, &result) != nil || result.Data == nil || result.Data.Metadata.Version != 1 ||
		result.Data.Metadata.Destroyed || result.Data.Metadata.DeletionTime != "" {
		return vaultRecord{}, webaccess.ErrUnavailable
	}
	var record vaultRecord
	if decodeStrictOne(result.Data.Data, &record) != nil {
		return vaultRecord{}, webaccess.ErrUnavailable
	}
	expectedAuthority := base64.StdEncoding.EncodeToString(aad)
	if record.SchemaVersion != "1.0.0" || record.ProfileVersion != ProfileVersion || record.Purpose != purpose ||
		record.Authority != expectedAuthority || !validCiphertext(record.Ciphertext) {
		return vaultRecord{}, webaccess.ErrForbidden
	}
	return record, nil
}

func (store *Store) deleteMetadata(ctx context.Context, path string) error {
	response, status, err := store.request(ctx, http.MethodDelete, store.kvMetadataEndpoint(path), nil)
	defer zero(response)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		return webaccess.ErrNotFound
	}
	if status != http.StatusNoContent || len(response) != 0 {
		return webaccess.ErrUnavailable
	}
	return nil
}

func (store *Store) encrypt(ctx context.Context, plaintext, aad []byte) (string, error) {
	body, err := json.Marshal(struct {
		Plaintext      string `json:"plaintext"`
		AssociatedData string `json:"associated_data"`
	}{Plaintext: base64.StdEncoding.EncodeToString(plaintext), AssociatedData: base64.StdEncoding.EncodeToString(aad)})
	if err != nil {
		return "", webaccess.ErrUnavailable
	}
	defer zero(body)
	response, status, err := store.request(ctx, http.MethodPost, store.transitEndpoint("encrypt"), body)
	defer zero(response)
	if err != nil || status != http.StatusOK {
		return "", webaccess.ErrUnavailable
	}
	var result struct {
		Data *struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	if decodeOne(response, &result) != nil || result.Data == nil || !validCiphertext(result.Data.Ciphertext) {
		return "", webaccess.ErrUnavailable
	}
	return result.Data.Ciphertext, nil
}

func (store *Store) decrypt(ctx context.Context, ciphertext string, aad []byte) ([]byte, error) {
	if !validCiphertext(ciphertext) {
		return nil, webaccess.ErrUnauthenticated
	}
	body, err := json.Marshal(struct {
		Ciphertext     string `json:"ciphertext"`
		AssociatedData string `json:"associated_data"`
	}{Ciphertext: ciphertext, AssociatedData: base64.StdEncoding.EncodeToString(aad)})
	if err != nil {
		return nil, webaccess.ErrUnavailable
	}
	defer zero(body)
	response, status, err := store.request(ctx, http.MethodPost, store.transitEndpoint("decrypt"), body)
	defer zero(response)
	if err != nil || status != http.StatusOK {
		return nil, webaccess.ErrUnavailable
	}
	var result struct {
		Data *struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if decodeOne(response, &result) != nil || result.Data == nil {
		return nil, webaccess.ErrUnavailable
	}
	plaintext, err := base64.StdEncoding.Strict().DecodeString(result.Data.Plaintext)
	if err != nil || len(plaintext) == 0 || len(plaintext) > maximumPlaintextBytes {
		zero(plaintext)
		return nil, webaccess.ErrUnauthenticated
	}
	return plaintext, nil
}

type kvWriteMetadata struct {
	CreatedTime    string            `json:"created_time"`
	CustomMetadata map[string]string `json:"custom_metadata"`
	DeletionTime   string            `json:"deletion_time"`
	Destroyed      bool              `json:"destroyed"`
	Version        int               `json:"version"`
}

type kvReadMetadata struct {
	CreatedTime    string            `json:"created_time"`
	CustomMetadata map[string]string `json:"custom_metadata"`
	DeletionTime   string            `json:"deletion_time"`
	Destroyed      bool              `json:"destroyed"`
	Version        int               `json:"version"`
}

func (store *Store) request(ctx context.Context, method, endpoint string, body []byte) ([]byte, int, error) {
	token, err := store.currentToken(ctx)
	if err != nil {
		return nil, 0, closedProviderError(ctx)
	}
	defer zero(token)
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, 0, closedProviderError(ctx)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-Vault-Token", string(token))
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	responseBody, status, err := store.do(request)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		store.invalidateToken()
	}
	if err != nil {
		zero(responseBody)
		return nil, status, closedProviderError(ctx)
	}
	return responseBody, status, nil
}

func (store *Store) currentToken(ctx context.Context) ([]byte, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.destroyed {
		return nil, errors.New("vault material custody destroyed")
	}
	now := store.now().UTC()
	if len(store.token.value) > 0 && now.Add(store.tokenRefreshBefore).Before(store.token.expiresAt) {
		return append([]byte(nil), store.token.value...), nil
	}
	value, expiresAt, err := store.login(ctx, now)
	if err != nil {
		return nil, err
	}
	zero(store.token.value)
	store.token = tokenSnapshot{value: append([]byte(nil), value...), expiresAt: expiresAt}
	return value, nil
}

func (store *Store) login(ctx context.Context, now time.Time) ([]byte, time.Time, error) {
	body, err := json.Marshal(struct {
		Role string `json:"name"`
	}{Role: store.role})
	if err != nil {
		return nil, time.Time{}, err
	}
	defer zero(body)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		store.endpoint("v1/auth/"+store.authMount+"/login"), bytes.NewReader(body))
	if err != nil {
		return nil, time.Time{}, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	responseBody, status, err := store.do(request)
	if err != nil || status != http.StatusOK {
		zero(responseBody)
		return nil, time.Time{}, errors.New("vault login unavailable")
	}
	defer zero(responseBody)
	var response struct {
		Auth *struct {
			ClientToken   string   `json:"client_token"`
			LeaseDuration int64    `json:"lease_duration"`
			Policies      []string `json:"policies"`
			TokenPolicies []string `json:"token_policies"`
			TokenType     string   `json:"token_type"`
		} `json:"auth"`
	}
	if decodeOne(responseBody, &response) != nil || response.Auth == nil || !validToken(response.Auth.ClientToken) ||
		response.Auth.LeaseDuration < 60 || response.Auth.LeaseDuration > 3600 || response.Auth.TokenType != "service" ||
		!samePolicies(response.Auth.Policies, store.expectedPolicies) || !samePolicies(response.Auth.TokenPolicies, store.expectedPolicies) {
		return nil, time.Time{}, errors.New("vault login response invalid")
	}
	return []byte(response.Auth.ClientToken), now.Add(time.Duration(response.Auth.LeaseDuration) * time.Second), nil
}

func (store *Store) do(request *http.Request) ([]byte, int, error) {
	response, err := store.client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, store.maximumResponse+1))
	if readErr != nil || int64(len(body)) > store.maximumResponse {
		zero(body)
		return nil, response.StatusCode, errors.New("vault response unavailable")
	}
	if len(body) == 0 {
		return body, response.StatusCode, nil
	}
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/json" {
		zero(body)
		return nil, response.StatusCode, errors.New("vault response media invalid")
	}
	return body, response.StatusCode, nil
}

func (store *Store) invalidateToken() {
	store.mu.Lock()
	defer store.mu.Unlock()
	zero(store.token.value)
	store.token = tokenSnapshot{}
	store.profileValidUntil = time.Time{}
}

func (store *Store) isReady() bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	now := store.now().UTC()
	return !store.destroyed && !store.profileValidUntil.IsZero() && now.Before(store.profileValidUntil)
}

func (store *Store) isDestroyed() bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.destroyed
}

func (store *Store) setProfileValidUntil(value time.Time) bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.destroyed {
		return false
	}
	store.profileValidUntil = value
	return true
}

func (store *Store) transitEndpoint(operation string) string {
	return store.endpoint("v1/" + store.transitMount + "/" + operation + "/" + store.transitKey)
}
func (store *Store) kvDataEndpoint(path string) string {
	return store.endpoint("v1/" + store.kvMount + "/data/" + store.kvPathPrefix + "/" + path)
}
func (store *Store) kvMetadataEndpoint(path string) string {
	return store.endpoint("v1/" + store.kvMount + "/metadata/" + store.kvPathPrefix + "/" + path)
}
func (store *Store) endpoint(path string) string {
	value := *store.baseURL
	value.Path = "/" + path
	return value.String()
}

func intentPath(authority webaccess.AuthenticationIntentMaterialAuthority) string {
	return "authentication-intents/" + authority.StateDigest.Value
}
func sessionPath(authority webaccess.SessionTokenMaterialAuthority) string {
	return "session-tokens/" + authority.Session.SessionKey.Value
}

func validateIntentCall(authority webaccess.AuthenticationIntentMaterialAuthority,
	reference webaccess.AuthenticationIntentCustodyReference) error {
	if webaccess.ValidateAuthenticationIntentMaterialAuthority(authority) != nil ||
		webaccess.ValidateAuthenticationIntentCustodyReference(reference) != nil || reference.Adapter != AdapterName ||
		reference.Version != 1 || reference.Value != "auth-intent:"+authority.StateDigest.Value {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func validateSessionCall(authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference) error {
	if webaccess.ValidateSessionTokenMaterialAuthority(authority) != nil ||
		webaccess.ValidateSessionTokenMaterialReference(reference) != nil || reference.Adapter != AdapterName ||
		reference.Version != 1 || reference.Value != "session-token:"+authority.Session.SessionKey.Value {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func validateSessionUse(authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference, at time.Time) error {
	if validateSessionCall(authority, reference) != nil || at.IsZero() || at.Location() != time.UTC ||
		at.Nanosecond()%1000 != 0 || !at.Before(authority.TokenExpiresAt) {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func marshalIntentAuthority(authority webaccess.AuthenticationIntentMaterialAuthority,
	reference webaccess.AuthenticationIntentCustodyReference) ([]byte, error) {
	return json.Marshal(struct {
		SchemaVersion  string `json:"schema_version"`
		ProfileVersion string `json:"profile_version"`
		Purpose        string `json:"purpose"`
		OrganizationID string `json:"organization_id"`
		AccessPlane    string `json:"access_plane"`
		BrowserOrigin  string `json:"browser_origin"`
		ProviderID     string `json:"provider_id"`
		RequestID      string `json:"request_id"`
		CallbackID     string `json:"callback_id"`
		ReturnRouteID  string `json:"return_route_id"`
		StateDigest    string `json:"state_digest"`
		NonceDigest    string `json:"nonce_digest"`
		LoginBinding   string `json:"login_binding_digest"`
		CodeChallenge  string `json:"code_challenge"`
		RequestedAt    string `json:"requested_at"`
		ExpiresAt      string `json:"expires_at"`
		Reference      string `json:"reference"`
		Version        uint64 `json:"version"`
	}{SchemaVersion: "1.0.0", ProfileVersion: ProfileVersion, Purpose: purposeAuthenticationIntent,
		OrganizationID: authority.Scope.OrganizationID, AccessPlane: string(authority.Scope.AccessPlane),
		BrowserOrigin: authority.Scope.BrowserOrigin, ProviderID: authority.Scope.ProviderID,
		RequestID: authority.RequestID, CallbackID: authority.CallbackID, ReturnRouteID: authority.ReturnRouteID,
		StateDigest:   authority.StateDigest.ProfileVersion + ":" + string(authority.StateDigest.Purpose) + ":" + authority.StateDigest.Value,
		NonceDigest:   authority.NonceDigest.ProfileVersion + ":" + string(authority.NonceDigest.Purpose) + ":" + authority.NonceDigest.Value,
		LoginBinding:  authority.LoginBinding.ProfileVersion + ":" + string(authority.LoginBinding.Purpose) + ":" + authority.LoginBinding.Value,
		CodeChallenge: authority.CodeChallenge.ProfileVersion + ":" + authority.CodeChallenge.Method + ":" + authority.CodeChallenge.Value,
		RequestedAt:   authority.RequestedAt.Format(time.RFC3339Nano), ExpiresAt: authority.ExpiresAt.Format(time.RFC3339Nano),
		Reference: reference.Value, Version: reference.Version})
}

func marshalSessionAuthority(authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference) ([]byte, error) {
	scopes := append([]string{}, authority.Scopes...)
	return json.Marshal(struct {
		SchemaVersion  string   `json:"schema_version"`
		ProfileVersion string   `json:"profile_version"`
		Purpose        string   `json:"purpose"`
		OrganizationID string   `json:"organization_id"`
		AccessPlane    string   `json:"access_plane"`
		BrowserOrigin  string   `json:"browser_origin"`
		ProviderID     string   `json:"provider_id"`
		SessionDigest  string   `json:"session_digest"`
		TokenType      string   `json:"token_type"`
		Scopes         []string `json:"scopes"`
		ExpiresAt      string   `json:"expires_at"`
		Reference      string   `json:"reference"`
		Version        uint64   `json:"version"`
	}{SchemaVersion: "1.0.0", ProfileVersion: ProfileVersion, Purpose: purposeSessionToken,
		OrganizationID: authority.Scope.OrganizationID, AccessPlane: string(authority.Scope.AccessPlane),
		BrowserOrigin: authority.Scope.BrowserOrigin, ProviderID: authority.Scope.ProviderID,
		SessionDigest: authority.Session.SessionKey.ProfileVersion + ":" + string(authority.Session.SessionKey.Purpose) + ":" + authority.Session.SessionKey.Value,
		TokenType:     authority.TokenType, Scopes: scopes, ExpiresAt: authority.TokenExpiresAt.Format(time.RFC3339Nano),
		Reference: reference.Value, Version: reference.Version})
}

func validateConfig(config Config, transport http.RoundTripper, now func() time.Time) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(config.BaseURL))
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Host == "" || (parsed.Path != "" && parsed.Path != "/") || unspecifiedHost(parsed.Hostname()) ||
		transport == nil || now == nil || !segmentPattern.MatchString(config.AuthMount) || !segmentPattern.MatchString(config.Role) ||
		!segmentPattern.MatchString(config.TransitMount) || !segmentPattern.MatchString(config.TransitKey) ||
		!segmentPattern.MatchString(config.KVMount) || !validPrefix(config.KVPathPrefix) || !validPolicies(config.ExpectedTokenPolicies) ||
		config.MaximumPreflightAge < 5*time.Second || config.MaximumPreflightAge > 5*time.Minute ||
		config.RequestTimeout < time.Second || config.RequestTimeout > 30*time.Second ||
		config.MaximumResponseBytes < 4096 || config.MaximumResponseBytes > 4<<20 ||
		config.TokenRefreshBefore < 5*time.Second || config.TokenRefreshBefore > 5*time.Minute {
		return nil, errors.New("vault material custody configuration invalid")
	}
	return parsed, nil
}

func validPolicies(values []string) bool {
	if len(values) < 1 || len(values) > 16 {
		return false
	}
	for index, value := range values {
		if !segmentPattern.MatchString(value) || index > 0 && values[index-1] >= value {
			return false
		}
	}
	return true
}

func samePolicies(actual, expected []string) bool {
	if len(actual) != len(expected) {
		return false
	}
	copyActual := append([]string(nil), actual...)
	sort.Strings(copyActual)
	for index := range expected {
		if copyActual[index] != expected[index] || index > 0 && copyActual[index-1] == copyActual[index] {
			return false
		}
	}
	return true
}

func unspecifiedHost(value string) bool {
	address := net.ParseIP(value)
	return address != nil && address.IsUnspecified()
}

func validPrefix(value string) bool {
	if !prefixPattern.MatchString(value) || strings.Contains(value, "//") {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if !segmentPattern.MatchString(segment) {
			return false
		}
	}
	return true
}

func validCiphertext(value string) bool {
	return len(value) >= 20 && len(value) <= maximumCiphertextBytes && cipherPattern.MatchString(value)
}
func validToken(value string) bool {
	return len(value) >= 20 && len(value) <= maximumTokenBytes && strings.TrimSpace(value) == value &&
		!strings.ContainsAny(value, "\x00\r\n\t ")
}

func decodeOne(data []byte, destination any) error {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}

func decodeStrictOne(data []byte, destination any) error {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}

func decodeSessionMaterial(plaintext []byte,
	authority webaccess.SessionTokenMaterialAuthority) (webaccess.TokenBundle, error) {
	var envelope sessionMaterialEnvelope
	if decodeStrictOne(plaintext, &envelope) != nil || envelope.SchemaVersion != "1.0.0" {
		return webaccess.TokenBundle{}, webaccess.ErrUnauthenticated
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, envelope.ExpiresAt)
	if err != nil || expiresAt.Location() != time.UTC {
		return webaccess.TokenBundle{}, webaccess.ErrUnauthenticated
	}
	access, err := webaccess.NewSensitiveValue(envelope.AccessToken)
	if err != nil {
		return webaccess.TokenBundle{}, webaccess.ErrUnauthenticated
	}
	var refresh webaccess.SensitiveValue
	if envelope.RefreshToken != "" {
		refresh, err = webaccess.NewSensitiveValue(envelope.RefreshToken)
		if err != nil {
			return webaccess.TokenBundle{}, webaccess.ErrUnauthenticated
		}
	}
	bundle := webaccess.TokenBundle{AccessToken: access, RefreshToken: refresh, TokenType: envelope.TokenType,
		Scopes: append([]string{}, envelope.Scopes...), ExpiresAt: expiresAt}
	if webaccess.ValidateTokenBundleForMaterialAuthority(bundle, authority) != nil {
		return webaccess.TokenBundle{}, webaccess.ErrUnauthenticated
	}
	return bundle, nil
}

func rejectDuplicateJSONKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := consumeJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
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
				return errors.New("invalid JSON object key")
			}
			if _, exists := seen[key]; exists {
				return errors.New("duplicate JSON object key")
			}
			seen[key] = struct{}{}
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("invalid JSON object")
		}
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("invalid JSON array")
		}
	default:
		return errors.New("invalid JSON delimiter")
	}
	return nil
}

func closedInputError(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return webaccess.ErrUnavailable
	}
	return webaccess.ErrInvalidContract
}
func closedProviderError(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return webaccess.ErrUnavailable
	}
	return webaccess.ErrUnavailable
}
func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

var _ webaccess.AuthenticationIntentMaterialCustody = (*Store)(nil)
var _ webaccess.SessionTokenMaterialCustody = (*SessionStore)(nil)
