// Package vaultkvv2 provides a production-shaped HashiCorp Vault KV v2
// webhook-secret resolver. It uses certificate authentication to obtain a
// short-lived memory-only token and never accepts Vault paths from webhook
// traffic or opaque reference text.
package vaultkvv2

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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

const (
	DefaultMaximumResponseBytes int64 = 64 << 10
	minimumSecretBytes                = 32
	maximumSecretBytes                = 256
	maximumTokenBytes                 = 4096
)

var (
	segmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
	pathPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_/-]{0,511}$`)
)

type Mapping struct {
	Reference string
	Mount     string
	Path      string
	Field     string
	Version   int
}

type Config struct {
	BaseURL                string
	AuthMount              string
	Role                   string
	Mappings               []Mapping
	RequestTimeout         time.Duration
	MaximumResponseBytes   int64
	TokenRefreshBefore     time.Duration
	AllowPlaintextLoopback bool
}

type tokenSnapshot struct {
	value     []byte
	expiresAt time.Time
}

type Resolver struct {
	baseURL            *url.URL
	authMount          string
	role               string
	mappings           map[string]Mapping
	client             *http.Client
	maximumResponse    int64
	tokenRefreshBefore time.Duration
	now                func() time.Time

	mu    sync.Mutex
	token tokenSnapshot
}

func New(config Config, transport http.RoundTripper, now func() time.Time) (*Resolver, error) {
	baseURL, err := validateConfig(config, transport, now)
	if err != nil {
		return nil, err
	}
	mappings := make(map[string]Mapping, len(config.Mappings))
	for _, mapping := range config.Mappings {
		mappings[mapping.Reference] = mapping
	}
	client := &http.Client{Transport: transport, Timeout: config.RequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Resolver{baseURL: baseURL, authMount: config.AuthMount, role: config.Role, mappings: mappings,
		client: client, maximumResponse: config.MaximumResponseBytes, tokenRefreshBefore: config.TokenRefreshBefore, now: now}, nil
}

func (resolver *Resolver) ResolveWebhookSecret(ctx context.Context, reference string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if resolver == nil {
		return nil, discovery.ErrWebhookSecretUnavailable
	}
	mapping, found := resolver.mappings[reference]
	if !found {
		return nil, discovery.ErrWebhookSecretUnavailable
	}
	token, err := resolver.currentToken(ctx)
	if err != nil {
		return nil, closedError(ctx)
	}
	defer zero(token)
	secret, status, err := resolver.readSecret(ctx, mapping, token)
	if err != nil {
		if status == http.StatusForbidden || status == http.StatusUnauthorized {
			resolver.invalidateToken()
		}
		return nil, closedError(ctx)
	}
	return secret, nil
}

func (resolver *Resolver) Destroy() {
	if resolver == nil {
		return
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	zero(resolver.token.value)
	resolver.token = tokenSnapshot{}
}

func (resolver *Resolver) currentToken(ctx context.Context) ([]byte, error) {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	now := resolver.now().UTC()
	if len(resolver.token.value) > 0 && now.Add(resolver.tokenRefreshBefore).Before(resolver.token.expiresAt) {
		return append([]byte(nil), resolver.token.value...), nil
	}
	value, expiresAt, err := resolver.login(ctx, now)
	if err != nil {
		return nil, err
	}
	zero(resolver.token.value)
	resolver.token = tokenSnapshot{value: append([]byte(nil), value...), expiresAt: expiresAt}
	return value, nil
}

func (resolver *Resolver) login(ctx context.Context, now time.Time) ([]byte, time.Time, error) {
	body, err := json.Marshal(struct {
		Role string `json:"name"`
	}{Role: resolver.role})
	if err != nil {
		return nil, time.Time{}, err
	}
	endpoint := resolver.endpoint("v1/auth/" + resolver.authMount + "/login")
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, time.Time{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	responseBody, status, err := resolver.do(request)
	if err != nil || status != http.StatusOK {
		zero(responseBody)
		return nil, time.Time{}, errors.New("vault login unavailable")
	}
	defer zero(responseBody)
	var response struct {
		Auth *struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	if decodeOne(responseBody, &response) != nil || response.Auth == nil ||
		!validToken(response.Auth.ClientToken) || response.Auth.LeaseDuration < 60 || response.Auth.LeaseDuration > 3600 {
		return nil, time.Time{}, errors.New("vault login response invalid")
	}
	value := []byte(response.Auth.ClientToken)
	return value, now.Add(time.Duration(response.Auth.LeaseDuration) * time.Second), nil
}

func (resolver *Resolver) readSecret(ctx context.Context, mapping Mapping, token []byte) ([]byte, int, error) {
	path := "v1/" + mapping.Mount + "/data/" + mapping.Path
	endpoint := resolver.endpoint(path) + "?version=" + strconv.Itoa(mapping.Version)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-Vault-Token", string(token))
	responseBody, status, err := resolver.do(request)
	if err != nil || status != http.StatusOK {
		zero(responseBody)
		return nil, status, errors.New("vault secret unavailable")
	}
	defer zero(responseBody)
	var response struct {
		Data *struct {
			Data     map[string]json.RawMessage `json:"data"`
			Metadata struct {
				Version      int    `json:"version"`
				Destroyed    bool   `json:"destroyed"`
				DeletionTime string `json:"deletion_time"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if decodeOne(responseBody, &response) != nil || response.Data == nil || response.Data.Metadata.Version != mapping.Version ||
		response.Data.Metadata.Destroyed || response.Data.Metadata.DeletionTime != "" || len(response.Data.Data) != 1 {
		return nil, status, errors.New("vault secret response invalid")
	}
	raw, found := response.Data.Data[mapping.Field]
	if !found {
		return nil, status, errors.New("vault secret field unavailable")
	}
	var encoded string
	if decodeOne(raw, &encoded) != nil {
		return nil, status, errors.New("vault secret field invalid")
	}
	secret, decodeErr := base64.StdEncoding.Strict().DecodeString(encoded)
	if decodeErr != nil || len(secret) < minimumSecretBytes || len(secret) > maximumSecretBytes {
		zero(secret)
		return nil, status, errors.New("vault secret material invalid")
	}
	return secret, status, nil
}

func (resolver *Resolver) do(request *http.Request) ([]byte, int, error) {
	response, err := resolver.client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/json" {
		return nil, response.StatusCode, errors.New("vault response media invalid")
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, resolver.maximumResponse+1))
	if readErr != nil || int64(len(body)) > resolver.maximumResponse {
		zero(body)
		return nil, response.StatusCode, errors.New("vault response unavailable")
	}
	return body, response.StatusCode, nil
}

func (resolver *Resolver) endpoint(path string) string {
	value := *resolver.baseURL
	value.Path = strings.TrimSuffix(value.Path, "/") + "/" + path
	return value.String()
}

func (resolver *Resolver) invalidateToken() {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	zero(resolver.token.value)
	resolver.token = tokenSnapshot{}
}

func validateConfig(config Config, transport http.RoundTripper, now func() time.Time) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(config.BaseURL))
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Host == "" ||
		(parsed.Path != "" && parsed.Path != "/") || transport == nil || now == nil || !segmentPattern.MatchString(config.AuthMount) ||
		!segmentPattern.MatchString(config.Role) || config.RequestTimeout < time.Second || config.RequestTimeout > 30*time.Second ||
		config.MaximumResponseBytes < 4096 || config.MaximumResponseBytes > 1<<20 ||
		config.TokenRefreshBefore < 5*time.Second || config.TokenRefreshBefore > 5*time.Minute ||
		len(config.Mappings) < 1 || len(config.Mappings) > 10000 {
		return nil, errors.New("vault webhook resolver configuration invalid")
	}
	if parsed.Scheme != "https" {
		if !config.AllowPlaintextLoopback || parsed.Scheme != "http" || !literalLoopback(parsed.Hostname()) {
			return nil, errors.New("vault webhook resolver requires HTTPS")
		}
	}
	mappings := make(map[string]struct{}, len(config.Mappings))
	for _, mapping := range config.Mappings {
		if !validReference(mapping.Reference) || !segmentPattern.MatchString(mapping.Mount) || !validPath(mapping.Path) ||
			!segmentPattern.MatchString(mapping.Field) || mapping.Version < 1 || mapping.Version > 1_000_000 {
			return nil, errors.New("vault webhook resolver mapping invalid")
		}
		if _, exists := mappings[mapping.Reference]; exists {
			return nil, errors.New("vault webhook resolver mapping duplicated")
		}
		mappings[mapping.Reference] = struct{}{}
	}
	return parsed, nil
}

func validReference(value string) bool {
	return len(value) >= 8 && len(value) <= 512 && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n\t ")
}

func validPath(value string) bool {
	if !pathPattern.MatchString(value) || strings.Contains(value, "//") {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if !segmentPattern.MatchString(segment) {
			return false
		}
	}
	return true
}

func literalLoopback(host string) bool {
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func validToken(value string) bool {
	return len(value) >= 20 && len(value) <= maximumTokenBytes && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n\t ")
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

func closedError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return discovery.ErrWebhookSecretUnavailable
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

var _ discovery.WebhookSecretResolver = (*Resolver)(nil)
