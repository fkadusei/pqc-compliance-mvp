package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

const (
	HTTPAuthenticationDevelopmentBearer       = "development_bearer"
	HTTPAuthenticationMTLS                    = "mtls"
	defaultMaxResponseBytes             int64 = 1 << 20
)

type TokenSource func(context.Context) (string, error)

type ReconcileResult struct {
	Transitioned bool
	State        discovery.VisibilityState
}

type Reconciler interface {
	Reconcile(context.Context) (ReconcileResult, error)
}

type HTTPControlPlaneConfig struct {
	BaseURL                string
	ExpectedOrganizationID string
	Client                 *http.Client
	Authentication         string
	TokenSource            TokenSource
	AllowPlaintextLoopback bool
	MaxResponseBytes       int64
}

type HTTPControlPlane struct {
	baseURL                *url.URL
	expectedOrganizationID string
	client                 *http.Client
	authentication         string
	tokenSource            TokenSource
	maxResponseBytes       int64
}

func NewHTTPControlPlane(config HTTPControlPlaneConfig) (*HTTPControlPlane, error) {
	baseURL, err := url.Parse(strings.TrimSpace(config.BaseURL))
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" || baseURL.User != nil || baseURL.RawQuery != "" ||
		baseURL.Fragment != "" || (baseURL.Path != "" && baseURL.Path != "/") {
		return nil, errors.New("discovery controller HTTP client: base URL must be an origin without credentials, query, fragment, or path")
	}
	if baseURL.Scheme != "https" {
		host := baseURL.Hostname()
		ip := net.ParseIP(host)
		loopback := strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
		if baseURL.Scheme != "http" || !config.AllowPlaintextLoopback || !loopback {
			return nil, errors.New("discovery controller HTTP client: HTTPS is required except for explicitly allowed loopback development")
		}
	}
	if !validIdentity(config.ExpectedOrganizationID) {
		return nil, errors.New("discovery controller HTTP client: expected organization is required")
	}
	if config.Client == nil || config.Client.Timeout <= 0 || config.Client.Timeout > 2*time.Minute {
		return nil, errors.New("discovery controller HTTP client: a client timeout greater than zero and at most two minutes is required")
	}
	authentication := config.Authentication
	if authentication == "" {
		authentication = HTTPAuthenticationDevelopmentBearer
	}
	switch authentication {
	case HTTPAuthenticationDevelopmentBearer:
		if config.TokenSource == nil {
			return nil, errors.New("discovery controller HTTP client: development bearer authentication requires a token source")
		}
	case HTTPAuthenticationMTLS:
		if config.TokenSource != nil || baseURL.Scheme != "https" || config.AllowPlaintextLoopback {
			return nil, errors.New("discovery controller HTTP client: mTLS requires HTTPS and forbids bearer or plaintext authority")
		}
	default:
		return nil, errors.New("discovery controller HTTP client: authentication must be development_bearer or mtls")
	}
	maxBytes := config.MaxResponseBytes
	if maxBytes == 0 {
		maxBytes = defaultMaxResponseBytes
	}
	if maxBytes < 1024 || maxBytes > 4<<20 {
		return nil, errors.New("discovery controller HTTP client: response limit must be between 1 KiB and 4 MiB")
	}
	clientCopy := *config.Client
	if clientCopy.Transport == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
		clientCopy.Transport = transport
	}
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	baseURL.Path = ""
	return &HTTPControlPlane{baseURL: baseURL, expectedOrganizationID: config.ExpectedOrganizationID,
		client: &clientCopy, authentication: authentication, tokenSource: config.TokenSource, maxResponseBytes: maxBytes}, nil
}

func (control *HTTPControlPlane) Reconcile(ctx context.Context) (ReconcileResult, error) {
	endpoint := *control.baseURL
	endpoint.Path = "/v1/controller/discovery/lifecycle/reconcile"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader([]byte("{}")))
	if err != nil {
		return ReconcileResult{}, errors.New("discovery controller HTTP client: create request")
	}
	if control.authentication == HTTPAuthenticationDevelopmentBearer {
		token, tokenErr := control.tokenSource(ctx)
		if tokenErr != nil {
			return ReconcileResult{}, errors.New("discovery controller HTTP client: authentication unavailable")
		}
		if len(token) < 32 || len(token) > 4096 || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
			return ReconcileResult{}, errors.New("discovery controller HTTP client: token source returned invalid material")
		}
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := control.client.Do(request)
	if err != nil {
		return ReconcileResult{}, errors.New("discovery controller HTTP client: request failed")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		return ReconcileResult{}, nil
	}
	if response.StatusCode != http.StatusOK {
		return ReconcileResult{}, fmt.Errorf("discovery controller HTTP client: control plane returned HTTP %d", response.StatusCode)
	}
	var record discovery.LifecycleEventRecord
	if err := control.decode(response, &record); err != nil {
		return ReconcileResult{}, fmt.Errorf("discovery controller HTTP client: invalid response: %w", err)
	}
	if discovery.ValidateLifecycleEvent(record.Event) != nil || record.Event.OrganizationID != control.expectedOrganizationID ||
		record.Event.State == discovery.VisibilityRetired || record.RecordedBy != discovery.LifecycleSystemActorID ||
		record.RecordedAt.IsZero() || record.RecordedAt.Location() != time.UTC || record.Event.EffectiveAt.After(record.RecordedAt) {
		return ReconcileResult{}, errors.New("discovery controller HTTP client: response failed authority or lifecycle validation")
	}
	digest, err := discovery.DigestLifecycleEvent(record.Event)
	if err != nil || digest != record.Digest {
		return ReconcileResult{}, errors.New("discovery controller HTTP client: response digest verification failed")
	}
	return ReconcileResult{Transitioned: true, State: record.Event.State}, nil
}

func (control *HTTPControlPlane) decode(response *http.Response, target any) error {
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errors.New("Content-Type must be application/json")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, control.maxResponseBytes+1))
	if err != nil || int64(len(body)) > control.maxResponseBytes {
		return errors.New("response is unavailable or exceeds configured limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("response contains trailing data")
	}
	return nil
}

func validIdentity(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for index, character := range value {
		if !(character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' ||
			character >= '0' && character <= '9' || index > 0 && strings.ContainsRune("._:-", character)) {
			return false
		}
	}
	return true
}

var _ Reconciler = (*HTTPControlPlane)(nil)
