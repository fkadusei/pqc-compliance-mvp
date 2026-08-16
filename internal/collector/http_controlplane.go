package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	AuthenticationDevelopmentBearer = "development_bearer"
	AuthenticationMTLS              = "mtls"
	maxControlPlaneResponseBytes    = int64(64 << 10)
)

type TokenSource func(context.Context) (string, error)

type HTTPControlPlaneConfig struct {
	BaseURL                string
	ExpectedOrganizationID string
	Client                 *http.Client
	Authentication         string
	TokenSource            TokenSource
	AllowPlaintextLoopback bool
	Now                    func() time.Time
}

type HTTPControlPlane struct {
	baseURL        *url.URL
	organization   string
	client         *http.Client
	authentication string
	tokenSource    TokenSource
	now            func() time.Time
}

func NewHTTPControlPlane(config HTTPControlPlaneConfig) (*HTTPControlPlane, error) {
	base, err := url.Parse(strings.TrimSpace(config.BaseURL))
	if err != nil || base.Scheme == "" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		(base.Path != "" && base.Path != "/") || config.Client == nil || config.Client.Timeout < time.Second ||
		config.Client.Timeout > 2*time.Minute || config.Now == nil || config.ExpectedOrganizationID == "" {
		return nil, errors.New("repository collector control plane: invalid bounded configuration")
	}
	if base.Scheme != "https" {
		host := base.Hostname()
		ip := net.ParseIP(host)
		if base.Scheme != "http" || !config.AllowPlaintextLoopback ||
			!(strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()) {
			return nil, errors.New("repository collector control plane: HTTPS required except explicit loopback development")
		}
	}
	if config.Authentication == AuthenticationDevelopmentBearer && config.TokenSource == nil {
		return nil, errors.New("repository collector control plane: development bearer requires token source")
	}
	if config.Authentication == AuthenticationMTLS && (config.TokenSource != nil || base.Scheme != "https" || config.AllowPlaintextLoopback) {
		return nil, errors.New("repository collector control plane: mTLS forbids bearer and plaintext authority")
	}
	if config.Authentication != AuthenticationDevelopmentBearer && config.Authentication != AuthenticationMTLS {
		return nil, errors.New("repository collector control plane: unsupported authentication")
	}
	client := *config.Client
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	base.Path = ""
	return &HTTPControlPlane{baseURL: base, organization: config.ExpectedOrganizationID, client: &client,
		authentication: config.Authentication, tokenSource: config.TokenSource, now: config.Now}, nil
}

func (control *HTTPControlPlane) Lease(ctx context.Context) (discovery.CollectorAuthority, bool, error) {
	request, err := control.request(ctx, "/v1/collector/runs/lease", []byte("{}"))
	if err != nil {
		return discovery.CollectorAuthority{}, false, err
	}
	response, err := control.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return discovery.CollectorAuthority{}, false, ctx.Err()
		}
		return discovery.CollectorAuthority{}, false, errors.New("repository collector control plane: lease unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		return discovery.CollectorAuthority{}, false, nil
	}
	if response.StatusCode != http.StatusOK {
		return discovery.CollectorAuthority{}, false, errors.New("repository collector control plane: lease rejected")
	}
	var authority discovery.CollectorAuthority
	if err := decodeResponse(response, &authority); err != nil || authority.OrganizationID != control.organization ||
		discovery.ValidateCollectorAuthority(authority, control.now().UTC()) != nil {
		return discovery.CollectorAuthority{}, false, errors.New("repository collector control plane: lease response rejected")
	}
	return authority, true, nil
}

func (control *HTTPControlPlane) Complete(ctx context.Context, authority discovery.CollectorAuthority, coverage discovery.CollectorCoverage) error {
	if authority.OrganizationID != control.organization || discovery.ValidateCollectorCoverage(coverage) != nil || coverage.ScopeID != authority.ScopeID {
		return errors.New("repository collector control plane: outcome authority rejected")
	}
	body, err := json.Marshal(struct {
		SchemaVersion string                      `json:"schema_version"`
		Coverage      discovery.CollectorCoverage `json:"coverage"`
	}{SchemaVersion: discovery.CollectorRunOutcomeSchemaVersion, Coverage: coverage})
	if err != nil {
		return errors.New("repository collector control plane: encode outcome")
	}
	request, err := control.request(ctx, "/v1/collector/runs/"+url.PathEscape(authority.RunID)+"/outcomes", body)
	if err != nil {
		return err
	}
	response, err := control.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("repository collector control plane: outcome unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return errors.New("repository collector control plane: outcome rejected")
	}
	return nil
}

func (control *HTTPControlPlane) AcceptAssetObservation(ctx context.Context, organizationID string,
	observation discovery.Observation, _ time.Time) (discovery.DurableAcceptance, error) {
	if organizationID != control.organization || observation.OrganizationID != organizationID ||
		observation.Source.Kind != discovery.SourceRepositoryCollector || discovery.ValidateObservation(observation) != nil {
		return discovery.DurableAcceptance{}, errors.New("repository collector control plane: observation authority rejected")
	}
	body, err := json.Marshal(observation)
	if err != nil {
		return discovery.DurableAcceptance{}, errors.New("repository collector control plane: encode observation")
	}
	request, err := control.request(ctx, "/v1/collector/runs/"+url.PathEscape(observation.Source.DeliveryID)+"/observations", body)
	if err != nil {
		return discovery.DurableAcceptance{}, err
	}
	response, err := control.client.Do(request)
	if err != nil {
		return discovery.DurableAcceptance{}, errors.New("repository collector control plane: observation unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return discovery.DurableAcceptance{}, errors.New("repository collector control plane: observation rejected")
	}
	var accepted discovery.DurableAcceptance
	if err := decodeResponse(response, &accepted); err != nil || accepted.Acceptance.Record.Observation != observation {
		return discovery.DurableAcceptance{}, errors.New("repository collector control plane: observation response rejected")
	}
	return accepted, nil
}

func (control *HTTPControlPlane) request(ctx context.Context, endpoint string, body []byte) (*http.Request, error) {
	target := *control.baseURL
	target.Path = endpoint
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("repository collector control plane: create request")
	}
	if control.authentication == AuthenticationDevelopmentBearer {
		token, err := control.tokenSource(ctx)
		if err != nil || len(token) < 32 || len(token) > 4096 || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
			return nil, errors.New("repository collector control plane: authentication unavailable")
		}
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	return request, nil
}

func decodeResponse(response *http.Response, value any) error {
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.ContentLength > maxControlPlaneResponseBytes {
		return errors.New("invalid response")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxControlPlaneResponseBytes+1))
	if err != nil || int64(len(body)) > maxControlPlaneResponseBytes {
		return errors.New("invalid response")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return errors.New("invalid response")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("invalid response")
	}
	return nil
}

var _ ControlPlane = (*HTTPControlPlane)(nil)
var _ discovery.DurableObservationStore = (*HTTPControlPlane)(nil)
