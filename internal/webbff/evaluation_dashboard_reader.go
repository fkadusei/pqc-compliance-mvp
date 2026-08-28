package webbff

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

const EvaluationDashboardReaderName = "evaluation-static-bearer-dashboard"

type EvaluationDashboardReaderConfig struct {
	OrganizationID   string
	BaseURL          string
	Credential       webaccess.SensitiveValue
	MaximumBodyBytes int64
}

type EvaluationDashboardReader struct {
	descriptor     webaccess.AdapterDescriptor
	organizationID string
	baseURL        string
	credential     webaccess.SensitiveValue
	maximumBody    int64
	client         *http.Client
}

func NewEvaluationDashboardReader(config EvaluationDashboardReaderConfig, client *http.Client) (*EvaluationDashboardReader, error) {
	if !dashboardOrganizationPattern.MatchString(config.OrganizationID) || len(config.Credential.Reveal()) < 32 || len(config.Credential.Reveal()) > 4096 || client == nil || client.Transport == nil ||
		client.Timeout < time.Second || client.Timeout > 30*time.Second {
		return nil, webaccess.ErrInvalidContract
	}
	parsed, err := url.Parse(config.BaseURL)
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") || parsed.Host == "" {
		return nil, webaccess.ErrInvalidContract
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && loopbackHost(parsed.Hostname())) {
		return nil, webaccess.ErrInvalidContract
	}
	if config.MaximumBodyBytes == 0 {
		config.MaximumBodyBytes = MaximumDashboardResponseBytes
	}
	if config.MaximumBodyBytes < 1024 || config.MaximumBodyBytes > MaximumDashboardResponseBytes {
		return nil, webaccess.ErrInvalidContract
	}
	closedClient := *client
	closedClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("dashboard reader: redirects are disabled")
	}
	return &EvaluationDashboardReader{descriptor: webaccess.AdapterDescriptor{Name: EvaluationDashboardReaderName, Class: webaccess.ClassEvaluation},
		organizationID: config.OrganizationID, baseURL: strings.TrimSuffix(config.BaseURL, "/"), credential: config.Credential,
		maximumBody: config.MaximumBodyBytes, client: &closedClient}, nil
}

func (reader *EvaluationDashboardReader) Descriptor() webaccess.AdapterDescriptor {
	return reader.descriptor
}

func (reader *EvaluationDashboardReader) Read(ctx context.Context, principal webaccess.GovernedPrincipal, request DashboardReadRequest) (DashboardReadResponse, error) {
	if webaccess.ValidateGovernedPrincipal(principal) != nil || ValidateDashboardReadRequest(request) != nil ||
		principal.OrganizationID != reader.organizationID || request.OrganizationID != reader.organizationID {
		return DashboardReadResponse{}, webaccess.ErrForbidden
	}
	path := ""
	switch request.Operation {
	case DashboardPortfolioSummary:
		path = "/v1/dashboard/portfolio-summary"
	case DashboardAssetPage:
		path = "/v1/dashboard/assets"
	case DashboardAssetDetail:
		path = "/v1/dashboard/assets/" + url.PathEscape(request.AssetID)
	case DashboardAssetHistory:
		path = "/v1/dashboard/assets/" + url.PathEscape(request.AssetID) + "/history"
	case DashboardEvidenceCompare:
		path = "/v1/dashboard/assets/" + url.PathEscape(request.AssetID) + "/history/compare"
	case DashboardRelationships:
		path = "/v1/dashboard/assets/" + url.PathEscape(request.AssetID) + "/relationships"
	default:
		return DashboardReadResponse{}, webaccess.ErrInvalidContract
	}
	if request.Query != "" {
		path += "?" + request.Query
	}
	upstream, err := http.NewRequestWithContext(ctx, http.MethodGet, reader.baseURL+path, nil)
	if err != nil {
		return DashboardReadResponse{}, webaccess.ErrInvalidContract
	}
	upstream.Header.Set("Accept", "application/json")
	upstream.Header.Set("Authorization", "Bearer "+reader.credential.Reveal())
	response, err := reader.client.Do(upstream)
	if err != nil {
		return DashboardReadResponse{}, webaccess.ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden || response.StatusCode >= 500 {
		return DashboardReadResponse{}, webaccess.ErrUnavailable
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.ContentLength > reader.maximumBody {
		return DashboardReadResponse{}, webaccess.ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, reader.maximumBody+1))
	if err != nil || int64(len(body)) > reader.maximumBody {
		return DashboardReadResponse{}, webaccess.ErrUnavailable
	}
	result := DashboardReadResponse{StatusCode: response.StatusCode, Body: body}
	if ValidateDashboardReadResponse(result) != nil {
		return DashboardReadResponse{}, webaccess.ErrUnavailable
	}
	return result.DefensiveCopy(), nil
}

func loopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "::1"
}
