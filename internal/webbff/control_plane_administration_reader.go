package webbff

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/administration"
	"github.com/example/pqcscan/internal/platformhealth"
	"github.com/example/pqcscan/internal/webaccess"
)

const EvaluationControlPlaneAdministrationReaderName = "evaluation-control-plane-administration-status"

type EvaluationControlPlaneAdministrationReaderConfig struct {
	OrganizationID               string
	BaseURL                      string
	Credential                   webaccess.SensitiveValue
	PlatformCredential           webaccess.SensitiveValue
	IdentityConfigurationVersion string
	ProductVersion               string
	MaximumBodyBytes             int64
	Now                          func() time.Time
}

type EvaluationControlPlaneAdministrationReader struct {
	descriptor         webaccess.AdapterDescriptor
	organizationID     string
	baseURL            string
	credential         webaccess.SensitiveValue
	platformCredential webaccess.SensitiveValue
	maximumBody        int64
	client             *http.Client
	static             *EvaluationAdministrationReader
}

func NewEvaluationControlPlaneAdministrationReader(config EvaluationControlPlaneAdministrationReaderConfig, client *http.Client) (*EvaluationControlPlaneAdministrationReader, error) {
	static, err := NewEvaluationAdministrationReader(EvaluationAdministrationReaderConfig{OrganizationID: config.OrganizationID,
		IdentityConfigurationVersion: config.IdentityConfigurationVersion, ProductVersion: config.ProductVersion, Now: config.Now})
	if err != nil || len(config.Credential.Reveal()) < 32 || len(config.Credential.Reveal()) > 4096 ||
		len(config.PlatformCredential.Reveal()) < 32 || len(config.PlatformCredential.Reveal()) > 4096 || client == nil || client.Transport == nil ||
		client.Timeout < time.Second || client.Timeout > 30*time.Second || config.Credential.Reveal() == config.PlatformCredential.Reveal() {
		return nil, webaccess.ErrInvalidContract
	}
	parsed, err := url.Parse(config.BaseURL)
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") || parsed.Host == "" ||
		(parsed.Scheme != "https" && !(parsed.Scheme == "http" && loopbackHost(parsed.Hostname()))) {
		return nil, webaccess.ErrInvalidContract
	}
	if config.MaximumBodyBytes == 0 {
		config.MaximumBodyBytes = 32 << 10
	}
	if config.MaximumBodyBytes < 1024 || config.MaximumBodyBytes > 256<<10 {
		return nil, webaccess.ErrInvalidContract
	}
	closedClient := *client
	closedClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("administration reader: redirects are disabled")
	}
	return &EvaluationControlPlaneAdministrationReader{descriptor: webaccess.AdapterDescriptor{Name: EvaluationControlPlaneAdministrationReaderName, Class: webaccess.ClassEvaluation},
		organizationID: config.OrganizationID, baseURL: strings.TrimSuffix(config.BaseURL, "/"), credential: config.Credential,
		platformCredential: config.PlatformCredential, maximumBody: config.MaximumBodyBytes, client: &closedClient, static: static}, nil
}

func (reader *EvaluationControlPlaneAdministrationReader) Descriptor() webaccess.AdapterDescriptor {
	return reader.descriptor
}

func (reader *EvaluationControlPlaneAdministrationReader) Read(ctx context.Context, principal webaccess.GovernedPrincipal,
	request AdministrationReadRequest) (administration.StatusSnapshot, error) {
	if ctx == nil || ctx.Err() != nil {
		return administration.StatusSnapshot{}, webaccess.ErrUnavailable
	}
	if request.Scope == administration.ScopePlatform {
		if webaccess.ValidateGovernedPrincipal(principal) != nil || ValidateAdministrationReadRequest(request) != nil ||
			!principalHasRole(principal, webaccess.RolePlatformOperator) {
			return administration.StatusSnapshot{}, webaccess.ErrForbidden
		}
		controlState := reader.probe(ctx, "/livez", "live")
		if ctx.Err() != nil {
			return administration.StatusSnapshot{}, webaccess.ErrUnavailable
		}
		postgresState := administration.HealthUnknown
		if controlState == administration.HealthHealthy {
			postgresState = reader.probe(ctx, "/readyz", "ready")
		}
		var freshness platformhealth.Snapshot
		freshnessAvailable := false
		if controlState == administration.HealthHealthy && postgresState == administration.HealthHealthy {
			freshness, freshnessAvailable = reader.readFreshness(ctx)
		}
		return administration.BuildPlatformStatusSnapshot(reader.static.now().UTC().Truncate(time.Microsecond), administration.PlatformStatusFacts{
			ControlPlane: controlState, PostgreSQL: postgresState, FreshnessAvailable: freshnessAvailable,
			Worker: freshness.Worker, Collector: freshness.Collector, ProductVersion: reader.static.productVersion,
		})
	}
	if webaccess.ValidateGovernedPrincipal(principal) != nil || ValidateAdministrationReadRequest(request) != nil ||
		request.Scope != administration.ScopeOrganization || request.OrganizationID != reader.organizationID ||
		principal.OrganizationID != reader.organizationID || !principalHasRole(principal, webaccess.RoleOrganizationAdministrator) {
		return administration.StatusSnapshot{}, webaccess.ErrForbidden
	}
	upstream, err := http.NewRequestWithContext(ctx, http.MethodGet, reader.baseURL+"/v1/administration/status", nil)
	if err != nil {
		return administration.StatusSnapshot{}, webaccess.ErrInvalidContract
	}
	upstream.Header.Set("Accept", "application/json")
	upstream.Header.Set("Authorization", "Bearer "+reader.credential.Reveal())
	response, err := reader.client.Do(upstream)
	if err != nil {
		return administration.StatusSnapshot{}, webaccess.ErrUnavailable
	}
	defer response.Body.Close()
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || mediaErr != nil || mediaType != "application/json" || response.ContentLength > reader.maximumBody {
		return administration.StatusSnapshot{}, webaccess.ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, reader.maximumBody+1))
	if err != nil || int64(len(body)) > reader.maximumBody {
		return administration.StatusSnapshot{}, webaccess.ErrUnavailable
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var snapshot administration.StatusSnapshot
	if decoder.Decode(&snapshot) != nil || decoder.Decode(&struct{}{}) != io.EOF || administration.ValidateStatusSnapshot(snapshot) != nil ||
		snapshot.Scope != administration.ScopeOrganization || snapshot.OrganizationID != reader.organizationID {
		return administration.StatusSnapshot{}, webaccess.ErrUnavailable
	}
	for index := range snapshot.Records {
		if snapshot.Records[index].Area == administration.AreaIdentityProvider {
			snapshot.Records[index].ConfigurationState = administration.ConfigurationConfigured
			snapshot.Records[index].HealthState = administration.HealthUnknown
			snapshot.Records[index].ReasonCode = administration.ReasonConfigurationPresentCheckOpen
			snapshot.Records[index].ConfigurationVersion = reader.static.identityConfigurationVersion
		}
	}
	if administration.ValidateStatusSnapshot(snapshot) != nil {
		return administration.StatusSnapshot{}, webaccess.ErrUnavailable
	}
	return snapshot.DefensiveCopy(), nil
}

func (reader *EvaluationControlPlaneAdministrationReader) readFreshness(ctx context.Context) (platformhealth.Snapshot, bool) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, reader.baseURL+"/v1/platform/component-freshness", nil)
	if err != nil {
		return platformhealth.Snapshot{}, false
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+reader.platformCredential.Reveal())
	response, err := reader.client.Do(request)
	if err != nil {
		return platformhealth.Snapshot{}, false
	}
	defer response.Body.Close()
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || mediaErr != nil || mediaType != "application/json" || response.ContentLength > 2048 {
		return platformhealth.Snapshot{}, false
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 2049))
	if err != nil || len(body) > 2048 {
		return platformhealth.Snapshot{}, false
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var snapshot platformhealth.Snapshot
	if decoder.Decode(&snapshot) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		platformhealth.ValidateSnapshotAt(snapshot, reader.static.now().UTC().Truncate(time.Microsecond), platformhealth.DefaultFreshnessWindow) != nil {
		return platformhealth.Snapshot{}, false
	}
	return snapshot.DefensiveCopy(), true
}

func (reader *EvaluationControlPlaneAdministrationReader) probe(ctx context.Context, path, healthyValue string) administration.HealthState {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, reader.baseURL+path, nil)
	if err != nil {
		return administration.HealthUnavailable
	}
	request.Header.Set("Accept", "application/json")
	response, err := reader.client.Do(request)
	if err != nil {
		return administration.HealthUnavailable
	}
	defer response.Body.Close()
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/json" || response.ContentLength > 1024 ||
		(response.StatusCode != http.StatusOK && response.StatusCode != http.StatusServiceUnavailable) {
		return administration.HealthUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1025))
	if err != nil || len(body) > 1024 {
		return administration.HealthUnavailable
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var value struct {
		Status string `json:"status"`
	}
	if decoder.Decode(&value) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return administration.HealthUnavailable
	}
	if response.StatusCode == http.StatusOK && value.Status == healthyValue {
		return administration.HealthHealthy
	}
	return administration.HealthUnavailable
}
