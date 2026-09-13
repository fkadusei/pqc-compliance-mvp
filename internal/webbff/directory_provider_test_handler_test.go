package webbff

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/directorytestflow"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type directoryHandlerFlow struct {
	candidate providermanagement.Candidate
	err       error
	mode      webaccess.DeploymentMode
	login     string
	source    string
	password  string
	calls     int
}

func (flow *directoryHandlerFlow) ProviderOrganizationID() string {
	return flow.candidate.OrganizationID
}
func (flow *directoryHandlerFlow) DeploymentMode() webaccess.DeploymentMode {
	if flow.mode == "" {
		return webaccess.ModeEvaluation
	}
	return flow.mode
}
func (flow *directoryHandlerFlow) Test(_ context.Context, _, _, _ webaccess.OpaqueValue, _ providermanagement.BrowserCommand,
	login string, password *directory.Password, source string) (providermanagement.Result, error) {
	flow.calls++
	flow.login, flow.source = login, source
	_ = password.Use(func(value []byte) error { flow.password = string(value); return nil })
	if flow.err != nil {
		return providermanagement.Result{}, flow.err
	}
	return providermanagement.Result{Candidate: flow.candidate.DefensiveCopy()}, nil
}

func TestDirectoryProviderTestHandlerUsesPrivateOneUseForm(t *testing.T) {
	now := time.Date(2026, 9, 8, 20, 0, 0, 0, time.UTC)
	configuration := providermanagement.Configuration{IdentityProfile: identityprofile.IdentityLDAP, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, ExternalGroupID: "550e8400-e29b-41d4-a716-446655440000",
		PublicTrustReference: "trust:ldap:v1", CredentialReference: "custody:ldap:v1",
		Directory: &providermanagement.DirectoryConfiguration{SchemaVersion: directory.SchemaVersion,
			Endpoint: "ldaps://ldap.example.test:636", Transport: directory.TransportLDAPS, TLSProfile: directory.TLSProfileVersion,
			ServerName: "ldap.example.test", BaseDN: "dc=example,dc=test", LoginAttribute: "uid", UserObjectClass: "inetOrgPerson",
			StableIDAttribute: "entryUUID", StableIDKind: directory.StableEntryUUID, GroupStrategy: directory.GroupsLDAPEntryUUID,
			MaximumGroups: 64, OperationTimeoutSeconds: 5}}
	digest, _ := providermanagement.ConfigurationDigest(configuration)
	candidate := providermanagement.Candidate{SchemaVersion: providermanagement.SchemaVersion, OrganizationID: "org-directory",
		ProviderID: "corporate-ldap", DisplayName: "Corporate LDAP", Plane: identityprofile.PlaneAdministration,
		State: providermanagement.StateTested, Version: 2, ConfigurationDigest: digest, Configuration: configuration,
		LatestTestID: "directory-test", CreatedAt: now, UpdatedAt: now}
	flow := &directoryHandlerFlow{candidate: candidate}
	config := ProviderManagementHandlerConfig{SchemaVersion: ProviderManagementHandlerSchemaVersion,
		PrivateOrigin: "https://admin.example.test", OrganizationID: candidate.OrganizationID, PrivateOnly: true, MaximumConcurrent: 2}
	handler, err := NewDirectoryProviderTestHandler(config, flow)
	if err != nil {
		t.Fatal(err)
	}
	productionFlow := *flow
	productionFlow.mode = webaccess.ModeProduction
	if _, err := NewProductionDirectoryProviderTestHandler(config, &productionFlow); err != nil {
		t.Fatalf("production directory handler rejected: %v", err)
	}
	if _, err := NewProductionDirectoryProviderTestHandler(config, flow); err == nil {
		t.Fatal("production directory handler accepted evaluation flow")
	}
	mux, err := NewPrivateDirectoryProviderTestMux(handler)
	if err != nil {
		t.Fatal(err)
	}
	session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	confirmation, _, _ := webaccess.IssueCorrelation(webaccess.PurposeProviderMutation)
	form := url.Values{"schema_version": {providermanagement.SchemaVersion}, "request_id": {"directory-request"},
		"test_id": {"directory-test"}, "provider_id": {candidate.ProviderID}, "expected_provider_version": {"1"},
		"login": {"alice"}, "password": {"credential-canary"}}
	request := httptest.NewRequest(http.MethodPost, config.PrivateOrigin+"/admin/api/identity-providers/test/directory", strings.NewReader(form.Encode()))
	request.TLS = &tls.ConnectionState{}
	request.Host, request.RemoteAddr = "admin.example.test", "192.0.2.10:42000"
	request.Header.Set("Origin", config.PrivateOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-CSRF-Token", csrf.Reveal())
	request.Header.Set("X-Provider-Confirmation", confirmation.Reveal())
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session.Reveal()})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf.Reveal()})
	response := &deadlineResponseRecorder{ResponseRecorder: httptest.NewRecorder()}
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || flow.calls != 1 || flow.login != "alice" || flow.password != "credential-canary" || len(flow.source) != 96 {
		t.Fatalf("status=%d body=%s calls=%d login=%q source=%q", response.Code, response.Body.String(), flow.calls, flow.login, flow.source)
	}
	if strings.Contains(response.Body.String(), "credential-canary") {
		t.Fatal("credential reached response")
	}
	var returned providermanagement.Candidate
	if json.Unmarshal(response.Body.Bytes(), &returned) != nil || returned.State != providermanagement.StateTested {
		t.Fatalf("unexpected result: %s", response.Body.String())
	}

	flow.err = directorytestflow.ErrAuthenticationFailed
	request = request.Clone(t.Context())
	request.Body = ioNopCloserString(form.Encode())
	response = &deadlineResponseRecorder{ResponseRecorder: httptest.NewRecorder()}
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), "credential") {
		t.Fatalf("unsafe authentication failure: %d %s", response.Code, response.Body.String())
	}
}

func ioNopCloserString(value string) *readCloser {
	return &readCloser{Reader: strings.NewReader(value)}
}

type readCloser struct{ *strings.Reader }

func (reader *readCloser) Close() error { return nil }

type deadlineResponseRecorder struct{ *httptest.ResponseRecorder }

func (*deadlineResponseRecorder) SetReadDeadline(time.Time) error  { return nil }
func (*deadlineResponseRecorder) SetWriteDeadline(time.Time) error { return nil }
