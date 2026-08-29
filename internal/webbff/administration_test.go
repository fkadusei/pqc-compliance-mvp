package webbff

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/administration"
	"github.com/example/pqcscan/internal/webaccess"
)

type fakeAdministrationReader struct {
	snapshot administration.StatusSnapshot
	calls    atomic.Int32
}

type trackedRequestBody struct{ reads atomic.Int32 }

func (body *trackedRequestBody) Read(buffer []byte) (int, error) {
	body.reads.Add(1)
	if len(buffer) != 0 {
		buffer[0] = 'x'
		return 1, nil
	}
	return 0, nil
}

func (*trackedRequestBody) Close() error { return nil }

func (*fakeAdministrationReader) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-fake-administration", Class: webaccess.ClassEvaluation}
}

func (reader *fakeAdministrationReader) Read(context.Context, webaccess.GovernedPrincipal, AdministrationReadRequest) (administration.StatusSnapshot, error) {
	reader.calls.Add(1)
	return reader.snapshot.DefensiveCopy(), nil
}

func TestEvaluationAdministrationReaderUsesClosedRoleScopedUnknownStatus(t *testing.T) {
	now := time.Date(2026, 8, 29, 18, 0, 0, 0, time.UTC)
	reader, err := NewEvaluationAdministrationReader(EvaluationAdministrationReaderConfig{OrganizationID: "org-001",
		IdentityConfigurationVersion: "1.1.0", ProductVersion: "0.58.0", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	organizationAdmin := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-001",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}
	organizationRequest := AdministrationReadRequest{SchemaVersion: AdministrationReadSchemaVersion, Scope: administration.ScopeOrganization, OrganizationID: "org-001"}
	snapshot, err := reader.Read(t.Context(), organizationAdmin, organizationRequest)
	if err != nil || administration.ValidateStatusSnapshot(snapshot) != nil || len(snapshot.Records) != 7 {
		t.Fatalf("organization snapshot=%+v error=%v", snapshot, err)
	}
	body, _ := json.Marshal(snapshot)
	for _, canary := range []string{"secret-canary", "password", "private_key", "raw_error", "vaultkvv2://"} {
		if strings.Contains(strings.ToLower(string(body)), canary) {
			t.Fatalf("snapshot contains prohibited value %q", canary)
		}
	}
	if snapshot.Records[0].Area != administration.AreaDiagnosticLogging || snapshot.Records[0].ReasonCode != administration.ReasonCapabilityNotBuilt {
		t.Fatalf("records are not closed and deterministic: %+v", snapshot.Records)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, readErr := reader.Read(cancelled, organizationAdmin, organizationRequest); readErr == nil {
		t.Fatal("cancelled administration read accepted")
	}

	operator := webaccess.GovernedPrincipal{OrganizationID: "operator-context", Subject: "operator-001",
		Roles: []webaccess.Role{webaccess.RolePlatformOperator}, RevocationVersion: 1}
	platformRequest := AdministrationReadRequest{SchemaVersion: AdministrationReadSchemaVersion, Scope: administration.ScopePlatform}
	platform, err := reader.Read(t.Context(), operator, platformRequest)
	if err != nil || administration.ValidateStatusSnapshot(platform) != nil || platform.OrganizationID != "" {
		t.Fatalf("platform snapshot=%+v error=%v", platform, err)
	}

	for name, test := range map[string]struct {
		principal webaccess.GovernedPrincipal
		request   AdministrationReadRequest
	}{
		"wrong tenant":       {organizationAdmin, AdministrationReadRequest{SchemaVersion: AdministrationReadSchemaVersion, Scope: administration.ScopeOrganization, OrganizationID: "org-002"}},
		"role confusion":     {organizationAdmin, platformRequest},
		"scope substitution": {operator, organizationRequest},
	} {
		t.Run(name, func(t *testing.T) {
			if _, readErr := reader.Read(t.Context(), test.principal, test.request); readErr == nil {
				t.Fatal("substituted administration request accepted")
			}
		})
	}
	if _, err := SelectAdministrationReader(EvaluationAdministrationReaderName, webaccess.ModeProduction, []AdministrationReader{reader}); err == nil {
		t.Fatal("evaluation reader selected in production")
	}
}

func TestAdministrationStatusRouteAndShellAreRoleScopedAndSecretFree(t *testing.T) {
	now := time.Date(2026, 8, 29, 18, 0, 0, 0, time.UTC)
	reader, _ := NewEvaluationAdministrationReader(EvaluationAdministrationReaderConfig{OrganizationID: "org-001",
		IdentityConfigurationVersion: "1.1.0", ProductVersion: "0.58.0", Now: func() time.Time { return now }})
	principal := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-001",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}
	harness := newHarnessWithReaders(t, webaccess.ModeEvaluation, newMemorySessions(), principal, nil, reader)
	session, _, _, _ := harness.login(t)

	statusRequest, _ := http.NewRequest(http.MethodGet, harness.server.URL+AdministrationStatusPath, nil)
	statusRequest.AddCookie(session)
	response, err := harness.client.Do(statusRequest)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" ||
		!strings.Contains(string(body), `"scope":"ORGANIZATION_ADMINISTRATION"`) || strings.Contains(string(body), "secret-canary") {
		t.Fatalf("status=%d body=%s", response.StatusCode, body)
	}

	shellRequest, _ := http.NewRequest(http.MethodGet, harness.server.URL+AdministrationPath, nil)
	shellRequest.AddCookie(session)
	response, _ = harness.client.Do(shellRequest)
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "Configuration and health") ||
		!strings.Contains(string(body), "Identity provider") || !strings.Contains(string(body), "UNKNOWN") ||
		!strings.Contains(string(body), "Active administration scope") || !strings.Contains(string(body), "Organization administrator") ||
		!strings.Contains(string(body), "Workers and Collectors are deployment-wide services") || strings.Contains(string(body), "secret-canary") {
		t.Fatalf("shell status=%d body=%s", response.StatusCode, body)
	}

	queryRequest, _ := http.NewRequest(http.MethodGet, harness.server.URL+AdministrationStatusPath+"?scope=PLATFORM_OPERATIONS", nil)
	queryRequest.AddCookie(session)
	response, _ = harness.client.Do(queryRequest)
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("browser-selected scope status=%d", response.StatusCode)
	}
	chunkedRequest, _ := http.NewRequest(http.MethodGet, harness.server.URL+AdministrationStatusPath, strings.NewReader("unexpected"))
	chunkedRequest.ContentLength = -1
	chunkedRequest.TransferEncoding = []string{"chunked"}
	chunkedRequest.AddCookie(session)
	response, _ = harness.client.Do(chunkedRequest)
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("chunked body status=%d", response.StatusCode)
	}

	operator := webaccess.GovernedPrincipal{OrganizationID: "operator-context", Subject: "operator-001",
		Roles: []webaccess.Role{webaccess.RolePlatformOperator}, RevocationVersion: 1}
	operatorHarness := newHarnessWithReaders(t, webaccess.ModeEvaluation, newMemorySessions(), operator, nil, reader)
	operatorSession, _, _, _ := operatorHarness.login(t)
	operatorRequest, _ := http.NewRequest(http.MethodGet, operatorHarness.server.URL+AdministrationStatusPath, nil)
	operatorRequest.AddCookie(operatorSession)
	response, _ = operatorHarness.client.Do(operatorRequest)
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"scope":"PLATFORM_OPERATIONS"`) ||
		strings.Contains(string(body), "organization_id") || strings.Contains(string(body), "operator-context") {
		t.Fatalf("platform status=%d body=%s", response.StatusCode, body)
	}
	operatorShellRequest, _ := http.NewRequest(http.MethodGet, operatorHarness.server.URL+AdministrationPath, nil)
	operatorShellRequest.AddCookie(operatorSession)
	response, _ = operatorHarness.client.Do(operatorShellRequest)
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "Platform operations") ||
		!strings.Contains(string(body), "Platform operator") || !strings.Contains(string(body), "Workers") ||
		!strings.Contains(string(body), "Collectors") || !strings.Contains(string(body), "does not grant access to customer organization assets") ||
		strings.Contains(string(body), "operator-context") || strings.Contains(string(body), "Organization administrators") {
		t.Fatalf("platform shell=%d body=%s", response.StatusCode, body)
	}
}

func TestAdministrationStatusDeniesNonAdministratorBeforeReader(t *testing.T) {
	reader := &fakeAdministrationReader{}
	principal := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "analyst-001",
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}
	harness := newHarnessWithReaders(t, webaccess.ModeEvaluation, newMemorySessions(), principal, nil, reader)
	session, _, _, _ := harness.login(t)
	request, _ := http.NewRequest(http.MethodGet, harness.server.URL+AdministrationStatusPath, nil)
	request.AddCookie(session)
	response, _ := harness.client.Do(request)
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d", response.StatusCode)
	}
	if reader.calls.Load() != 0 {
		t.Fatal("non-administrator reached administration reader")
	}
}

func TestAdministrationBodyGuardAcceptsHTTP2StyleBodylessNavigation(t *testing.T) {
	bodyless := httptest.NewRequest(http.MethodGet, "https://example.test/admin", nil)
	bodyless.ContentLength = -1
	bodyless.Body = io.NopCloser(strings.NewReader(""))
	if administrationRequestHasBody(bodyless) {
		t.Fatal("HTTP/2-style empty navigation was treated as a request body")
	}

	unknownLengthBody := httptest.NewRequest(http.MethodGet, "https://example.test/admin", nil)
	unknownLengthBody.ContentLength = -1
	unknownLengthBody.Body = io.NopCloser(strings.NewReader("x"))
	if !administrationRequestHasBody(unknownLengthBody) {
		t.Fatal("unknown-length request content was accepted")
	}

	chunked := httptest.NewRequest(http.MethodGet, "https://example.test/admin", nil)
	chunked.ContentLength = -1
	chunked.TransferEncoding = []string{"chunked"}
	if !administrationRequestHasBody(chunked) {
		t.Fatal("chunked request was accepted")
	}
}

func TestAdministrationDoesNotProbeUnknownBodyBeforeAuthentication(t *testing.T) {
	body := &trackedRequestBody{}
	request := httptest.NewRequest(http.MethodGet, "https://example.test/admin", nil)
	request.ContentLength = -1
	request.Body = body
	response := httptest.NewRecorder()
	(&Handler{}).administrationShell(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != LoginPath+"?return_route="+AdministrationReturnRoute || body.reads.Load() != 0 {
		t.Fatalf("status=%d location=%q body reads=%d", response.Code, response.Header().Get("Location"), body.reads.Load())
	}
}

func TestAdministrationStatusRejectsReaderScopeSubstitution(t *testing.T) {
	now := time.Date(2026, 8, 29, 18, 0, 0, 0, time.UTC)
	evaluation, _ := NewEvaluationAdministrationReader(EvaluationAdministrationReaderConfig{OrganizationID: "org-001",
		IdentityConfigurationVersion: "1.1.0", ProductVersion: "0.58.0", Now: func() time.Time { return now }})
	operator := webaccess.GovernedPrincipal{OrganizationID: "operator-context", Subject: "operator-001",
		Roles: []webaccess.Role{webaccess.RolePlatformOperator}, RevocationVersion: 1}
	platform, _ := evaluation.Read(t.Context(), operator, AdministrationReadRequest{SchemaVersion: AdministrationReadSchemaVersion, Scope: administration.ScopePlatform})
	reader := &fakeAdministrationReader{snapshot: platform}
	admin := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-001",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}
	harness := newHarnessWithReaders(t, webaccess.ModeEvaluation, newMemorySessions(), admin, nil, reader)
	session, _, _, _ := harness.login(t)
	request, _ := http.NewRequest(http.MethodGet, harness.server.URL+AdministrationStatusPath, nil)
	request.AddCookie(session)
	response, _ := harness.client.Do(request)
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || strings.Contains(string(body), "PLATFORM_OPERATIONS") ||
		!strings.Contains(string(body), "administration_unavailable") {
		t.Fatalf("status=%d body=%s", response.StatusCode, body)
	}
}
