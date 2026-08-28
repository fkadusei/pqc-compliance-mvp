package webbff

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

func TestDashboardReadContractsAreClosedAndDefensive(t *testing.T) {
	valid := DashboardReadRequest{SchemaVersion: DashboardReadSchemaVersion, Operation: DashboardAssetPage, OrganizationID: "org-001", Query: "limit=50"}
	if err := ValidateDashboardReadRequest(valid); err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*DashboardReadRequest){
		"schema":        func(value *DashboardReadRequest) { value.SchemaVersion = "2.0.0" },
		"organization":  func(value *DashboardReadRequest) { value.OrganizationID = "bad org" },
		"operation":     func(value *DashboardReadRequest) { value.Operation = "TARGET_SELECTED" },
		"asset on page": func(value *DashboardReadRequest) { value.AssetID = "asset-001" },
		"query control": func(value *DashboardReadRequest) { value.Query = "limit=5\nX-Role:admin" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			mutate(&candidate)
			if ValidateDashboardReadRequest(candidate) == nil {
				t.Fatal("invalid dashboard request accepted")
			}
		})
	}
	response := DashboardReadResponse{StatusCode: 200, Body: []byte(`{"items":[]}`)}
	if ValidateDashboardReadResponse(response) != nil {
		t.Fatal("valid dashboard response rejected")
	}
	copyResponse := response.DefensiveCopy()
	copyResponse.Body[0] = '['
	if response.Body[0] != '{' {
		t.Fatal("dashboard response retained caller-owned bytes")
	}
	for _, candidate := range []DashboardReadResponse{{StatusCode: 201, Body: response.Body}, {StatusCode: 200, Body: []byte(`[]`)}, {StatusCode: 200, Body: []byte(`{} {}`)}, {StatusCode: 200, Body: bytes.Repeat([]byte{'a'}, MaximumDashboardResponseBytes+1)}} {
		if ValidateDashboardReadResponse(candidate) == nil {
			t.Fatalf("invalid dashboard response accepted: %+v", candidate)
		}
	}
}

func TestDashboardContextRequestsAreStrictAndBounded(t *testing.T) {
	valid := []DashboardReadRequest{
		{SchemaVersion: DashboardReadSchemaVersion, Operation: DashboardAssetHistory, OrganizationID: "org-001", AssetID: "asset-001", Query: "limit=25"},
		{SchemaVersion: DashboardReadSchemaVersion, Operation: DashboardRelationships, OrganizationID: "org-001", AssetID: "asset-001", Query: "cursor=opaque"},
		{SchemaVersion: DashboardReadSchemaVersion, Operation: DashboardEvidenceCompare, OrganizationID: "org-001", AssetID: "asset-001", Query: "baseline_id=scan-1&baseline_kind=NATIVE_SIGNED_SCAN&current_id=scan-2&current_kind=NATIVE_SIGNED_SCAN"},
	}
	for _, request := range valid {
		if err := ValidateDashboardReadRequest(request); err != nil {
			t.Fatalf("valid request=%+v error=%v", request, err)
		}
	}
	invalid := []DashboardReadRequest{
		{SchemaVersion: DashboardReadSchemaVersion, Operation: DashboardAssetHistory, OrganizationID: "org-001", AssetID: "asset-001", Query: "limit=101"},
		{SchemaVersion: DashboardReadSchemaVersion, Operation: DashboardRelationships, OrganizationID: "org-001", AssetID: "asset-001", Query: "depth=2"},
		{SchemaVersion: DashboardReadSchemaVersion, Operation: DashboardEvidenceCompare, OrganizationID: "org-001", AssetID: "asset-001", Query: "baseline_id=scan-1&baseline_kind=NATIVE_SIGNED_SCAN&current_id=bad%2Fid&current_kind=NATIVE_SIGNED_SCAN"},
	}
	for _, request := range invalid {
		if ValidateDashboardReadRequest(request) == nil {
			t.Fatalf("invalid request accepted: %+v", request)
		}
	}
}

func TestDashboardAssetQueryValidationRejectsAmbiguityAndExpansion(t *testing.T) {
	for _, valid := range []url.Values{{}, {"limit": {"25"}, "type": {"repository"}, "pqc_status": {"RED"}}, {"cursor": {"opaque"}}} {
		if err := validateDashboardAssetQuery(valid); err != nil {
			t.Fatalf("valid query=%v error=%v", valid, err)
		}
	}
	for _, invalid := range []url.Values{
		{"limit": {"01"}}, {"limit": {"101"}}, {"limit": {"25", "50"}}, {"sort": {"name"}}, {"source_kind": {"native"}},
		{"pqc_status": {"PASS"}}, {"platform": {""}}, {"owner_team": {strings.Repeat("x", 257)}}, {"cursor": {strings.Repeat("x", 2049)}},
	} {
		if validateDashboardAssetQuery(invalid) == nil {
			t.Fatalf("invalid query accepted: %v", invalid)
		}
	}
}

func TestDashboardContextQueryValidationRejectsTraversalAndAmbiguity(t *testing.T) {
	for _, valid := range []url.Values{{}, {"limit": {"20"}}, {"cursor": {"opaque"}}} {
		if err := validateDashboardPageQuery(valid); err != nil {
			t.Fatalf("valid page query=%v error=%v", valid, err)
		}
	}
	for _, invalid := range []url.Values{{"limit": {"020"}}, {"limit": {"101"}}, {"cursor": {"a", "b"}}, {"depth": {"2"}}, {"cursor": {strings.Repeat("x", 2049)}}} {
		if validateDashboardPageQuery(invalid) == nil {
			t.Fatalf("invalid page query accepted: %v", invalid)
		}
	}
	validComparison := url.Values{"baseline_kind": {"EXTERNAL_EVIDENCE_IMPORT"}, "baseline_id": {"import-1"}, "current_kind": {"NATIVE_SIGNED_SCAN"}, "current_id": {"job-2"}}
	if err := validateDashboardComparisonQuery(validComparison); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(url.Values){
		func(value url.Values) { value.Del("baseline_id") },
		func(value url.Values) { value["baseline_kind"] = []string{"UNKNOWN"} },
		func(value url.Values) { value["current_id"] = []string{"job/2"} },
		func(value url.Values) { value["depth"] = []string{"2"} },
		func(value url.Values) {
			value["current_kind"] = []string{"NATIVE_SIGNED_SCAN", "EXTERNAL_EVIDENCE_IMPORT"}
		},
	} {
		candidate := cloneValues(validComparison)
		mutate(candidate)
		if validateDashboardComparisonQuery(candidate) == nil {
			t.Fatalf("invalid comparison query accepted: %v", candidate)
		}
	}
}

func cloneValues(value url.Values) url.Values {
	result := url.Values{}
	for key, entries := range value {
		result[key] = append([]string(nil), entries...)
	}
	return result
}

func TestEvaluationDashboardReaderBindsTenantPathAndCredential(t *testing.T) {
	credential, _ := webaccess.NewSensitiveValue(strings.Repeat("s", 40))
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		if request.Method != http.MethodGet || request.URL.Path != "/v1/dashboard/assets" || request.URL.RawQuery != "limit=25&pqc_status=RED" ||
			request.Header.Get("Authorization") != "Bearer "+credential.Reveal() || request.Header.Get("Cookie") != "" {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"schema_version":"1.1.0","snapshot_at":"2026-08-27T00:00:00Z","items":[]}`))
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	reader, err := NewEvaluationDashboardReader(EvaluationDashboardReaderConfig{OrganizationID: "org-001", BaseURL: server.URL, Credential: credential}, client)
	if err != nil {
		t.Fatal(err)
	}
	principal := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "user-001", Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}
	request := DashboardReadRequest{SchemaVersion: DashboardReadSchemaVersion, Operation: DashboardAssetPage, OrganizationID: "org-001", Query: "limit=25&pqc_status=RED"}
	response, err := reader.Read(t.Context(), principal, request)
	if err != nil || response.StatusCode != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("response=%+v calls=%d error=%v", response, calls.Load(), err)
	}
	other := principal
	other.OrganizationID = "org-002"
	request.OrganizationID = "org-002"
	if _, err := reader.Read(t.Context(), other, request); !errors.Is(err, webaccess.ErrForbidden) || calls.Load() != 1 {
		t.Fatalf("cross-tenant error=%v calls=%d", err, calls.Load())
	}
	if _, err := SelectDashboardReader(EvaluationDashboardReaderName, webaccess.ModeProduction, []DashboardReader{reader}); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("production selected evaluation reader: %v", err)
	}
}

func TestEvaluationDashboardReaderRejectsRedirectAndMalformedResponse(t *testing.T) {
	credential, _ := webaccess.NewSensitiveValue(strings.Repeat("s", 40))
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Query().Get("cursor") == "redirect" {
			http.Redirect(writer, request, "/other", http.StatusFound)
			return
		}
		writer.Header().Set("Content-Type", "text/plain")
		_, _ = writer.Write([]byte("provider-secret-canary"))
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	reader, _ := NewEvaluationDashboardReader(EvaluationDashboardReaderConfig{OrganizationID: "org-001", BaseURL: server.URL, Credential: credential}, client)
	principal := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "user-001", Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}
	for _, query := range []string{"cursor=redirect", "limit=25"} {
		_, err := reader.Read(context.Background(), principal, DashboardReadRequest{SchemaVersion: DashboardReadSchemaVersion, Operation: DashboardAssetPage, OrganizationID: "org-001", Query: query})
		if !errors.Is(err, webaccess.ErrUnavailable) || strings.Contains(err.Error(), "provider-secret-canary") {
			t.Fatalf("query=%q error=%v", query, err)
		}
	}
}

func TestEvaluationDashboardReaderRejectsWeakCredentialAndHostnameLoopback(t *testing.T) {
	client := &http.Client{Transport: http.DefaultTransport, Timeout: 5 * time.Second}
	short, _ := webaccess.NewSensitiveValue("short-token")
	if _, err := NewEvaluationDashboardReader(EvaluationDashboardReaderConfig{OrganizationID: "org-001", BaseURL: "https://control.example.com", Credential: short}, client); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("short credential error=%v", err)
	}
	credential, _ := webaccess.NewSensitiveValue(strings.Repeat("s", 40))
	if _, err := NewEvaluationDashboardReader(EvaluationDashboardReaderConfig{OrganizationID: "org-001", BaseURL: "http://localhost:8080", Credential: credential}, client); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("hostname loopback error=%v", err)
	}
}
