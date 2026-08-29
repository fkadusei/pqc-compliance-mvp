package webbff

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/administration"
	"github.com/example/pqcscan/internal/platformhealth"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestControlPlaneAdministrationReaderVerifiesTenantAuthorityAndOverlaysIdentity(t *testing.T) {
	now := time.Date(2026, 8, 29, 20, 0, 0, 0, time.UTC)
	platformToken := strings.Repeat("p", 32)
	snapshot, _ := administration.BuildOrganizationStatusSnapshot("org-001", now, administration.OrganizationStatusFacts{
		IntegrationsConfigured: true, PoliciesConfigured: true, AuditAvailable: true,
	})
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/livez" || request.URL.Path == "/readyz" {
			if request.Header.Get("Authorization") != "" {
				writer.WriteHeader(http.StatusForbidden)
				return
			}
			writer.Header().Set("Content-Type", "application/json")
			if request.URL.Path == "/livez" {
				_, _ = writer.Write([]byte(`{"status":"live"}`))
			} else {
				_, _ = writer.Write([]byte(`{"status":"ready"}`))
			}
			return
		}
		if request.URL.Path == "/v1/platform/component-freshness" {
			if request.URL.RawQuery != "" || request.Header.Get("Authorization") != "Bearer "+platformToken {
				writer.WriteHeader(http.StatusForbidden)
				return
			}
			freshness, _ := platformhealth.BuildSnapshot(now, 10*time.Minute, now.Add(-time.Minute), now.Add(-2*time.Minute))
			writer.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(writer).Encode(freshness)
			return
		}
		if request.URL.Path != "/v1/administration/status" || request.URL.RawQuery != "" || request.Header.Get("Authorization") != "Bearer "+strings.Repeat("t", 32) {
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(snapshot)
	}))
	defer upstream.Close()
	credential, _ := webaccess.NewSensitiveValue(strings.Repeat("t", 32))
	platformCredential, _ := webaccess.NewSensitiveValue(platformToken)
	client := upstream.Client()
	client.Timeout = 5 * time.Second
	reader, err := NewEvaluationControlPlaneAdministrationReader(EvaluationControlPlaneAdministrationReaderConfig{
		OrganizationID: "org-001", BaseURL: upstream.URL, Credential: credential, PlatformCredential: platformCredential,
		IdentityConfigurationVersion: "1.1.0", ProductVersion: "0.61.0", Now: func() time.Time { return now }, MaximumBodyBytes: 32 << 10}, client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewEvaluationControlPlaneAdministrationReader(EvaluationControlPlaneAdministrationReaderConfig{
		OrganizationID: "org-001", BaseURL: upstream.URL, Credential: credential, PlatformCredential: credential,
		IdentityConfigurationVersion: "1.1.0", ProductVersion: "0.61.0", Now: func() time.Time { return now }}, client); err == nil {
		t.Fatal("organization and platform authority accepted one shared credential")
	}
	principal := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-001",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}
	result, err := reader.Read(t.Context(), principal, AdministrationReadRequest{SchemaVersion: AdministrationReadSchemaVersion,
		Scope: administration.ScopeOrganization, OrganizationID: "org-001"})
	if err != nil || administration.ValidateStatusSnapshot(result) != nil {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	for _, record := range result.Records {
		if record.Area == administration.AreaIdentityProvider && (record.ConfigurationState != administration.ConfigurationConfigured ||
			record.ReasonCode != administration.ReasonConfigurationPresentCheckOpen || record.ConfigurationVersion != "1.1.0") {
			t.Fatalf("identity overlay=%+v", record)
		}
	}
	wrong := principal
	wrong.OrganizationID = "org-002"
	if _, err := reader.Read(t.Context(), wrong, AdministrationReadRequest{SchemaVersion: AdministrationReadSchemaVersion,
		Scope: administration.ScopeOrganization, OrganizationID: "org-001"}); err == nil {
		t.Fatal("wrong tenant reached organization status")
	}
	operator := webaccess.GovernedPrincipal{OrganizationID: "operator-context", Subject: "operator-001",
		Roles: []webaccess.Role{webaccess.RolePlatformOperator}, RevocationVersion: 1}
	platform, err := reader.Read(t.Context(), operator, AdministrationReadRequest{SchemaVersion: AdministrationReadSchemaVersion,
		Scope: administration.ScopePlatform})
	if err != nil || administration.ValidateStatusSnapshot(platform) != nil ||
		statusForArea(platform, administration.AreaControlPlane).HealthState != administration.HealthHealthy ||
		statusForArea(platform, administration.AreaPostgreSQL).HealthState != administration.HealthHealthy ||
		statusForArea(platform, administration.AreaWorkers).ReasonCode != administration.ReasonAuthenticatedHeartbeatFresh ||
		statusForArea(platform, administration.AreaCollectors).ReasonCode != administration.ReasonAuthenticatedHeartbeatFresh || platform.OrganizationID != "" {
		t.Fatalf("platform=%+v error=%v", platform, err)
	}
}

func statusForArea(snapshot administration.StatusSnapshot, area administration.Area) administration.StatusRecord {
	for _, record := range snapshot.Records {
		if record.Area == area {
			return record
		}
	}
	return administration.StatusRecord{}
}

func TestControlPlaneAdministrationReaderFailsFreshnessClosedWithoutLeakingUpstream(t *testing.T) {
	now := time.Date(2026, 8, 29, 20, 0, 0, 0, time.UTC)
	platformToken := strings.Repeat("p", 32)
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/livez":
			_, _ = writer.Write([]byte(`{"status":"live"}`))
		case "/readyz":
			_, _ = writer.Write([]byte(`{"status":"ready"}`))
		case "/v1/platform/component-freshness":
			if request.Header.Get("Authorization") != "Bearer "+platformToken {
				t.Fatal("freshness request used substituted authority")
			}
			writer.WriteHeader(http.StatusInternalServerError)
			_, _ = writer.Write([]byte(`{"error":"password=secret-canary","organization_id":"org-secret"}`))
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	organizationCredential, _ := webaccess.NewSensitiveValue(strings.Repeat("t", 32))
	platformCredential, _ := webaccess.NewSensitiveValue(platformToken)
	client := upstream.Client()
	client.Timeout = 5 * time.Second
	reader, err := NewEvaluationControlPlaneAdministrationReader(EvaluationControlPlaneAdministrationReaderConfig{
		OrganizationID: "org-001", BaseURL: upstream.URL, Credential: organizationCredential, PlatformCredential: platformCredential,
		IdentityConfigurationVersion: "1.1.0", ProductVersion: "0.61.0", Now: func() time.Time { return now }}, client)
	if err != nil {
		t.Fatal(err)
	}
	operator := webaccess.GovernedPrincipal{OrganizationID: "operator-context", Subject: "operator-001",
		Roles: []webaccess.Role{webaccess.RolePlatformOperator}, RevocationVersion: 1}
	snapshot, err := reader.Read(t.Context(), operator, AdministrationReadRequest{SchemaVersion: AdministrationReadSchemaVersion,
		Scope: administration.ScopePlatform})
	body, _ := json.Marshal(snapshot)
	if err != nil || statusForArea(snapshot, administration.AreaWorkers).ReasonCode != administration.ReasonDependencyCheckBlocked ||
		statusForArea(snapshot, administration.AreaCollectors).ReasonCode != administration.ReasonDependencyCheckBlocked ||
		strings.Contains(string(body), "secret-canary") || strings.Contains(string(body), "org-secret") {
		t.Fatalf("snapshot=%s error=%v", body, err)
	}
}
