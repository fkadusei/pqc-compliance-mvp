package webbff

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/administration"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestControlPlaneAdministrationReaderVerifiesTenantAuthorityAndOverlaysIdentity(t *testing.T) {
	now := time.Date(2026, 8, 29, 20, 0, 0, 0, time.UTC)
	snapshot, _ := administration.BuildOrganizationStatusSnapshot("org-001", now, administration.OrganizationStatusFacts{
		IntegrationsConfigured: true, PoliciesConfigured: true, AuditAvailable: true,
	})
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/administration/status" || request.URL.RawQuery != "" || request.Header.Get("Authorization") != "Bearer "+strings.Repeat("t", 32) {
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(snapshot)
	}))
	defer upstream.Close()
	credential, _ := webaccess.NewSensitiveValue(strings.Repeat("t", 32))
	client := upstream.Client()
	client.Timeout = 5 * time.Second
	reader, err := NewEvaluationControlPlaneAdministrationReader(EvaluationControlPlaneAdministrationReaderConfig{
		OrganizationID: "org-001", BaseURL: upstream.URL, Credential: credential, IdentityConfigurationVersion: "1.1.0",
		ProductVersion: "0.59.0", Now: func() time.Time { return now }, MaximumBodyBytes: 32 << 10}, client)
	if err != nil {
		t.Fatal(err)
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
}
