package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

func TestHTTPControlPlaneLeasesAndCompletesExactAuthority(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := testAuthority()
	token := strings.Repeat("t", 32)
	completed := false
	observed := false
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+token {
			t.Fatal("missing authentication")
		}
		switch request.URL.Path {
		case "/v1/collector/runs/lease":
			writer.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(writer).Encode(authority)
		case "/v1/collector/runs/" + authority.RunID + "/outcomes":
			completed = true
			writer.WriteHeader(http.StatusNoContent)
		case "/v1/collector/runs/" + authority.RunID + "/observations":
			var observation discovery.Observation
			if err := json.NewDecoder(request.Body).Decode(&observation); err != nil {
				t.Fatal(err)
			}
			observed = true
			writer.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(writer).Encode(discovery.DurableAcceptance{Acceptance: discovery.Acceptance{Record: discovery.Record{Observation: observation}}})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	control, err := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: server.URL, ExpectedOrganizationID: "org-001",
		Client: &http.Client{Timeout: time.Second}, Authentication: AuthenticationDevelopmentBearer,
		TokenSource: func(context.Context) (string, error) { return token, nil }, AllowPlaintextLoopback: true,
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	leased, found, err := control.Lease(t.Context())
	if err != nil || !found || leased != authority {
		t.Fatalf("authority=%+v found=%v error=%v", leased, found, err)
	}
	coverage := discovery.CollectorCoverage{ScopeID: authority.ScopeID, State: discovery.CoverageComplete, ExpectedTargets: 1, ObservedTargets: 1}
	if err := control.Complete(t.Context(), authority, coverage); err != nil || !completed {
		t.Fatalf("completed=%v error=%v", completed, err)
	}
	observation := discovery.Observation{SchemaVersion: discovery.ObservationSchemaVersion, ObservationID: authority.RunID,
		OrganizationID: authority.OrganizationID, AssetID: authority.AssetID,
		Source: discovery.ObservationSource{Kind: discovery.SourceRepositoryCollector, IntegrationID: authority.IntegrationID, DeliveryID: authority.RunID},
		Target: discovery.RepositoryTarget{Kind: "repository", RepositoryID: authority.RepositoryID, Ref: authority.Ref,
			CommitSHA: "0123456789abcdef0123456789abcdef01234567"}, ObservedAt: now}
	if _, err := control.AcceptAssetObservation(t.Context(), authority.OrganizationID, observation, now); err != nil || !observed {
		t.Fatalf("observed=%v error=%v", observed, err)
	}
}

func TestHTTPControlPlaneRejectsTenantSubstitutionAndRedirect(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := testAuthority()
	authority.OrganizationID = "org-evil"
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(authority)
	}))
	defer server.Close()
	control, _ := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: server.URL, ExpectedOrganizationID: "org-001",
		Client: &http.Client{Timeout: time.Second}, Authentication: AuthenticationDevelopmentBearer,
		TokenSource:            func(context.Context) (string, error) { return strings.Repeat("t", 32), nil },
		AllowPlaintextLoopback: true, Now: func() time.Time { return now }})
	if _, _, err := control.Lease(t.Context()); err == nil {
		t.Fatal("tenant substitution accepted")
	}
}

func TestHTTPControlPlaneMTLSModeSendsNoBearerAuthority(t *testing.T) {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	authority := testAuthority()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "" {
			t.Fatal("mTLS collector sent bearer authority")
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(authority)
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = time.Second
	control, err := NewHTTPControlPlane(HTTPControlPlaneConfig{BaseURL: server.URL, ExpectedOrganizationID: "org-001",
		Client: client, Authentication: AuthenticationMTLS, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := control.Lease(t.Context()); err != nil || !found {
		t.Fatalf("found=%v error=%v", found, err)
	}
	for _, config := range []HTTPControlPlaneConfig{
		{BaseURL: server.URL, ExpectedOrganizationID: "org-001", Client: client, Authentication: AuthenticationMTLS,
			TokenSource: func(context.Context) (string, error) { return strings.Repeat("t", 32), nil }, Now: func() time.Time { return now }},
		{BaseURL: strings.Replace(server.URL, "https://", "http://", 1), ExpectedOrganizationID: "org-001", Client: client,
			Authentication: AuthenticationMTLS, AllowPlaintextLoopback: true, Now: func() time.Time { return now }},
	} {
		if _, err := NewHTTPControlPlane(config); err == nil {
			t.Fatal("collector mTLS fallback configuration accepted")
		}
	}
}
