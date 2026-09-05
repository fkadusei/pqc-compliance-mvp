package webbff

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type providerReadAuthorityFixture struct{ authority providermanagement.Authority }

func (fixture providerReadAuthorityFixture) AuthorizeProviderRead(context.Context, webaccess.OpaqueValue, time.Time) (providermanagement.Authority, error) {
	return fixture.authority, nil
}

type providerReaderFixture struct{ candidate providermanagement.Candidate }

func (fixture providerReaderFixture) List(context.Context, providermanagement.Authority, identityprofile.AccessPlane) ([]providermanagement.Candidate, error) {
	return []providermanagement.Candidate{fixture.candidate}, nil
}
func (fixture providerReaderFixture) Get(_ context.Context, _ providermanagement.Authority, id string) (providermanagement.Candidate, error) {
	if id != fixture.candidate.ProviderID {
		return providermanagement.Candidate{}, providermanagement.ErrUnavailable
	}
	return fixture.candidate, nil
}

func TestPrivateProviderManagementReadHandler(t *testing.T) {
	now := time.Date(2026, 9, 4, 23, 0, 0, 0, time.UTC)
	candidate := providerHandlerCandidate(t, now)
	authority := providermanagement.Authority{Kind: providermanagement.AuthorityManagedLocal,
		Principal: webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-subject",
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1},
		ActorAccountID: "admin-account", ExpectedCredentialVersion: 1, ExpectedLifecycleVersion: 1, RequestedAt: now}
	handler, err := NewProviderManagementHandler(ProviderManagementHandlerConfig{SchemaVersion: ProviderManagementHandlerSchemaVersion,
		PrivateOrigin: "https://admin.example.test", OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 2},
		providerReadAuthorityFixture{authority}, providerReaderFixture{candidate}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	mux, err := NewPrivateProviderManagementMux(handler)
	if err != nil {
		t.Fatal(err)
	}

	list := providerReadRequest(t, "/admin/api/identity-providers?plane=ADMINISTRATION")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, list)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"provider_id":"corporate-oidc"`) ||
		strings.Contains(strings.ToLower(response.Body.String()), "client_secret") {
		t.Fatalf("list status=%d body=%s", response.Code, response.Body.String())
	}
	detail := providerReadRequest(t, "/admin/api/identity-providers/corporate-oidc")
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, detail)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"configuration_digest":"sha3-384:`) {
		t.Fatalf("detail=%d %s", response.Code, response.Body.String())
	}

	for name, mutate := range map[string]func(*http.Request){
		"plaintext":                 func(r *http.Request) { r.TLS = nil },
		"wrong host without origin": func(r *http.Request) { r.Host = "public.example.test"; r.Header.Del("Origin") },
		"forwarded host":            func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "admin.example.test") },
		"identity header":           func(r *http.Request) { r.Header.Set("X-Organization-ID", "org-other") },
		"bearer credentials":        func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") },
		"duplicate origin":          func(r *http.Request) { r.Header.Add("Origin", "https://evil.example") },
		"oversized query":           func(r *http.Request) { r.URL.RawQuery = strings.Repeat("a", 65) },
		"method":                    func(r *http.Request) { r.Method = http.MethodPost },
		"origin":                    func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
		"cross site":                func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"body":                      func(r *http.Request) { r.Body = http.NoBody; r.ContentLength = 1 },
		"duplicate plane":           func(r *http.Request) { r.URL.RawQuery = "plane=ADMINISTRATION&plane=USER" },
	} {
		t.Run(name, func(t *testing.T) {
			request := providerReadRequest(t, "/admin/api/identity-providers?plane=ADMINISTRATION")
			mutate(request)
			recorder := httptest.NewRecorder()
			mux.ServeHTTP(recorder, request)
			if recorder.Code == http.StatusOK {
				t.Fatalf("unsafe request accepted")
			}
		})
	}
	missing := httptest.NewRequest(http.MethodGet, "https://admin.example.test/admin/api/identity-providers?plane=ADMINISTRATION", nil)
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, missing)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("missing session status=%d", response.Code)
	}
	public := http.NewServeMux()
	response = httptest.NewRecorder()
	public.ServeHTTP(response, providerReadRequest(t, "/admin/api/identity-providers?plane=ADMINISTRATION"))
	if response.Code != http.StatusNotFound {
		t.Fatalf("public route status=%d", response.Code)
	}
}

type unsafeProviderReader struct {
	candidates []providermanagement.Candidate
	detail     providermanagement.Candidate
}

func (f unsafeProviderReader) List(context.Context, providermanagement.Authority, identityprofile.AccessPlane) ([]providermanagement.Candidate, error) {
	return f.candidates, nil
}
func (f unsafeProviderReader) Get(context.Context, providermanagement.Authority, string) (providermanagement.Candidate, error) {
	return f.detail, nil
}

func TestProviderReadRejectsSubstitutedAndUnboundedAdapterOutput(t *testing.T) {
	now := time.Date(2026, 9, 4, 23, 0, 0, 0, time.UTC)
	candidate := providerHandlerCandidate(t, now)
	authority := providermanagement.Authority{Kind: providermanagement.AuthorityManagedLocal,
		Principal:      webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-subject", Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1},
		ActorAccountID: "admin-account", ExpectedCredentialVersion: 1, ExpectedLifecycleVersion: 1, RequestedAt: now}
	otherTenant := candidate
	otherTenant.OrganizationID = "org-other"
	otherPlane := candidate
	otherPlane.Plane = identityprofile.PlaneUser
	otherID := candidate
	otherID.ProviderID = "wrong-provider"
	for name, fixture := range map[string]unsafeProviderReader{
		"tenant":              {candidates: []providermanagement.Candidate{otherTenant}},
		"plane":               {candidates: []providermanagement.Candidate{otherPlane}},
		"duplicate":           {candidates: []providermanagement.Candidate{candidate, candidate}},
		"oversize":            {candidates: make([]providermanagement.Candidate, 65)},
		"detail substitution": {detail: otherID},
	} {
		t.Run(name, func(t *testing.T) {
			handler, err := NewProviderManagementHandler(ProviderManagementHandlerConfig{SchemaVersion: ProviderManagementHandlerSchemaVersion, PrivateOrigin: "https://admin.example.test", OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 1}, providerReadAuthorityFixture{authority}, fixture, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			path := "/admin/api/identity-providers?plane=ADMINISTRATION"
			if name == "detail substitution" {
				path = "/admin/api/identity-providers/corporate-oidc"
			}
			r := httptest.NewRecorder()
			handler.ServeHTTP(r, providerReadRequest(t, path))
			if r.Code == 200 || strings.Contains(r.Body.String(), "wrong-provider") || strings.Contains(r.Body.String(), "org-other") {
				t.Fatalf("unsafe output: %d %s", r.Code, r.Body.String())
			}
		})
	}
}

func providerReadRequest(t *testing.T, path string) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "https://admin.example.test"+path, nil)
	request.Header.Set("Origin", "https://admin.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	value, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: value.Reveal()})
	return request
}

func providerHandlerCandidate(t *testing.T, now time.Time) providermanagement.Candidate {
	t.Helper()
	configuration := providermanagement.Configuration{IdentityProfile: identityprofile.IdentityOIDC,
		MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline,
		AuthorityURL: "https://idp.example.test", RelyingPartyID: "pqcscan-admin",
		CallbackURL: "https://admin.example.test/auth/callback", MetadataURL: "https://idp.example.test/.well-known/openid-configuration",
		GroupClaim: "groups", ExternalGroupID: "group-admins", RequiredACR: "baseline", RequiredAMR: []string{"pwd"},
		MaximumAuthAgeSecs: 300, PublicTrustReference: "trust:oidc:v1", CredentialReference: "custody:oidc:v1"}
	digest, err := providermanagement.ConfigurationDigest(configuration)
	if err != nil {
		t.Fatal(err)
	}
	return providermanagement.Candidate{SchemaVersion: providermanagement.SchemaVersion, OrganizationID: "org-001",
		ProviderID: "corporate-oidc", DisplayName: "Corporate OIDC", Plane: identityprofile.PlaneAdministration,
		State: providermanagement.StateDraft, Version: 1, ConfigurationDigest: digest, Configuration: configuration,
		CreatedAt: now, UpdatedAt: now}
}
