package webbff

import (
	"context"
	"crypto/tls"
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

type providerBindingReaderFixture struct {
	state providermanagement.BindingState
	err   error
}

type providerRuntimeStatusReaderFixture struct {
	status providermanagement.RuntimeCapabilityStatus
	err    error
}

func (fixture providerRuntimeStatusReaderFixture) ReadProviderRuntimeStatus(_ context.Context,
	_ providermanagement.Authority, _ providermanagement.Candidate, _ time.Time) (providermanagement.RuntimeCapabilityStatus, error) {
	return fixture.status, fixture.err
}

func (fixture providerBindingReaderFixture) Read(context.Context, providermanagement.Authority,
	identityprofile.AccessPlane) (providermanagement.BindingState, error) {
	return fixture.state, fixture.err
}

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
	binding := providermanagement.BindingState{SchemaVersion: providermanagement.BindingStateSchemaVersion,
		OrganizationID: "org-001", Plane: identityprofile.PlaneAdministration, ObservedAt: now,
		Current: providermanagement.ProviderReference{Source: providermanagement.RouteInstalledBaseline,
			ProviderID: providermanagement.InstalledManagedLocalProviderID, ProviderVersion: 3,
			IdentityProfile: identityprofile.IdentityLocalManaged}}
	handler, err := NewProviderManagementHandlerWithBinding(ProviderManagementHandlerConfig{SchemaVersion: ProviderManagementHandlerSchemaVersion,
		PrivateOrigin: "https://admin.example.test", OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 2},
		providerReadAuthorityFixture{authority}, providerReaderFixture{candidate}, providerBindingReaderFixture{state: binding},
		func() time.Time { return now })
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
	bindingRequest := providerReadRequest(t, "/admin/api/identity-provider-binding?plane=ADMINISTRATION")
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, bindingRequest)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"provider_id":"local-managed"`) ||
		!strings.Contains(response.Body.String(), `"binding_version":0`) || strings.Contains(response.Body.String(), "credential") {
		t.Fatalf("binding=%d %s", response.Code, response.Body.String())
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

func TestPrivateProviderRuntimeCapabilityStatus(t *testing.T) {
	now := time.Date(2026, 9, 12, 14, 0, 0, 0, time.UTC)
	candidate := providerHandlerCandidate(t, now)
	authority := providermanagement.Authority{Kind: providermanagement.AuthorityManagedLocal,
		Principal: webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-subject",
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1},
		ActorAccountID: "admin-account", ExpectedCredentialVersion: 1, ExpectedLifecycleVersion: 1, RequestedAt: now}
	binding := providermanagement.BindingState{SchemaVersion: providermanagement.BindingStateSchemaVersion,
		OrganizationID: "org-001", Plane: identityprofile.PlaneAdministration, ObservedAt: now,
		Current: providermanagement.ProviderReference{Source: providermanagement.RouteInstalledBaseline,
			ProviderID: providermanagement.InstalledManagedLocalProviderID, ProviderVersion: 1,
			IdentityProfile: identityprofile.IdentityLocalManaged}}
	observed, expires := now, now.Add(time.Minute)
	status := providermanagement.RuntimeCapabilityStatus{SchemaVersion: providermanagement.RuntimeStatusSchemaVersion,
		OrganizationID: candidate.OrganizationID, ProviderID: candidate.ProviderID, ProviderVersion: candidate.Version,
		Plane: candidate.Plane, IdentityProfile: candidate.Configuration.IdentityProfile,
		RuntimeProfile: providermanagement.OIDCRuntimeProfile, Availability: providermanagement.RuntimeAvailable,
		CheckedAt: now, ObservedAt: &observed, ValidUntil: &expires}
	handler, err := NewProviderManagementHandlerWithBindingAndRuntime(ProviderManagementHandlerConfig{
		SchemaVersion: ProviderManagementHandlerSchemaVersion, PrivateOrigin: "https://admin.example.test",
		OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 2}, providerReadAuthorityFixture{authority},
		providerReaderFixture{candidate}, providerBindingReaderFixture{state: binding},
		providerRuntimeStatusReaderFixture{status: status}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	mux, _ := NewPrivateProviderManagementMux(handler)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, providerReadRequest(t, "/admin/api/identity-provider-runtime/corporate-oidc"))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `"availability":"AVAILABLE"`) ||
		!strings.Contains(body, `"provider_version":1`) || strings.Contains(body, "source") ||
		strings.Contains(body, "digest") || strings.Contains(strings.ToLower(body), "credential") {
		t.Fatalf("runtime status=%d body=%s", response.Code, body)
	}

	for name, path := range map[string]string{
		"query":   "/admin/api/identity-provider-runtime/corporate-oidc?detail=true",
		"missing": "/admin/api/identity-provider-runtime/not-present",
		"invalid": "/admin/api/identity-provider-runtime/%20invalid",
	} {
		t.Run(name, func(t *testing.T) {
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, providerReadRequest(t, path))
			if response.Code == http.StatusOK {
				t.Fatalf("unsafe runtime status accepted: %s", response.Body.String())
			}
		})
	}

	readOnly, _ := NewProviderManagementHandlerWithBinding(ProviderManagementHandlerConfig{
		SchemaVersion: ProviderManagementHandlerSchemaVersion, PrivateOrigin: "https://admin.example.test",
		OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 1}, providerReadAuthorityFixture{authority},
		providerReaderFixture{candidate}, providerBindingReaderFixture{state: binding}, func() time.Time { return now })
	readOnlyMux, _ := NewPrivateProviderManagementMux(readOnly)
	response = httptest.NewRecorder()
	readOnlyMux.ServeHTTP(response, providerReadRequest(t, "/admin/api/identity-provider-runtime/corporate-oidc"))
	if response.Code != http.StatusNotFound {
		t.Fatalf("runtime route registered without source: %d", response.Code)
	}
	missingSession := httptest.NewRequest(http.MethodGet, "https://admin.example.test/admin/api/identity-provider-runtime/corporate-oidc", nil)
	missingSession.TLS = &tls.ConnectionState{}
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, missingSession)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("runtime route accepted missing session: %d", response.Code)
	}
	public := http.NewServeMux()
	response = httptest.NewRecorder()
	public.ServeHTTP(response, providerReadRequest(t, "/admin/api/identity-provider-runtime/corporate-oidc"))
	if response.Code != http.StatusNotFound {
		t.Fatalf("public runtime route status=%d", response.Code)
	}
}

func TestProviderBindingReadRejectsSubstitution(t *testing.T) {
	now := time.Date(2026, 9, 7, 14, 0, 0, 0, time.UTC)
	authority := providermanagement.Authority{Kind: providermanagement.AuthorityManagedLocal,
		Principal: webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-subject",
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1},
		ActorAccountID: "admin-account", ExpectedCredentialVersion: 1, ExpectedLifecycleVersion: 1, RequestedAt: now}
	candidate := providerHandlerCandidate(t, now)
	valid := providermanagement.BindingState{SchemaVersion: providermanagement.BindingStateSchemaVersion,
		OrganizationID: "org-001", Plane: identityprofile.PlaneAdministration, ObservedAt: now, BindingVersion: 2,
		Current: providermanagement.ProviderReference{Source: providermanagement.RouteExternalCandidate,
			ProviderID: candidate.ProviderID, ProviderVersion: 3, IdentityProfile: identityprofile.IdentityOIDC},
		Rollback: &providermanagement.RollbackState{ProviderID: providermanagement.InstalledManagedLocalProviderID,
			ProviderVersion: 1, Source: providermanagement.RouteInstalledBaseline,
			ExpiresAt: now.Add(5 * time.Minute), Eligible: true}}
	for name, mutate := range map[string]func(*providermanagement.BindingState){
		"tenant":   func(state *providermanagement.BindingState) { state.OrganizationID = "org-other" },
		"plane":    func(state *providermanagement.BindingState) { state.Plane = identityprofile.PlaneUser },
		"observed": func(state *providermanagement.BindingState) { state.ObservedAt = now.Add(time.Second) },
		"invalid kind": func(state *providermanagement.BindingState) {
			state.Current.Source = providermanagement.RouteInstalledBaseline
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := valid
			rollback := *valid.Rollback
			state.Rollback = &rollback
			mutate(&state)
			handler, err := NewProviderManagementHandlerWithBinding(ProviderManagementHandlerConfig{
				SchemaVersion: ProviderManagementHandlerSchemaVersion, PrivateOrigin: "https://admin.example.test",
				OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 1},
				providerReadAuthorityFixture{authority}, providerReaderFixture{candidate},
				providerBindingReaderFixture{state: state}, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, providerReadRequest(t, "/admin/api/identity-provider-binding?plane=ADMINISTRATION"))
			if response.Code == http.StatusOK || strings.Contains(response.Body.String(), "org-other") {
				t.Fatalf("unsafe binding output=%d %s", response.Code, response.Body.String())
			}
		})
	}
	readOnly, err := NewProviderManagementHandler(ProviderManagementHandlerConfig{SchemaVersion: ProviderManagementHandlerSchemaVersion,
		PrivateOrigin: "https://admin.example.test", OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 1},
		providerReadAuthorityFixture{authority}, providerReaderFixture{candidate}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	mux, _ := NewPrivateProviderManagementMux(readOnly)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, providerReadRequest(t, "/admin/api/identity-provider-binding?plane=ADMINISTRATION"))
	if response.Code != http.StatusNotFound {
		t.Fatalf("binding route registered without reader: %d", response.Code)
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
