package webbff

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	intentmemory "github.com/example/pqcscan/internal/authintent/memory"
	custodymemory "github.com/example/pqcscan/internal/sessioncustody/memory"
	"github.com/example/pqcscan/internal/webaccess"
)

type fakeProvider struct{ now func() time.Time }

func (*fakeProvider) Descriptor() webaccess.IdentityProviderDescriptor {
	return webaccess.IdentityProviderDescriptor{Name: "evaluation-oidc", Class: webaccess.ClassEvaluation, Protocol: webaccess.ProtocolOIDC,
		Issuer: "https://id.example.com/tenant", AuthorizationOrigin: "https://id.example.com"}
}
func (*fakeProvider) Begin(_ context.Context, intent webaccess.AuthenticationIntent) (webaccess.AuthorizationPlan, error) {
	value, _ := webaccess.NewAuthorizationURL("https://id.example.com/authorize?state=" + url.QueryEscape(intent.State.Reveal()))
	return webaccess.AuthorizationPlan{ProviderID: "evaluation-oidc", AuthorizationURL: value, RequestID: intent.RequestID}, nil
}
func (provider *fakeProvider) Complete(_ context.Context, intent webaccess.AuthenticationIntent, callback webaccess.AuthenticationCallback) (webaccess.AuthenticationResult, error) {
	if webaccess.ValidateCallbackAgainstIntent(intent, callback) != nil {
		return webaccess.AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	subject, _ := webaccess.NewSensitiveValue("provider-user-001")
	access, _ := webaccess.NewSensitiveValue("access-token-canary")
	refresh, _ := webaccess.NewSensitiveValue("refresh-token-canary")
	now := provider.now().UTC().Truncate(time.Microsecond)
	return webaccess.AuthenticationResult{Identity: webaccess.ExternalIdentity{ProviderID: "evaluation-oidc", Protocol: webaccess.ProtocolOIDC,
		Issuer: "https://id.example.com/tenant", Subject: subject, AuthenticatedAt: intent.RequestedAt, Strength: webaccess.StrengthAAL2},
		Tokens: webaccess.TokenBundle{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer", Scopes: []string{"openid"}, ExpiresAt: now.Add(time.Hour)}}, nil
}
func (*fakeProvider) Logout(context.Context, webaccess.ExternalIdentity, webaccess.CustodyReference) error {
	return webaccess.ErrUnavailable
}

type productionProviderFixture struct{}

func (*productionProviderFixture) Descriptor() webaccess.IdentityProviderDescriptor {
	return webaccess.IdentityProviderDescriptor{Name: "production-oidc", Class: webaccess.ClassProduction,
		Protocol: webaccess.ProtocolOIDC, Issuer: "https://id.example.test/tenant", AuthorizationOrigin: "https://id.example.test"}
}
func (*productionProviderFixture) Begin(context.Context, webaccess.AuthenticationIntent) (webaccess.AuthorizationPlan, error) {
	return webaccess.AuthorizationPlan{}, webaccess.ErrUnavailable
}
func (*productionProviderFixture) Complete(context.Context, webaccess.AuthenticationIntent,
	webaccess.AuthenticationCallback) (webaccess.AuthenticationResult, error) {
	return webaccess.AuthenticationResult{}, webaccess.ErrUnavailable
}
func (*productionProviderFixture) Logout(context.Context, webaccess.ExternalIdentity, webaccess.CustodyReference) error {
	return webaccess.ErrUnavailable
}

type productionCustodyFixture struct {
	scope webaccess.SessionTokenCustodyScope
}

func (*productionCustodyFixture) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-token-custody", Class: webaccess.ClassProduction}
}
func (*productionCustodyFixture) Store(context.Context, webaccess.CustodyAuthority,
	webaccess.TokenBundle) (webaccess.CustodyReference, error) {
	return webaccess.CustodyReference{}, webaccess.ErrUnavailable
}
func (*productionCustodyFixture) Validate(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error {
	return webaccess.ErrUnavailable
}
func (*productionCustodyFixture) Load(context.Context, webaccess.CustodyAuthority,
	webaccess.CustodyReference) (webaccess.TokenBundle, error) {
	return webaccess.TokenBundle{}, webaccess.ErrUnavailable
}
func (*productionCustodyFixture) Delete(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error {
	return webaccess.ErrUnavailable
}
func (custody *productionCustodyFixture) Scope() webaccess.SessionTokenCustodyScope {
	return custody.scope
}
func (*productionCustodyFixture) Bind(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference, time.Time) error {
	return webaccess.ErrUnavailable
}

type scopedIntentStoreFixture struct {
	scope webaccess.AuthenticationIntentScope
}

func (*scopedIntentStoreFixture) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-intent-store", Class: webaccess.ClassProduction}
}
func (store *scopedIntentStoreFixture) Scope() webaccess.AuthenticationIntentScope {
	return store.scope
}
func (*scopedIntentStoreFixture) Put(context.Context, webaccess.AuthenticationIntent) error {
	return webaccess.ErrUnavailable
}
func (*scopedIntentStoreFixture) Consume(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue,
	time.Time) (webaccess.AuthenticationIntent, error) {
	return webaccess.AuthenticationIntent{}, webaccess.ErrUnavailable
}

type productionCallbackProviderFixture struct{ now time.Time }

func (*productionCallbackProviderFixture) Descriptor() webaccess.IdentityProviderDescriptor {
	return webaccess.IdentityProviderDescriptor{Name: "production-oidc", Class: webaccess.ClassProduction,
		Protocol: webaccess.ProtocolOIDC, Issuer: "https://id.example.test/tenant", AuthorizationOrigin: "https://id.example.test"}
}
func (*productionCallbackProviderFixture) Begin(context.Context, webaccess.AuthenticationIntent) (webaccess.AuthorizationPlan, error) {
	return webaccess.AuthorizationPlan{}, webaccess.ErrUnavailable
}
func (provider *productionCallbackProviderFixture) Complete(_ context.Context, intent webaccess.AuthenticationIntent,
	callback webaccess.AuthenticationCallback) (webaccess.AuthenticationResult, error) {
	if webaccess.ValidateCallbackAgainstIntent(intent, callback) != nil {
		return webaccess.AuthenticationResult{}, webaccess.ErrUnauthenticated
	}
	subject, _ := webaccess.NewSensitiveValue("provider-user-001")
	access, _ := webaccess.NewSensitiveValue("access-token-canary")
	refresh, _ := webaccess.NewSensitiveValue("refresh-token-canary")
	return webaccess.AuthenticationResult{Identity: webaccess.ExternalIdentity{ProviderID: "production-oidc",
		Protocol: webaccess.ProtocolOIDC, Issuer: "https://id.example.test/tenant", Subject: subject,
		AuthenticatedAt: intent.RequestedAt, Strength: webaccess.StrengthAAL2}, Tokens: webaccess.TokenBundle{
		AccessToken: access, RefreshToken: refresh, TokenType: "Bearer", Scopes: []string{"openid"},
		ExpiresAt: provider.now.Add(time.Hour)}}, nil
}
func (*productionCallbackProviderFixture) Logout(context.Context, webaccess.ExternalIdentity, webaccess.CustodyReference) error {
	return webaccess.ErrUnavailable
}

type productionCallbackIntentStore struct {
	scope   webaccess.AuthenticationIntentScope
	intent  webaccess.AuthenticationIntent
	binding webaccess.OpaqueValue
	used    bool
}

func (*productionCallbackIntentStore) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-callback-intents", Class: webaccess.ClassProduction}
}
func (store *productionCallbackIntentStore) Scope() webaccess.AuthenticationIntentScope {
	return store.scope
}
func (*productionCallbackIntentStore) Put(context.Context, webaccess.AuthenticationIntent) error {
	return webaccess.ErrUnavailable
}
func (store *productionCallbackIntentStore) Consume(_ context.Context, state, binding webaccess.OpaqueValue,
	now time.Time) (webaccess.AuthenticationIntent, error) {
	if store.used || !webaccess.MatchCorrelation(state, store.intent.StateDigest) ||
		!webaccess.MatchCorrelation(binding, store.intent.LoginBinding) || now.Before(store.intent.RequestedAt) ||
		!now.Before(store.intent.ExpiresAt) {
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnauthenticated
	}
	store.used = true
	return store.intent, nil
}

type productionBindingCustody struct {
	scope       webaccess.SessionTokenCustodyScope
	reference   webaccess.CustodyReference
	bindErr     error
	storeCalls  int
	bindCalls   int
	bindAt      time.Time
	deleteCalls int
}

func (*productionBindingCustody) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-binding-custody", Class: webaccess.ClassProduction}
}
func (custody *productionBindingCustody) Scope() webaccess.SessionTokenCustodyScope {
	return custody.scope
}
func (custody *productionBindingCustody) Store(_ context.Context, authority webaccess.CustodyAuthority,
	bundle webaccess.TokenBundle) (webaccess.CustodyReference, error) {
	custody.storeCalls++
	if webaccess.ValidateCustodyAuthority(authority) != nil || webaccess.ValidateTokenBundle(bundle) != nil {
		return webaccess.CustodyReference{}, webaccess.ErrInvalidContract
	}
	custody.reference = webaccess.CustodyReference{Adapter: custody.Descriptor().Name,
		Value: "session-token:" + authority.SessionKey.Value, Version: 1}
	return custody.reference, nil
}
func (*productionBindingCustody) Validate(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error {
	return nil
}
func (*productionBindingCustody) Load(context.Context, webaccess.CustodyAuthority,
	webaccess.CustodyReference) (webaccess.TokenBundle, error) {
	return webaccess.TokenBundle{}, webaccess.ErrUnavailable
}
func (custody *productionBindingCustody) Delete(context.Context, webaccess.CustodyAuthority,
	webaccess.CustodyReference) error {
	custody.deleteCalls++
	return nil
}
func (custody *productionBindingCustody) Bind(_ context.Context, _ webaccess.CustodyAuthority,
	_ webaccess.CustodyReference, at time.Time) error {
	custody.bindCalls++
	custody.bindAt = at
	return custody.bindErr
}

type memorySessions struct {
	mu      sync.Mutex
	records map[string]webaccess.SessionRecord
}

func newMemorySessions() *memorySessions {
	return &memorySessions{records: map[string]webaccess.SessionRecord{}}
}
func (store *memorySessions) Create(_ context.Context, request webaccess.CreateRequest, policy webaccess.SessionPolicy) error {
	if webaccess.ValidateCreateRequest(request, policy) != nil {
		return webaccess.ErrInvalidContract
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, exists := store.records[request.Record.Key.Value]; exists {
		return webaccess.ErrConflict
	}
	store.records[request.Record.Key.Value] = request.Record.DefensiveCopy()
	return nil
}
func (store *memorySessions) Load(_ context.Context, organizationID string, key webaccess.CorrelationDigest) (webaccess.SessionRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, exists := store.records[key.Value]
	if !exists || record.OrganizationID != organizationID {
		return webaccess.SessionRecord{}, webaccess.ErrNotFound
	}
	return record.DefensiveCopy(), nil
}
func (store *memorySessions) Rotate(_ context.Context, organizationID string, key webaccess.CorrelationDigest, request webaccess.RotationRequest, policy webaccess.SessionPolicy) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	current, exists := store.records[key.Value]
	if !exists || current.OrganizationID != organizationID || webaccess.ValidateRotationRequest(current, request, policy) != nil {
		return webaccess.ErrConflict
	}
	if _, exists := store.records[request.Next.Key.Value]; exists {
		return webaccess.ErrConflict
	}
	delete(store.records, key.Value)
	store.records[request.Next.Key.Value] = request.Next.DefensiveCopy()
	return nil
}
func (store *memorySessions) Revoke(_ context.Context, organizationID string, key webaccess.CorrelationDigest, request webaccess.RevocationRequest, policy webaccess.SessionPolicy) (webaccess.SessionRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, exists := store.records[key.Value]
	if !exists || record.OrganizationID != organizationID || webaccess.ValidateRevocationRequest(record, request, policy) != nil {
		return webaccess.SessionRecord{}, webaccess.ErrConflict
	}
	record.State = webaccess.SessionRevoked
	record.Version++
	record.RevocationVersion++
	revokedAt := request.RequestedAt
	record.RevokedAt = &revokedAt
	store.records[key.Value] = record
	return record.DefensiveCopy(), nil
}
func (store *memorySessions) Locate(_ context.Context, key webaccess.CorrelationDigest) (string, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, exists := store.records[key.Value]
	if !exists {
		return "", webaccess.ErrNotFound
	}
	return record.OrganizationID, nil
}

type principals struct {
	mu      sync.Mutex
	current webaccess.GovernedPrincipal
}

func (values *principals) Resolve(context.Context, webaccess.ExternalIdentity) (webaccess.GovernedPrincipal, error) {
	values.mu.Lock()
	defer values.mu.Unlock()
	return copyPrincipal(values.current), nil
}
func (values *principals) ResolveSession(_ context.Context, organizationID, subject string) (webaccess.GovernedPrincipal, error) {
	values.mu.Lock()
	defer values.mu.Unlock()
	if values.current.OrganizationID != organizationID || values.current.Subject != subject {
		return webaccess.GovernedPrincipal{}, webaccess.ErrForbidden
	}
	return copyPrincipal(values.current), nil
}
func (values *principals) changeRoles(roles []webaccess.Role) {
	values.mu.Lock()
	defer values.mu.Unlock()
	values.current.Roles = append([]webaccess.Role(nil), roles...)
	values.current.RevocationVersion++
}

func TestBFFLoginSessionCSRFLogoutAndReplayLifecycle(t *testing.T) {
	harness := newHarness(t, webaccess.ModeEvaluation)
	sessionCookie, csrfCookie, state, loginCookie := harness.login(t)

	request, _ := http.NewRequest(http.MethodGet, harness.server.URL+SessionPath, nil)
	request.AddCookie(sessionCookie)
	response, err := harness.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || strings.Contains(string(body), "token-canary") || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("session status=%d body=%s", response.StatusCode, body)
	}

	wrongLogout, _ := http.NewRequest(http.MethodPost, harness.server.URL+LogoutPath, nil)
	wrongLogout.Header.Set("Origin", harness.server.URL)
	wrongLogout.Header.Set("Sec-Fetch-Site", "same-origin")
	wrongLogout.Header.Set("X-PQCScan-CSRF", "wrong")
	wrongLogout.AddCookie(sessionCookie)
	wrongLogout.AddCookie(csrfCookie)
	response, _ = harness.client.Do(wrongLogout)
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong CSRF status=%d", response.StatusCode)
	}

	logout, _ := http.NewRequest(http.MethodPost, harness.server.URL+LogoutPath, nil)
	logout.Header.Set("Origin", harness.server.URL)
	logout.Header.Set("Sec-Fetch-Site", "same-origin")
	logout.Header.Set("X-PQCScan-CSRF", csrfCookie.Value)
	logout.AddCookie(sessionCookie)
	logout.AddCookie(csrfCookie)
	response, err = harness.client.Do(logout)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status=%d", response.StatusCode)
	}

	replayURL := harness.server.URL + CallbackPath + "?code=code-001&state=" + url.QueryEscape(state)
	replay, _ := http.NewRequest(http.MethodGet, replayURL, nil)
	replay.AddCookie(loginCookie)
	response, _ = harness.client.Do(replay)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("callback replay status=%d", response.StatusCode)
	}
}

func TestBFFClosesRoleChangeDuplicateCookiesAndIdentityHeaders(t *testing.T) {
	harness := newHarness(t, webaccess.ModeEvaluation)
	sessionCookie, _, _, _ := harness.login(t)
	harness.principals.changeRoles([]webaccess.Role{webaccess.RoleAuditor})
	request, _ := http.NewRequest(http.MethodGet, harness.server.URL+SessionPath, nil)
	request.AddCookie(sessionCookie)
	response, _ := harness.client.Do(request)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("changed authority status=%d", response.StatusCode)
	}

	identityHeader, _ := http.NewRequest(http.MethodGet, harness.server.URL+LoginPath, nil)
	identityHeader.Header.Set("X-Organization-ID", "attacker-org")
	response, _ = harness.client.Do(identityHeader)
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("identity-header status=%d", response.StatusCode)
	}

	duplicate, _ := http.NewRequest(http.MethodGet, harness.server.URL+SessionPath, nil)
	duplicate.AddCookie(sessionCookie)
	duplicate.AddCookie(sessionCookie)
	response, _ = harness.client.Do(duplicate)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("duplicate-cookie status=%d", response.StatusCode)
	}

	oversize, _ := http.NewRequest(http.MethodGet, harness.server.URL+LoginPath+"?return_route="+strings.Repeat("a", 9000), nil)
	response, _ = harness.client.Do(oversize)
	response.Body.Close()
	if response.StatusCode != http.StatusRequestURITooLong {
		t.Fatalf("oversized-query status=%d", response.StatusCode)
	}
}

func TestAdministrationShellRequiresCurrentAdministrativeRoleAndClosedRequest(t *testing.T) {
	for name, role := range map[string]webaccess.Role{
		"organization administrator": webaccess.RoleOrganizationAdministrator,
		"platform operator":          webaccess.RolePlatformOperator,
	} {
		t.Run(name, func(t *testing.T) {
			principal := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "admin-001", Roles: []webaccess.Role{role}, RevocationVersion: 1}
			harness := newHarnessWithBackend(t, webaccess.ModeEvaluation, newMemorySessions(), principal)
			sessionCookie, _, _, _ := harness.login(t)
			request, _ := http.NewRequest(http.MethodGet, harness.server.URL+AdministrationPath, nil)
			request.AddCookie(sessionCookie)
			response, err := harness.client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(response.Body)
			response.Body.Close()
			containsOrganization := strings.Contains(string(body), "org-001")
			if response.StatusCode != http.StatusOK || (role == webaccess.RoleOrganizationAdministrator && !containsOrganization) ||
				(role == webaccess.RolePlatformOperator && containsOrganization) || !strings.Contains(string(body), "evaluation-oidc") ||
				strings.Contains(string(body), "Administrators</a>") || strings.Contains(string(body), "secret-canary") {
				t.Fatalf("administration shell status=%d body=%s", response.StatusCode, body)
			}
		})
	}

	analyst := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "analyst-001", Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}
	harness := newHarnessWithBackend(t, webaccess.ModeEvaluation, newMemorySessions(), analyst)
	sessionCookie, _, _, _ := harness.login(t)
	for name, request := range map[string]*http.Request{
		"query":  mustRequest(t, http.MethodGet, harness.server.URL+AdministrationPath+"?organization=attacker", ""),
		"method": mustRequest(t, http.MethodPost, harness.server.URL+AdministrationPath, ""),
		"body":   mustRequest(t, http.MethodGet, harness.server.URL+AdministrationPath, "unexpected"),
	} {
		t.Run(name, func(t *testing.T) {
			request.AddCookie(sessionCookie)
			response, err := harness.client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusBadRequest {
				t.Fatalf("status=%d", response.StatusCode)
			}
		})
	}
	denied, _ := http.NewRequest(http.MethodGet, harness.server.URL+AdministrationPath, nil)
	denied.AddCookie(sessionCookie)
	response, _ := harness.client.Do(denied)
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("non-administrator status=%d", response.StatusCode)
	}
	response, _ = harness.client.Get(harness.server.URL + AdministrationPath)
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != LoginPath+"?return_route="+AdministrationReturnRoute {
		t.Fatalf("anonymous status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}
}

func mustRequest(t *testing.T, method, target, body string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func TestBFFDashboardReadsRequireSessionRoleAndStrictQuery(t *testing.T) {
	reader := &fakeDashboardReader{}
	principal := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "user-001", Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}
	harness := newHarnessWithReader(t, webaccess.ModeEvaluation, newMemorySessions(), principal, reader)
	sessionCookie, _, _, _ := harness.login(t)

	request, _ := http.NewRequest(http.MethodGet, harness.server.URL+"/v1/dashboard/portfolio-summary", nil)
	request.AddCookie(sessionCookie)
	response, err := harness.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"total_assets":1`) || reader.calls.Load() != 1 || reader.last.Operation != DashboardPortfolioSummary {
		t.Fatalf("status=%d body=%s calls=%d request=%+v", response.StatusCode, body, reader.calls.Load(), reader.last)
	}

	badQuery, _ := http.NewRequest(http.MethodGet, harness.server.URL+"/v1/dashboard/assets?limit=25&limit=50", nil)
	badQuery.AddCookie(sessionCookie)
	response, _ = harness.client.Do(badQuery)
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest || reader.calls.Load() != 1 {
		t.Fatalf("bad query status=%d calls=%d", response.StatusCode, reader.calls.Load())
	}

	detail, _ := http.NewRequest(http.MethodGet, harness.server.URL+"/v1/dashboard/assets/asset-001", nil)
	detail.AddCookie(sessionCookie)
	response, _ = harness.client.Do(detail)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || reader.last.Operation != DashboardAssetDetail || reader.last.AssetID != "asset-001" {
		t.Fatalf("detail status=%d request=%+v", response.StatusCode, reader.last)
	}

	for path, operation := range map[string]DashboardOperation{
		"/v1/dashboard/assets/asset-001/history?limit=20": DashboardAssetHistory,
		"/v1/dashboard/assets/asset-001/history/compare?baseline_kind=NATIVE_SIGNED_SCAN&baseline_id=scan-1&current_kind=NATIVE_SIGNED_SCAN&current_id=scan-2": DashboardEvidenceCompare,
		"/v1/dashboard/assets/asset-001/relationships?limit=20": DashboardRelationships,
	} {
		request, _ := http.NewRequest(http.MethodGet, harness.server.URL+path, nil)
		request.AddCookie(sessionCookie)
		response, _ := harness.client.Do(request)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || reader.last.Operation != operation || reader.last.AssetID != "asset-001" {
			t.Fatalf("path=%s status=%d request=%+v", path, response.StatusCode, reader.last)
		}
	}
	calls := reader.calls.Load()
	for _, path := range []string{
		"/v1/dashboard/assets/asset-001/history?depth=2",
		"/v1/dashboard/assets/asset-001/relationships?limit=20&limit=30",
		"/v1/dashboard/assets/asset-001/history/compare?baseline_kind=NATIVE_SIGNED_SCAN&baseline_id=scan-1&current_kind=NATIVE_SIGNED_SCAN&current_id=bad%2Fid",
	} {
		request, _ := http.NewRequest(http.MethodGet, harness.server.URL+path, nil)
		request.AddCookie(sessionCookie)
		response, _ := harness.client.Do(request)
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest || reader.calls.Load() != calls {
			t.Fatalf("path=%s status=%d calls=%d", path, response.StatusCode, reader.calls.Load())
		}
	}
}

func TestBFFDashboardRoleScopeClosesBeforeUpstream(t *testing.T) {
	reader := &fakeDashboardReader{}
	operator := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "operator-001", Roles: []webaccess.Role{webaccess.RolePlatformOperator}, RevocationVersion: 1}
	harness := newHarnessWithReader(t, webaccess.ModeEvaluation, newMemorySessions(), operator, reader)
	sessionCookie, _, _, _ := harness.login(t)
	request, _ := http.NewRequest(http.MethodGet, harness.server.URL+"/v1/dashboard/assets", nil)
	request.AddCookie(sessionCookie)
	response, _ := harness.client.Do(request)
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden || reader.calls.Load() != 0 {
		t.Fatalf("operator status=%d calls=%d", response.StatusCode, reader.calls.Load())
	}

	executiveReader := &fakeDashboardReader{}
	executive := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "executive-001", Roles: []webaccess.Role{webaccess.RoleExecutiveViewer}, RevocationVersion: 1}
	executiveHarness := newHarnessWithReader(t, webaccess.ModeEvaluation, newMemorySessions(), executive, executiveReader)
	executiveCookie, _, _, _ := executiveHarness.login(t)
	for path, want := range map[string]int{"/v1/dashboard/portfolio-summary": http.StatusOK, "/v1/dashboard/assets": http.StatusForbidden} {
		request, _ := http.NewRequest(http.MethodGet, executiveHarness.server.URL+path, nil)
		request.AddCookie(executiveCookie)
		response, _ := executiveHarness.client.Do(request)
		response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("path=%s status=%d want=%d", path, response.StatusCode, want)
		}
	}
	if executiveReader.calls.Load() != 1 {
		t.Fatalf("executive upstream calls=%d", executiveReader.calls.Load())
	}
}

func TestBFFContextCapabilitiesAreIndependent(t *testing.T) {
	auditorReader := &fakeDashboardReader{}
	auditor := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "auditor-001", Roles: []webaccess.Role{webaccess.RoleAuditor}, RevocationVersion: 1}
	auditorHarness := newHarnessWithReader(t, webaccess.ModeEvaluation, newMemorySessions(), auditor, auditorReader)
	auditorCookie, _, _, _ := auditorHarness.login(t)
	for path, want := range map[string]int{
		"/v1/dashboard/assets/asset-001/history":       http.StatusOK,
		"/v1/dashboard/assets/asset-001/relationships": http.StatusForbidden,
	} {
		request, _ := http.NewRequest(http.MethodGet, auditorHarness.server.URL+path, nil)
		request.AddCookie(auditorCookie)
		response, _ := auditorHarness.client.Do(request)
		response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("auditor path=%s status=%d want=%d", path, response.StatusCode, want)
		}
	}
	if auditorReader.calls.Load() != 1 {
		t.Fatalf("auditor upstream calls=%d want=1", auditorReader.calls.Load())
	}

	analystReader := &fakeDashboardReader{}
	analyst := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "analyst-001", Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}
	analystHarness := newHarnessWithReader(t, webaccess.ModeEvaluation, newMemorySessions(), analyst, analystReader)
	analystCookie, _, _, _ := analystHarness.login(t)
	request, _ := http.NewRequest(http.MethodGet, analystHarness.server.URL+"/v1/dashboard/assets/asset-001/relationships", nil)
	request.AddCookie(analystCookie)
	response, _ := analystHarness.client.Do(request)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || analystReader.calls.Load() != 1 {
		t.Fatalf("analyst relationship status=%d calls=%d", response.StatusCode, analystReader.calls.Load())
	}
}

func TestBFFProductionModeCannotUseEvaluationAdapters(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	provider := &fakeProvider{now: func() time.Time { return now }}
	custody, _ := custodymemory.New(4, func() time.Time { return now })
	intents, _ := intentmemory.New(4)
	sessions := newMemorySessions()
	principal := &principals{current: webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "user-001", Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}}
	config := Config{Mode: webaccess.ModeProduction, PublicOrigin: "https://pqcscan.example.com", GatewayPolicy: webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion,
		Mode: webaccess.GatewayDirectTLS, AllowedHosts: []string{"pqcscan.example.com"}, AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}},
		ProviderName: "evaluation-oidc", CustodyName: custodymemory.AdapterName, IntentStoreName: intentmemory.AdapterName,
		IdentityOrganizationID: "org-001", IdentityAccessPlane: webaccess.AuthenticationPlaneUser,
		DefaultReturnRoute: "portfolio", ReturnRoutes: map[string]string{"portfolio": "/app", AdministrationReturnRoute: AdministrationPath}, IntentTTL: 5 * time.Minute,
		SessionPolicy: webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}}
	_, err := New(config, Dependencies{Providers: []webaccess.IdentityProvider{provider}, Custodies: []webaccess.TokenCustody{custody},
		IntentStores: []webaccess.AuthenticationIntentStore{intents}, Sessions: sessions, SessionLocator: sessions, Governance: principal,
		SessionAuthority: principal, Now: func() time.Time { return now }})
	if !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("production selected evaluation adapters: %v", err)
	}
}

func TestProductionExternalUserCookiesArePlaneSeparated(t *testing.T) {
	user := &Handler{config: Config{Mode: webaccess.ModeProduction,
		IdentityAccessPlane: webaccess.AuthenticationPlaneUser}}
	admin := &Handler{config: Config{Mode: webaccess.ModeProduction,
		IdentityAccessPlane: webaccess.AuthenticationPlaneAdministration}}
	evaluation := &Handler{config: Config{Mode: webaccess.ModeEvaluation}}
	if user.loginCookieName() != userLoginCookieName || user.sessionCookieName() != userSessionCookieName ||
		user.csrfCookieName() != userCSRFCookieName || admin.loginCookieName() != loginCookieName ||
		admin.sessionCookieName() != sessionCookieName || admin.csrfCookieName() != csrfCookieName ||
		evaluation.sessionCookieName() != sessionCookieName {
		t.Fatal("browser cookie namespace is not access-plane separated")
	}
}

func TestTrustedGatewayRequiresAuthenticatedTransportContext(t *testing.T) {
	handler := &Handler{config: Config{GatewayPolicy: webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion,
		Mode: webaccess.GatewayTrustedProxy, AllowedHosts: []string{"users.example.test"},
		AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}, TrustedProxyIDs: []string{"gateway-public"}}}}
	request := httptest.NewRequest(http.MethodGet, "https://users.example.test/auth/session", nil)
	request.RemoteAddr = "10.0.0.8:43210"
	request.Header.Set("X-Forwarded-Host", "users.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	if err := handler.verifyGateway(request); !errors.Is(err, webaccess.ErrForbidden) {
		t.Fatalf("request without authenticated gateway context error=%v", err)
	}
	authority := webaccess.AuthenticatedGatewayTransport{SchemaVersion: webaccess.SchemaVersion, GatewayID: "gateway-public",
		SPIFFEID: "spiffe://pqcscan.example/gateways/public", CertificateSHA384Hex: strings.Repeat("a", 96)}
	ctx, err := webaccess.WithAuthenticatedGatewayTransport(request.Context(), authority)
	if err != nil {
		t.Fatal(err)
	}
	request = request.WithContext(ctx)
	if err := handler.verifyGateway(request); err != nil {
		t.Fatal(err)
	}
	authority.GatewayID = "gateway-private"
	ctx, _ = webaccess.WithAuthenticatedGatewayTransport(context.Background(), authority)
	if err := handler.verifyGateway(request.WithContext(ctx)); !errors.Is(err, webaccess.ErrForbidden) {
		t.Fatalf("substituted gateway error=%v", err)
	}
}

func TestBFFProductionModeRequiresExactAuthenticationIntentScope(t *testing.T) {
	now := time.Date(2026, 9, 13, 20, 0, 0, 0, time.UTC)
	provider := &productionProviderFixture{}
	custody := &productionCustodyFixture{}
	sessions := newMemorySessions()
	principal := &principals{current: webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "user-001",
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}}
	config := Config{Mode: webaccess.ModeProduction, PublicOrigin: "https://users.example.test",
		GatewayPolicy: webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion, Mode: webaccess.GatewayDirectTLS,
			AllowedHosts: []string{"users.example.test"}, AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}},
		ProviderName: provider.Descriptor().Name, CustodyName: custody.Descriptor().Name,
		IntentStoreName: "production-intent-store", IdentityOrganizationID: "org-001",
		IdentityAccessPlane: webaccess.AuthenticationPlaneUser, DefaultReturnRoute: "portfolio",
		ReturnRoutes: map[string]string{"portfolio": "/"}, IntentTTL: 5 * time.Minute,
		SessionPolicy: webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}}
	scope := webaccess.AuthenticationIntentScope{SchemaVersion: webaccess.SchemaVersion, OrganizationID: "org-001",
		AccessPlane: webaccess.AuthenticationPlaneUser, BrowserOrigin: config.PublicOrigin, ProviderID: provider.Descriptor().Name}
	custody.scope = webaccess.SessionTokenCustodyScope{SchemaVersion: webaccess.SchemaVersion, OrganizationID: scope.OrganizationID,
		AccessPlane: scope.AccessPlane, BrowserOrigin: scope.BrowserOrigin, ProviderID: scope.ProviderID}
	dependencies := Dependencies{Providers: []webaccess.IdentityProvider{provider}, Custodies: []webaccess.TokenCustody{custody},
		IntentStores: []webaccess.AuthenticationIntentStore{&scopedIntentStoreFixture{scope: scope}}, Sessions: sessions,
		SessionLocator: sessions, Governance: principal, SessionAuthority: principal, Now: func() time.Time { return now }}
	if _, err := New(config, dependencies); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*webaccess.AuthenticationIntentScope){
		"organization": func(value *webaccess.AuthenticationIntentScope) { value.OrganizationID = "org-002" },
		"plane": func(value *webaccess.AuthenticationIntentScope) {
			value.AccessPlane = webaccess.AuthenticationPlaneAdministration
		},
		"origin":   func(value *webaccess.AuthenticationIntentScope) { value.BrowserOrigin = "https://admin.example.test" },
		"provider": func(value *webaccess.AuthenticationIntentScope) { value.ProviderID = "other-production-oidc" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := scope
			mutate(&changed)
			changedDependencies := dependencies
			changedDependencies.IntentStores = []webaccess.AuthenticationIntentStore{&scopedIntentStoreFixture{scope: changed}}
			if _, err := New(config, changedDependencies); !errors.Is(err, webaccess.ErrUnavailable) {
				t.Fatalf("scope substitution error=%v", err)
			}
		})
	}
}

func TestBFFProductionCallbackBindsCustodyBeforeIssuingCookiesAndRevokesOnBindingFailure(t *testing.T) {
	base := time.Date(2026, 9, 14, 17, 0, 0, 0, time.UTC)
	callbackAt := base.Add(time.Minute)
	for _, test := range []struct {
		name       string
		bindErr    error
		wantStatus int
		wantActive bool
	}{
		{"bound", nil, http.StatusSeeOther, true},
		{"binding failure", webaccess.ErrUnavailable, http.StatusServiceUnavailable, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			state, stateDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
			nonce, nonceDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
			binding, bindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
			verifier, challenge, _ := webaccess.IssuePKCE()
			intent := webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: "production-oidc",
				RequestID: "production-callback", CallbackID: "oidc-callback", ReturnRouteID: "portfolio",
				State: state, StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest, LoginBinding: bindingDigest,
				CodeVerifier: verifier, CodeChallenge: challenge, RequestedAt: base, ExpiresAt: base.Add(5 * time.Minute)}
			intentScope := webaccess.AuthenticationIntentScope{SchemaVersion: webaccess.SchemaVersion, OrganizationID: "org-001",
				AccessPlane: webaccess.AuthenticationPlaneUser, BrowserOrigin: "https://users.example.test", ProviderID: "production-oidc"}
			custodyScope := webaccess.SessionTokenCustodyScope{SchemaVersion: webaccess.SchemaVersion, OrganizationID: "org-001",
				AccessPlane: webaccess.AuthenticationPlaneUser, BrowserOrigin: "https://users.example.test", ProviderID: "production-oidc"}
			intentStore := &productionCallbackIntentStore{scope: intentScope, intent: intent, binding: binding}
			custody := &productionBindingCustody{scope: custodyScope, bindErr: test.bindErr}
			provider := &productionCallbackProviderFixture{now: callbackAt}
			sessions := newMemorySessions()
			principal := &principals{current: webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "user-001",
				Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}}
			config := Config{Mode: webaccess.ModeProduction, PublicOrigin: "https://users.example.test",
				GatewayPolicy: webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion, Mode: webaccess.GatewayDirectTLS,
					AllowedHosts: []string{"users.example.test"}, AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}},
				ProviderName: provider.Descriptor().Name, CustodyName: custody.Descriptor().Name,
				IntentStoreName: intentStore.Descriptor().Name, IdentityOrganizationID: "org-001",
				IdentityAccessPlane: webaccess.AuthenticationPlaneUser, DefaultReturnRoute: "portfolio",
				ReturnRoutes: map[string]string{"portfolio": "/"}, IntentTTL: 5 * time.Minute,
				SessionPolicy: webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}}
			clock := callbackAt
			handler, err := New(config, Dependencies{Providers: []webaccess.IdentityProvider{provider},
				Custodies: []webaccess.TokenCustody{custody}, IntentStores: []webaccess.AuthenticationIntentStore{intentStore},
				Sessions: sessions, SessionLocator: sessions, Governance: principal, SessionAuthority: principal,
				Now: func() time.Time { value := clock; clock = clock.Add(time.Microsecond); return value }})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, config.PublicOrigin+CallbackPath+"?code=opaque-code&state="+url.QueryEscape(state.Reveal()), nil)
			request.AddCookie(&http.Cookie{Name: handler.loginCookieName(), Value: binding.Reveal()})
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus || custody.storeCalls != 1 || custody.bindCalls != 1 ||
				!custody.bindAt.After(callbackAt) {
				t.Fatalf("status=%d store=%d bind=%d", response.Code, custody.storeCalls, custody.bindCalls)
			}
			hasSessionCookie := strings.Contains(strings.Join(response.Header().Values("Set-Cookie"), "\n"), handler.sessionCookieName()+"=")
			if hasSessionCookie != test.wantActive {
				t.Fatalf("session cookie=%t want=%t", hasSessionCookie, test.wantActive)
			}
			sessions.mu.Lock()
			defer sessions.mu.Unlock()
			if len(sessions.records) != 1 {
				t.Fatalf("session records=%d", len(sessions.records))
			}
			for _, record := range sessions.records {
				if (record.State == webaccess.SessionActive) != test.wantActive {
					t.Fatalf("session state=%s active=%t", record.State, test.wantActive)
				}
			}
			if !test.wantActive && custody.deleteCalls != 1 {
				t.Fatalf("binding failure cleanup calls=%d", custody.deleteCalls)
			}
		})
	}
}

func TestAuthenticatedSessionRequiresLiveExactCustody(t *testing.T) {
	harness := newHarness(t, webaccess.ModeEvaluation)
	sessionCookie, _, _, _ := harness.login(t)
	value, err := webaccess.ParseOpaqueValue(sessionCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := webaccess.DigestOpaque(value, webaccess.PurposeSession)
	organizationID, err := harness.sessions.Locate(t.Context(), digest)
	if err != nil {
		t.Fatal(err)
	}
	record, err := harness.sessions.Load(t.Context(), organizationID, digest)
	if err != nil {
		t.Fatal(err)
	}
	authority := webaccess.CustodyAuthority{OrganizationID: record.OrganizationID, SessionKey: record.Key, ProviderID: record.ProviderID}
	if err := harness.custody.Delete(t.Context(), authority, record.CustodyReference); err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequest(http.MethodGet, harness.server.URL+SessionPath, nil)
	request.AddCookie(sessionCookie)
	response, err := harness.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing custody status=%d", response.StatusCode)
	}
	revoked, err := harness.sessions.Load(t.Context(), organizationID, digest)
	if err != nil || revoked.State != webaccess.SessionRevoked || revoked.RevokedAt == nil {
		t.Fatalf("revoked=%+v error=%v", revoked, err)
	}
}

type testHarness struct {
	server     *httptest.Server
	client     *http.Client
	principals *principals
	custody    *custodymemory.Store
	sessions   sessionBackend
}

type fakeDashboardReader struct {
	calls atomic.Int32
	last  DashboardReadRequest
}

func (*fakeDashboardReader) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-dashboard", Class: webaccess.ClassEvaluation}
}

func (reader *fakeDashboardReader) Read(_ context.Context, principal webaccess.GovernedPrincipal, request DashboardReadRequest) (DashboardReadResponse, error) {
	if principal.OrganizationID != request.OrganizationID {
		return DashboardReadResponse{}, webaccess.ErrForbidden
	}
	reader.calls.Add(1)
	reader.last = request
	body := []byte(`{"items":[]}`)
	if request.Operation == DashboardPortfolioSummary {
		body = []byte(`{"total_assets":1}`)
	}
	if request.Operation == DashboardAssetDetail {
		body = []byte(`{"id":"` + request.AssetID + `"}`)
	}
	return DashboardReadResponse{StatusCode: http.StatusOK, Body: body}, nil
}

type sessionBackend interface {
	webaccess.SessionStore
	webaccess.SessionLocator
}

func newHarness(t *testing.T, mode webaccess.DeploymentMode) testHarness {
	t.Helper()
	principal := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "user-001", Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}
	return newHarnessWithBackend(t, mode, newMemorySessions(), principal)
}

func newHarnessWithBackend(t *testing.T, mode webaccess.DeploymentMode, sessions sessionBackend, governed webaccess.GovernedPrincipal) testHarness {
	return newHarnessWithReader(t, mode, sessions, governed, nil)
}

func newHarnessWithReader(t *testing.T, mode webaccess.DeploymentMode, sessions sessionBackend, governed webaccess.GovernedPrincipal, reader DashboardReader) testHarness {
	return newHarnessWithReaders(t, mode, sessions, governed, reader, nil)
}

func newHarnessWithReaders(t *testing.T, mode webaccess.DeploymentMode, sessions sessionBackend, governed webaccess.GovernedPrincipal,
	reader DashboardReader, administrationReader AdministrationReader) testHarness {
	t.Helper()
	now := func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }
	provider := &fakeProvider{now: now}
	custody, _ := custodymemory.New(32, now)
	intents, _ := intentmemory.New(32)
	principal := &principals{current: copyPrincipal(governed)}
	server := httptest.NewUnstartedServer(nil)
	host := server.Listener.Addr().String()
	origin := "https://" + host
	config := Config{Mode: mode, PublicOrigin: origin, GatewayPolicy: webaccess.GatewayPolicy{SchemaVersion: webaccess.SchemaVersion,
		Mode: webaccess.GatewayDirectTLS, AllowedHosts: []string{host}, AllowedRoutes: []webaccess.RouteClass{webaccess.RouteBrowser}},
		ProviderName: "evaluation-oidc", CustodyName: custodymemory.AdapterName, IntentStoreName: intentmemory.AdapterName,
		DefaultReturnRoute: "portfolio", ReturnRoutes: map[string]string{"portfolio": "/app"}, IntentTTL: 5 * time.Minute,
		SessionPolicy: webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}}
	dependencies := Dependencies{Providers: []webaccess.IdentityProvider{provider}, Custodies: []webaccess.TokenCustody{custody},
		IntentStores: []webaccess.AuthenticationIntentStore{intents}, Sessions: sessions, SessionLocator: sessions, Governance: principal,
		SessionAuthority: principal, Now: now}
	if reader != nil {
		config.DashboardReaderName = reader.Descriptor().Name
		dependencies.DashboardReaders = []DashboardReader{reader}
	}
	if administrationReader != nil {
		config.AdministrationReaderName = administrationReader.Descriptor().Name
		dependencies.AdministrationReaders = []AdministrationReader{administrationReader}
	}
	handler, err := New(config, dependencies)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return testHarness{server: server, client: client, principals: principal, custody: custody, sessions: sessions}
}

func (harness testHarness) login(t *testing.T) (*http.Cookie, *http.Cookie, string, *http.Cookie) {
	t.Helper()
	response, err := harness.client.Get(harness.server.URL + LoginPath)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status=%d", response.StatusCode)
	}
	location, _ := url.Parse(response.Header.Get("Location"))
	state := location.Query().Get("state")
	loginCookie := namedCookie(t, response.Cookies(), loginCookieName)
	if !loginCookie.HttpOnly || !loginCookie.Secure || loginCookie.SameSite != http.SameSiteLaxMode || state == "" {
		t.Fatalf("login cookie=%+v location=%s", loginCookie, location)
	}
	callback, _ := http.NewRequest(http.MethodGet, harness.server.URL+CallbackPath+"?code=code-001&state="+url.QueryEscape(state), nil)
	callback.AddCookie(loginCookie)
	response, err = harness.client.Do(callback)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/app" {
		t.Fatalf("callback status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}
	sessionCookie := namedCookie(t, response.Cookies(), sessionCookieName)
	csrfCookie := namedCookie(t, response.Cookies(), csrfCookieName)
	if !sessionCookie.HttpOnly || !sessionCookie.Secure || sessionCookie.SameSite != http.SameSiteStrictMode ||
		csrfCookie.HttpOnly || !csrfCookie.Secure || csrfCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session=%+v csrf=%+v", sessionCookie, csrfCookie)
	}
	return sessionCookie, csrfCookie, state, loginCookie
}

func namedCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name && cookie.Value != "" {
			return cookie
		}
	}
	t.Fatalf("cookie %s not found", name)
	return nil
}

func copyPrincipal(value webaccess.GovernedPrincipal) webaccess.GovernedPrincipal {
	value.Roles = append([]webaccess.Role(nil), value.Roles...)
	sort.Slice(value.Roles, func(i, j int) bool { return value.Roles[i] < value.Roles[j] })
	return value
}

func decodeBody(response *http.Response) map[string]any {
	defer response.Body.Close()
	var value map[string]any
	_ = json.NewDecoder(response.Body).Decode(&value)
	return value
}
