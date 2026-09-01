//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/manageduser"
	"github.com/example/pqcscan/internal/manageduserform"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresManagedLocalUserBrowserForms(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openIntegrationDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := New(app)
	organizationID, _ := randomID("managed-user-form-")
	otherOrganizationID, _ := randomID("managed-user-form-other-")
	defer cleanupIntegrationOrganization(t, admin, organizationID)
	defer cleanupIntegrationOrganization(t, admin, otherOrganizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Managed user browser forms"}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertOrganization(ctx, Organization{ID: otherOrganizationID, Name: "Other managed user forms"}); err != nil {
		t.Fatal(err)
	}
	forms := &ManagedUserFormStore{Store: store, OrganizationID: organizationID, MaximumPending: 1}
	now := time.Now().UTC().Truncate(time.Microsecond)
	form, formDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	binding, bindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	record := manageduserform.Record{FormToken: formDigest, FormBinding: bindingDigest,
		Intent: manageduserform.Intent{SchemaVersion: manageduserform.SchemaVersion, RequestID: "browser-login-001",
			OrganizationID: organizationID, Kind: manageduserform.KindLogin, RequestedAt: now,
			ExpiresAt: now.Add(5 * time.Minute)}}
	if err := forms.Put(ctx, record); err != nil {
		t.Fatal(err)
	}
	if err := forms.Put(ctx, record); err != nil {
		t.Fatalf("exact put replay: %v", err)
	}
	changed := record
	changed.Intent.Kind = manageduserform.KindActivation
	if err := forms.Put(ctx, changed); !errors.Is(err, webaccess.ErrConflict) {
		t.Fatalf("changed put replay error=%v", err)
	}
	other := &ManagedUserFormStore{Store: store, OrganizationID: otherOrganizationID, MaximumPending: 1}
	if err := other.Put(ctx, record); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("cross-tenant put error=%v", err)
	}
	var visible int
	if err := app.QueryRowContext(ctx, `SELECT count(*) FROM web_production_local_user_forms`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("forms visible without tenant=%d error=%v", visible, err)
	}
	wrongBinding, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	if _, err := forms.Consume(ctx, form, wrongBinding, manageduserform.KindLogin, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong binding error=%v", err)
	}
	if _, err := forms.Consume(ctx, form, binding, manageduserform.KindActivation, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong kind error=%v", err)
	}
	intent, err := forms.Consume(ctx, form, binding, manageduserform.KindLogin, now.Add(time.Minute))
	if err != nil || intent != record.Intent {
		t.Fatalf("intent=%+v error=%v", intent, err)
	}
	if _, err := forms.Consume(ctx, form, binding, manageduserform.KindLogin, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("form replay error=%v", err)
	}
	if err := withTenantQuery(ctx, app, organizationID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE web_production_local_user_forms SET consumed_at=NULL
			WHERE organization_id=$1 AND request_id=$2`, organizationID, record.Intent.RequestID)
		return err
	}); !hasSQLState(err, "23514") {
		t.Fatalf("form reopen error=%v", err)
	}

	concurrentForm, concurrentDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	concurrentBinding, concurrentBindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	concurrentRecord := manageduserform.Record{FormToken: concurrentDigest, FormBinding: concurrentBindingDigest,
		Intent: manageduserform.Intent{SchemaVersion: manageduserform.SchemaVersion, RequestID: "browser-activation-002",
			OrganizationID: organizationID, Kind: manageduserform.KindActivation, RequestedAt: now,
			ExpiresAt: now.Add(5 * time.Minute)}}
	if err := forms.Put(ctx, concurrentRecord); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := forms.Consume(ctx, concurrentForm, concurrentBinding, manageduserform.KindActivation, now.Add(2*time.Minute))
			results <- err
		}()
	}
	wait.Wait()
	close(results)
	success, denied := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, webaccess.ErrUnauthenticated) {
			denied++
		} else {
			t.Fatalf("concurrent consume error=%v", err)
		}
	}
	if success != 1 || denied != 1 {
		t.Fatalf("concurrent consume success=%d denied=%d", success, denied)
	}
	var persisted string
	if err := withTenantQuery(ctx, app, organizationID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT row_to_json(f)::text FROM web_production_local_user_forms f
			WHERE organization_id=$1 AND request_id=$2`, organizationID, concurrentRecord.Intent.RequestID).Scan(&persisted)
	}); err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"password-canary", "activation-capability-canary", "cookie-canary", "ordinary.user"} {
		if strings.Contains(persisted, canary) {
			t.Fatalf("managed user form persisted forbidden canary %q", canary)
		}
	}
}

func TestPostgresManagedLocalUserBrowserLifecycle(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openIntegrationDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := New(app)
	organizationID, _ := randomID("managed-user-browser-")
	defer cleanupIntegrationOrganization(t, admin, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Managed user browser lifecycle"}); err != nil {
		t.Fatal(err)
	}
	provider, passwordService := managedUserTestProvider(t, store)
	now := time.Now().UTC().Truncate(time.Microsecond)
	administrator, administratorPassword := activateManagedUserAdministratorFoundation(t, ctx, store, provider, organizationID, now)
	defer administratorPassword.Destroy()
	users, err := manageduser.NewService(store, passwordService)
	if err != nil {
		t.Fatal(err)
	}
	provisioned, err := users.Provision(ctx, manageduser.ProvisionRequest{SchemaVersion: manageduser.SchemaVersion,
		RequestID: "browser-provision-user", InvitationID: "browser-invitation", OrganizationID: organizationID,
		ActorAccountID: administrator.AccountID, ActorSubject: administrator.ApplicationSubject,
		ExpectedActorCredentialVersion: administrator.CredentialVersion,
		ExpectedActorLifecycleVersion:  administrator.LifecycleVersion,
		ExpectedActorRevocationVersion: administrator.RevocationVersion,
		AccountID:                      organizationID + "-ordinary", Username: "browser.user", ApplicationSubject: "browser-user-subject",
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RequestedAt: now.Add(10 * time.Second),
		ExpiresAt: now.Add(20 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	binding := identityprofile.PlaneBinding{Plane: identityprofile.PlaneUser,
		Profile: identityprofile.Contract{SchemaVersion: identityprofile.SchemaVersion,
			Deployment: identityprofile.DeploymentProductionUser, PrimaryIdentity: identityprofile.IdentityLocalManaged,
			MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline,
			Activation: identityprofile.ActivationProductionActive}}
	formStore := &ManagedUserFormStore{Store: store, OrganizationID: organizationID, MaximumPending: 20}
	policy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
	clock := now.Add(11 * time.Second)
	handler, err := webbff.NewProductionManagedUserHandler(webbff.ProductionManagedUserHandlerConfig{
		SchemaVersion: webbff.ProductionManagedUserHandlerSchemaVersion, PublicOrigin: "https://users.example.test",
		OrganizationID: organizationID, Binding: binding, FormTTL: 5 * time.Minute, MaximumConcurrent: 1,
		SessionPolicy: policy, ReturnRoute: "/app"}, webbff.ProductionManagedUserHandlerDependencies{
		Forms: formStore, Provider: provider, Activator: users, Sessions: store, Locator: store,
		Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	routes, _ := webbff.ProductionLocalRoutes(binding)
	mux, err := webbff.NewPublicProductionManagedUserMux(routes, handler)
	if err != nil {
		t.Fatal(err)
	}
	formToken, formCookie := managedUserBrowserForm(t, mux, "/auth/local-managed/activate")
	passwordCanary := "browser ordinary user password canary 2026"
	activation := managedUserBrowserPost(mux, "/auth/local-managed/activate", formCookie, url.Values{
		"form_token": {formToken}, "invitation_id": {"browser-invitation"},
		"activation_token": {provisioned.Capability.Reveal()}, "new_password": {passwordCanary},
		"confirm_password": {passwordCanary}})
	if activation.Code != http.StatusSeeOther || activation.Header().Get("Location") != "/app" {
		t.Fatalf("activation status=%d body=%q", activation.Code, activation.Body.String())
	}
	sessionCookie := responseCookie(t, activation.Result().Cookies(), "__Host-pqcscan-user-session")
	csrfCookie := responseCookie(t, activation.Result().Cookies(), "__Host-pqcscan-user-csrf")
	currentRequest := httptest.NewRequest(http.MethodGet, "https://users.example.test/auth/session", nil)
	currentRequest.AddCookie(sessionCookie)
	current := httptest.NewRecorder()
	mux.ServeHTTP(current, currentRequest)
	if current.Code != http.StatusOK || !strings.Contains(current.Body.String(), "security-analyst") {
		t.Fatalf("session status=%d body=%q", current.Code, current.Body.String())
	}
	adminPath := httptest.NewRecorder()
	mux.ServeHTTP(adminPath, httptest.NewRequest(http.MethodPost,
		"https://users.example.test/admin/local-managed/recovery/begin", nil))
	if adminPath.Code != http.StatusNotFound {
		t.Fatalf("public admin path status=%d", adminPath.Code)
	}
	logoutRequest := httptest.NewRequest(http.MethodPost, "https://users.example.test/auth/logout", nil)
	logoutRequest.Header.Set("Origin", "https://users.example.test")
	logoutRequest.Header.Set("Sec-Fetch-Site", "same-origin")
	logoutRequest.Header.Set("X-PQCScan-CSRF", csrfCookie.Value)
	logoutRequest.AddCookie(sessionCookie)
	logoutRequest.AddCookie(csrfCookie)
	logout := httptest.NewRecorder()
	mux.ServeHTTP(logout, logoutRequest)
	if logout.Code != http.StatusNoContent {
		t.Fatalf("logout status=%d body=%q", logout.Code, logout.Body.String())
	}
	clock = clock.Add(time.Second)
	loginToken, loginCookie := managedUserBrowserForm(t, mux, "/auth/local-managed/login")
	login := managedUserBrowserPost(mux, "/auth/local-managed/login", loginCookie, url.Values{
		"form_token": {loginToken}, "username": {"browser.user"}, "password": {passwordCanary}})
	if login.Code != http.StatusSeeOther {
		t.Fatalf("login status=%d body=%q", login.Code, login.Body.String())
	}
	clock = clock.Add(time.Second)
	adminToken, adminFormCookie := managedUserBrowserForm(t, mux, "/auth/local-managed/login")
	adminPasswordCanary := "managed user primary administrator password 2026"
	adminLogin := managedUserBrowserPost(mux, "/auth/local-managed/login", adminFormCookie, url.Values{
		"form_token": {adminToken}, "username": {administrator.Username}, "password": {adminPasswordCanary}})
	if adminLogin.Code != http.StatusUnauthorized {
		t.Fatalf("administrator public login status=%d", adminLogin.Code)
	}
	var persisted string
	if err := withTenantQuery(ctx, app, organizationID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT coalesce(string_agg(safe,''),'') FROM (
			SELECT row_to_json(f)::text safe FROM web_production_local_user_forms f WHERE organization_id=$1
			UNION ALL SELECT row_to_json(i)::text FROM web_production_local_user_invitations i WHERE organization_id=$1
			UNION ALL SELECT row_to_json(r)::text FROM web_production_local_user_activation_receipts r WHERE organization_id=$1
			UNION ALL SELECT row_to_json(a)::text FROM web_production_local_accounts a WHERE organization_id=$1
			UNION ALL SELECT row_to_json(p)::text FROM web_production_local_principals p WHERE organization_id=$1
			UNION ALL SELECT row_to_json(s)::text FROM web_sessions s WHERE organization_id=$1
			UNION ALL SELECT row_to_json(e)::text FROM audit_events e WHERE organization_id=$1) body`, organizationID).Scan(&persisted)
	}); err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{passwordCanary, provisioned.Capability.Reveal(), adminPasswordCanary} {
		if strings.Contains(persisted, canary) || strings.Contains(activation.Body.String(), canary) ||
			strings.Contains(adminLogin.Body.String(), canary) {
			t.Fatalf("browser lifecycle exposed secret canary")
		}
	}
}

func managedUserBrowserForm(t *testing.T, handler http.Handler, path string) (string, *http.Cookie) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "https://users.example.test"+path, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("form status=%d body=%q", response.Code, response.Body.String())
	}
	match := regexp.MustCompile(`name="form_token" value="([^"]+)"`).FindStringSubmatch(response.Body.String())
	if len(match) != 2 {
		t.Fatal("form token missing")
	}
	return match[1], responseCookie(t, response.Result().Cookies(), "__Host-pqcscan-user-form")
}

func managedUserBrowserPost(handler http.Handler, path string, cookie *http.Cookie,
	values url.Values) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "https://users.example.test"+path, strings.NewReader(values.Encode()))
	request.RemoteAddr = "192.0.2.199:42000"
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://users.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func responseCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name && cookie.Value != "" {
			return cookie
		}
	}
	t.Fatalf("cookie %s missing", name)
	return nil
}
