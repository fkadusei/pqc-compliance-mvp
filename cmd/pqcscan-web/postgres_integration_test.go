//go:build postgres_integration

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/controlplane"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/evidence"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/transporttls"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
	jose "github.com/go-jose/go-jose/v4"
)

var localWebFormToken = regexp.MustCompile(`name="form_token" value="([A-Za-z0-9_-]+)"`)

const browserRecoveredLocalPassword = "browser recovered local password 2026"

func TestPostgresPQCScanWebLifecycle(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	adminDB := openWebDB(t, ctx, adminDSN)
	defer adminDB.Close()
	if err := postgres.ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openWebDB(t, ctx, appDSN)
	defer appDB.Close()
	store, err := postgres.New(appDB)
	if err != nil {
		t.Fatal(err)
	}
	organizationID := fmt.Sprintf("webapp-%d", time.Now().UnixNano())
	defer cleanupWebOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "Web Composition"}); err != nil {
		t.Fatal(err)
	}
	asset := execution.AssetContext{ID: "payments-api", Name: "Payments API", Type: "repository", Platform: "GitHub",
		Owner: execution.OwnerSnapshot{DirectoryID: "user-001", Name: "Alex Morgan", Email: "alex@example.test", Team: "Payments"}}
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	registerWebEvidence(t, ctx, store, organizationID, asset.ID)

	controlToken := strings.Repeat("c", 48)
	platformToken := strings.Repeat("p", 48)
	authenticator, _ := controlplane.NewStaticAuthenticator([]controlplane.StaticCredential{
		{Token: controlToken, Principal: controlplane.Principal{OrganizationID: organizationID, Subject: "admin-001", Type: controlplane.PrincipalUser, Roles: []string{controlplane.RoleOrganizationAdmin}}},
		{Token: platformToken, Principal: controlplane.Principal{Subject: "platform-web-001", Type: controlplane.PrincipalPlatformHealthReader, Roles: []string{controlplane.RolePlatformHealthReader}}},
	})
	control, err := controlplane.NewServer(controlplane.Config{Authenticator: authenticator, Store: store,
		Compatibility: execution.CompatibilityPolicy{ResultSchemaVersions: []string{execution.ResultSchemaVersion}, ReportSchemaVersions: []string{engine.ReportSchemaVersion}, RunnerVersions: []string{app.Version}, MaxClockSkew: 30 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	controlServer := httptest.NewServer(control)
	defer controlServer.Close()

	idp := newSyntheticOIDC(t)
	defer idp.Close()
	webTLS := issueWebTLS(t)
	staticRoot := strings.TrimSpace(os.Getenv("PQC_WEB_STATIC_TEST_DIR"))
	indexMarker := "pqcscan-live-index"
	if staticRoot == "" {
		staticRoot = webStaticFixture(t)
	} else if !filepath.IsAbs(staticRoot) || filepath.Clean(staticRoot) != staticRoot {
		t.Fatal("PQC_WEB_STATIC_TEST_DIR must be one clean absolute path")
	} else {
		indexMarker = `id="root"`
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	address := listener.Addr().String()
	origin := "https://" + address
	config := fileConfig{SchemaVersion: webConfigSchemaVersion, Mode: "evaluation", IdentityProfile: oidcIdentityProfile, ListenAddress: address, PublicOrigin: origin,
		Static: staticFileConfig{Directory: staticRoot, MaximumFiles: 32, MaximumFileBytes: 1 << 20, MaximumTotalBytes: 2 << 20},
		TLS:    serverTLSFileConfig{CertificateFile: webTLS.certificate, PrivateKeyFile: webTLS.privateKey},
		OIDC: oidcFileConfig{Issuer: idp.server.URL, AuthorizationEndpoint: idp.server.URL + "/authorize", TokenEndpoint: idp.server.URL + "/token", JWKSURI: idp.server.URL + "/jwks",
			ClientID: "pqcscan-local", RedirectURI: origin + webbff.CallbackPath, Scopes: []string{"openid", "profile"}, SupportedSigningAlgorithms: []string{"RS256"},
			AuthenticationStrength: "AAL2", ServerCAFile: idp.caFile, ServerName: "127.0.0.1", RequestTimeoutSeconds: 5},
		ControlPlane: controlPlaneFileConfig{BaseURL: controlServer.URL, OrganizationID: organizationID, AllowPlaintextLoopback: true, RequestTimeoutSeconds: 5, MaximumBodyBytes: 2 << 20},
		Governance:   governanceFileConfig{ProviderSubject: "provider-user-001", ApplicationSubject: "user-001", Roles: []string{"security-analyst"}, RevocationVersion: 1},
		Session:      sessionFileConfig{IntentTTLSeconds: 300, IdleTTLSeconds: 1800, AbsoluteTTLSeconds: 28800, MaximumPendingIntents: 32, MaximumCustodyEntries: 32}}
	secret, _ := webaccessSensitive("client-secret-evaluation")
	bearer, _ := webaccessSensitive(controlToken)
	platformBearer, _ := webaccessSensitive(platformToken)
	runtime, err := buildRuntime(ctx, config, runtimeSecrets{PostgresDSN: appDSN, OIDCClientSecret: secret,
		ControlPlaneToken: bearer, PlatformControlPlaneToken: platformBearer})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	server := &http.Server{Handler: runtime.handler, TLSConfig: runtime.tlsConfig}
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.Serve(tlsListener(listener, runtime.tlsConfig)) }()
	defer func() {
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = server.Shutdown(shutdown)
	}()

	browserRoots := filepath.Join(t.TempDir(), "browser-roots.pem")
	idpCertificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.server.Certificate().Raw})
	webCA, _ := os.ReadFile(webTLS.ca)
	if err := os.WriteFile(browserRoots, append(webCA, idpCertificate...), 0o600); err != nil {
		t.Fatal(err)
	}
	browserTLS, err := transporttls.LoadRootClient(browserRoots, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	browserTransport, _ := transporttls.NewRootHTTPTransport(browserTLS)
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Transport: browserTransport, Timeout: 10 * time.Second, Jar: jar}
	response, err := browser.Get(origin + webbff.LoginPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), indexMarker) || response.TLS == nil || response.TLS.Version != tls.VersionTLS13 ||
		response.Header.Get("Cache-Control") != "no-store" || !strings.Contains(response.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("login flow status=%d body=%q", response.StatusCode, body)
	}
	for path, fragment := range map[string]string{"/auth/session": `"authenticated":true`, "/v1/dashboard/portfolio-summary": `"total_assets":1`, "/v1/dashboard/assets/payments-api": `"source_kind":"EXTERNAL_EVIDENCE_IMPORT"`} {
		response, err = browser.Get(origin + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ = io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || !strings.Contains(string(body), fragment) {
			t.Fatalf("path=%s status=%d body=%s", path, response.StatusCode, body)
		}
	}
	csrf := ""
	webURL, _ := url.Parse(origin)
	for _, cookie := range jar.Cookies(webURL) {
		if cookie.Name == "__Host-pqcscan-csrf" {
			csrf = cookie.Value
		}
	}
	logout, _ := http.NewRequest(http.MethodPost, origin+webbff.LogoutPath, nil)
	logout.Header.Set("Origin", origin)
	logout.Header.Set("Sec-Fetch-Site", "same-origin")
	logout.Header.Set("X-PQCScan-CSRF", csrf)
	response, err = browser.Do(logout)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status=%d", response.StatusCode)
	}
	response, err = browser.Get(origin + "/v1/dashboard/portfolio-summary")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked session status=%d", response.StatusCode)
	}
	qualifyInteractiveBrowser(t, ctx, adminDB, organizationID, origin)
	select {
	case err := <-serveErrors:
		if err != nil && err != http.ErrServerClosed {
			t.Fatal(err)
		}
	default:
	}
}

func TestPostgresLocalPQCScanWebLifecycle(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	adminDB := openWebDB(t, ctx, adminDSN)
	defer adminDB.Close()
	if err := postgres.ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openWebDB(t, ctx, appDSN)
	store, err := postgres.New(appDB)
	if err != nil {
		t.Fatal(err)
	}
	organizationID := fmt.Sprintf("local-webapp-%d", time.Now().UnixNano())
	accountID := fmt.Sprintf("admin-%d", time.Now().UnixNano())
	defer cleanupWebOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "Local Web Composition"}); err != nil {
		t.Fatal(err)
	}
	activation, activationDigest, err := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := localpassword.New(webaccess.ModeEvaluation, store)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := provider.Provision(ctx, localpassword.ProvisionRequest{SchemaVersion: localpassword.SchemaVersion, OrganizationID: organizationID,
		AccountID: accountID, Username: "admin.one", ApplicationSubject: "admin-one", Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator},
		ActivationDigest: activationDigest, RequestedAt: now, ActivationExpiresAt: now.Add(localpassword.ActivationTTL)}); err != nil {
		t.Fatal(err)
	}
	operatorActivation, operatorActivationDigest, err := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Provision(ctx, localpassword.ProvisionRequest{SchemaVersion: localpassword.SchemaVersion, OrganizationID: organizationID,
		AccountID: accountID + "-platform", Username: "platform.operator", ApplicationSubject: "platform-operator",
		Roles: []webaccess.Role{webaccess.RolePlatformOperator}, ActivationDigest: operatorActivationDigest,
		RequestedAt: now, ActivationExpiresAt: now.Add(localpassword.ActivationTTL)}); err != nil {
		t.Fatal(err)
	}
	if err := appDB.Close(); err != nil {
		t.Fatal(err)
	}

	controlToken := strings.Repeat("l", 48)
	platformToken := strings.Repeat("q", 48)
	controlDB := openWebDB(t, ctx, appDSN)
	defer controlDB.Close()
	controlStore, _ := postgres.New(controlDB)
	authenticator, _ := controlplane.NewStaticAuthenticator([]controlplane.StaticCredential{
		{Token: controlToken, Principal: controlplane.Principal{OrganizationID: organizationID, Subject: "admin-one", Type: controlplane.PrincipalUser, Roles: []string{controlplane.RoleOrganizationAdmin}}},
		{Token: platformToken, Principal: controlplane.Principal{Subject: "platform-web-001", Type: controlplane.PrincipalPlatformHealthReader, Roles: []string{controlplane.RolePlatformHealthReader}}},
	})
	control, err := controlplane.NewServer(controlplane.Config{Authenticator: authenticator, Store: controlStore,
		Compatibility: execution.CompatibilityPolicy{ResultSchemaVersions: []string{execution.ResultSchemaVersion}, ReportSchemaVersions: []string{engine.ReportSchemaVersion}, RunnerVersions: []string{app.Version}, MaxClockSkew: 30 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	controlServer := httptest.NewServer(control)
	defer controlServer.Close()

	webTLS := issueWebTLS(t)
	staticRoot := webStaticFixture(t)
	bearer, _ := webaccessSensitive(controlToken)
	platformBearer, _ := webaccessSensitive(platformToken)
	secrets := runtimeSecrets{PostgresDSN: appDSN, ControlPlaneToken: bearer, PlatformControlPlaneToken: platformBearer}
	newConfig := func(address string) fileConfig {
		return fileConfig{SchemaVersion: webConfigSchemaVersion, Mode: "evaluation", IdentityProfile: localIdentityProfile,
			ListenAddress: address, PublicOrigin: "https://" + address,
			Static:        staticFileConfig{Directory: staticRoot, MaximumFiles: 32, MaximumFileBytes: 1 << 20, MaximumTotalBytes: 2 << 20},
			TLS:           serverTLSFileConfig{CertificateFile: webTLS.certificate, PrivateKeyFile: webTLS.privateKey},
			ControlPlane:  controlPlaneFileConfig{BaseURL: controlServer.URL, OrganizationID: organizationID, AllowPlaintextLoopback: true, RequestTimeoutSeconds: 5, MaximumBodyBytes: 2 << 20},
			LocalIdentity: localIdentityFileConfig{OrganizationID: organizationID, FormTTLSeconds: 300, MaximumPendingForms: 32, MaximumConcurrent: 2},
			Session:       sessionFileConfig{IdleTTLSeconds: 1800, AbsoluteTTLSeconds: 28800}}
	}
	start := func() (string, *http.Server, *runtimeComposition) {
		listener, listenErr := net.Listen("tcp4", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		address := listener.Addr().String()
		runtime, runtimeErr := buildRuntime(ctx, newConfig(address), secrets)
		if runtimeErr != nil {
			listener.Close()
			t.Fatal(runtimeErr)
		}
		server := &http.Server{Handler: runtime.handler, TLSConfig: runtime.tlsConfig}
		go func() { _ = server.Serve(tlsListener(listener, runtime.tlsConfig)) }()
		return "https://" + address, server, runtime
	}

	browserTLS, err := transporttls.LoadRootClient(webTLS.ca, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	browserTransport, _ := transporttls.NewRootHTTPTransport(browserTLS)
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Transport: browserTransport, Timeout: 10 * time.Second, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	origin, server, runtime := start()
	operatorJar, _ := cookiejar.New(nil)
	operatorBrowser := &http.Client{Transport: browserTransport, Timeout: 10 * time.Second, Jar: operatorJar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := operatorBrowser.Get(origin + webbff.LocalActivationPath + "?return_route=" + webbff.AdministrationReturnRoute)
	if err != nil {
		t.Fatal(err)
	}
	operatorBody, _ := io.ReadAll(response.Body)
	response.Body.Close()
	operatorMatch := localWebFormToken.FindSubmatch(operatorBody)
	if response.StatusCode != http.StatusOK || len(operatorMatch) != 2 || strings.Contains(string(operatorBody), operatorActivation.Reveal()) {
		t.Fatalf("platform activation form status=%d body=%s", response.StatusCode, operatorBody)
	}
	operatorPassword := "local platform operator password 2026"
	operatorValues := url.Values{"activation_token": {operatorActivation.Reveal()}, "form_token": {string(operatorMatch[1])},
		"username": {"platform.operator"}, "password": {operatorPassword}}
	operatorRequest, _ := http.NewRequest(http.MethodPost, origin+webbff.LocalActivationPath, strings.NewReader(operatorValues.Encode()))
	operatorRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	operatorRequest.Header.Set("Origin", origin)
	operatorRequest.Header.Set("Sec-Fetch-Site", "same-origin")
	response, err = operatorBrowser.Do(operatorRequest)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != webbff.AdministrationPath {
		t.Fatalf("platform activation status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}
	response, err = operatorBrowser.Get(origin + webbff.AdministrationPath)
	if err != nil {
		t.Fatal(err)
	}
	operatorBody, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(operatorBody), "Platform operations") ||
		!strings.Contains(string(operatorBody), "Platform operator") || !strings.Contains(string(operatorBody), "Workers") ||
		!strings.Contains(string(operatorBody), "Collectors") || strings.Contains(string(operatorBody), organizationID) ||
		strings.Contains(string(operatorBody), "Organization administrators") {
		t.Fatalf("platform administration status=%d body=%s", response.StatusCode, operatorBody)
	}
	response, err = operatorBrowser.Get(origin + "/v1/dashboard/portfolio-summary")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("platform operator received customer portfolio status=%d", response.StatusCode)
	}
	response, err = operatorBrowser.Get(origin + webbff.LocalAdministratorsPath)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("platform operator reached organization administrator management status=%d", response.StatusCode)
	}

	response, err = browser.Get(origin + webbff.LocalActivationPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	match := localWebFormToken.FindSubmatch(body)
	if response.StatusCode != http.StatusOK || len(match) != 2 || strings.Contains(string(body), activation.Reveal()) {
		t.Fatalf("activation form status=%d body=%s", response.StatusCode, body)
	}
	values := url.Values{"activation_token": {activation.Reveal()}, "form_token": {string(match[1])}, "username": {"admin.one"}, "password": {"correct horse battery staple"}}
	request, _ := http.NewRequest(http.MethodPost, origin+webbff.LocalActivationPath, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", origin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	response, err = browser.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/" {
		t.Fatalf("activation status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}
	response, err = browser.Get(origin + webbff.SessionPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"subject":"admin-one"`) || strings.Contains(string(body), activation.Reveal()) {
		t.Fatalf("session status=%d body=%s", response.StatusCode, body)
	}
	webURL, _ := url.Parse(origin)
	csrf := ""
	for _, cookie := range jar.Cookies(webURL) {
		if cookie.Name == "__Host-pqcscan-csrf" {
			csrf = cookie.Value
		}
	}
	logout, _ := http.NewRequest(http.MethodPost, origin+webbff.LogoutPath, nil)
	logout.Header.Set("Origin", origin)
	logout.Header.Set("Sec-Fetch-Site", "same-origin")
	logout.Header.Set("X-PQCScan-CSRF", csrf)
	response, err = browser.Do(logout)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status=%d", response.StatusCode)
	}
	response, err = browser.Get(origin + webbff.LoginPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	match = localWebFormToken.FindSubmatch(body)
	if response.StatusCode != http.StatusOK || len(match) != 2 {
		t.Fatalf("login form status=%d body=%s", response.StatusCode, body)
	}
	values = url.Values{"form_token": {string(match[1])}, "username": {"admin.one"}, "password": {"correct horse battery staple"}}
	request, _ = http.NewRequest(http.MethodPost, origin+webbff.LoginPath, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", origin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	response, err = browser.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("password login status=%d", response.StatusCode)
	}
	oldSession := namedResponseCookie(t, response.Cookies(), "__Host-pqcscan-session")
	response, err = browser.Get(origin + webbff.LocalPasswordPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	match = localWebFormToken.FindSubmatch(body)
	if response.StatusCode != http.StatusOK || len(match) != 2 || !strings.Contains(string(body), `name="current_password"`) ||
		strings.Contains(string(body), organizationID) {
		t.Fatalf("password-change form status=%d", response.StatusCode)
	}
	changedPassword := "changed horse battery staple 2026"
	values = url.Values{"confirm_password": {changedPassword}, "current_password": {"correct horse battery staple"},
		"form_token": {string(match[1])}, "new_password": {changedPassword}}
	request, _ = http.NewRequest(http.MethodPost, origin+webbff.LocalPasswordPath, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", origin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	response, err = browser.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || namedResponseCookie(t, response.Cookies(), "__Host-pqcscan-session").Value == oldSession.Value {
		t.Fatalf("password-change status=%d", response.StatusCode)
	}
	oldSessionRequest, _ := http.NewRequest(http.MethodGet, origin+webbff.SessionPath, nil)
	oldSessionRequest.AddCookie(oldSession)
	oldSessionClient := &http.Client{Transport: browserTransport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	oldSessionResponse, err := oldSessionClient.Do(oldSessionRequest)
	if err != nil {
		t.Fatal(err)
	}
	oldSessionResponse.Body.Close()
	if oldSessionResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old password session status=%d", oldSessionResponse.StatusCode)
	}
	response, err = browser.Get(origin + webbff.SessionPath)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("rotated password session status=%d", response.StatusCode)
	}

	shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
	if err := server.Shutdown(shutdown); err != nil {
		stop()
		t.Fatal(err)
	}
	stop()
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	origin, server, runtime = start()
	defer func() {
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = server.Shutdown(shutdown)
		_ = runtime.Close()
	}()
	response, err = browser.Get(origin + webbff.SessionPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"authenticated":true`) {
		t.Fatalf("restart session status=%d body=%s", response.StatusCode, body)
	}
	recoveryDB := openWebDB(t, ctx, appDSN)
	defer recoveryDB.Close()
	recoveryStore, _ := postgres.New(recoveryDB)
	recoveryProvider, _ := localpassword.New(webaccess.ModeEvaluation, recoveryStore)
	status, err := recoveryProvider.AccountStatus(ctx, organizationID, accountID)
	if err != nil || status.State != localpassword.AccountActive || status.CredentialVersion != 2 || status.LifecycleVersion != 3 {
		t.Fatalf("pre-recovery status=%+v error=%v", status, err)
	}
	recovery, recoveryDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	recoveryRequestedAt := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := recoveryProvider.BeginRecovery(ctx, localpassword.RecoveryProvisionRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, AccountID: accountID, ExpectedLifecycleVersion: status.LifecycleVersion,
		RecoveryDigest: recoveryDigest, RequestedAt: recoveryRequestedAt,
		RecoveryExpiresAt: recoveryRequestedAt.Add(localpassword.ActivationTTL)}); err != nil {
		t.Fatal(err)
	}
	preRecoverySession := namedJarCookie(t, jar, origin, "__Host-pqcscan-session")
	oldRecoveryRequest, _ := http.NewRequest(http.MethodGet, origin+webbff.SessionPath, nil)
	oldRecoveryRequest.AddCookie(preRecoverySession)
	oldRecoveryResponse, err := oldSessionClient.Do(oldRecoveryRequest)
	if err != nil {
		t.Fatal(err)
	}
	oldRecoveryResponse.Body.Close()
	if oldRecoveryResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("pre-recovery session status=%d", oldRecoveryResponse.StatusCode)
	}
	response, err = browser.Get(origin + webbff.LocalRecoveryPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	match = localWebFormToken.FindSubmatch(body)
	if response.StatusCode != http.StatusOK || len(match) != 2 || strings.Contains(string(body), recovery.Reveal()) {
		t.Fatalf("recovery form status=%d", response.StatusCode)
	}
	recoveredPassword := "recovered horse battery staple 2026"
	values = url.Values{"confirm_password": {recoveredPassword}, "form_token": {string(match[1])}, "new_password": {recoveredPassword},
		"recovery_token": {recovery.Reveal()}, "username": {"admin.one"}}
	request, _ = http.NewRequest(http.MethodPost, origin+webbff.LocalRecoveryPath, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", origin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	response, err = browser.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("recovery status=%d", response.StatusCode)
	}
	replay, _ := http.NewRequest(http.MethodPost, origin+webbff.LocalRecoveryPath, strings.NewReader(values.Encode()))
	replay.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replay.Header.Set("Origin", origin)
	replay.Header.Set("Sec-Fetch-Site", "same-origin")
	replayResponse, err := browser.Do(replay)
	if err != nil {
		t.Fatal(err)
	}
	replayResponse.Body.Close()
	if replayResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("recovery replay status=%d", replayResponse.StatusCode)
	}
	status, err = recoveryProvider.AccountStatus(ctx, organizationID, accountID)
	if err != nil || status.State != localpassword.AccountActive || status.CredentialVersion != 3 || status.LifecycleVersion != 5 {
		t.Fatalf("recovered status=%+v error=%v", status, err)
	}
	response, err = browser.Get(origin + webbff.SessionPath)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("recovered session status=%d", response.StatusCode)
	}
	browserCanaries := qualifyLocalLifecycleBrowser(t, ctx, origin, recoveryProvider, organizationID, accountID, recoveredPassword)
	browserCanaries = append(browserCanaries, qualifyLocalAdministrationBrowser(t, ctx, origin, recoveryProvider, organizationID, browserRecoveredLocalPassword)...)
	canaries := []string{activation.Reveal(), operatorActivation.Reveal(), operatorPassword,
		"correct horse battery staple", changedPassword, recovery.Reveal(), recoveredPassword}
	canaries = append(canaries, browserCanaries...)
	for _, canary := range canaries {
		var persisted int
		err := adminDB.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM web_local_accounts value WHERE organization_id=$1 AND position($2 in row_to_json(value)::text)>0) +
			(SELECT count(*) FROM web_local_principals value WHERE organization_id=$1 AND position($2 in row_to_json(value)::text)>0) +
			(SELECT count(*) FROM web_local_login_sources value WHERE organization_id=$1 AND position($2 in row_to_json(value)::text)>0) +
			(SELECT count(*) FROM web_sessions value WHERE organization_id=$1 AND position($2 in row_to_json(value)::text)>0) +
			(SELECT count(*) FROM audit_events value WHERE organization_id=$1 AND position($2 in row_to_json(value)::text)>0)`, organizationID, canary).Scan(&persisted)
		if err != nil || persisted != 0 {
			t.Fatal("local browser secret canary persisted")
		}
	}
}

// Helpers below are test-only and never become product identity or custody adapters.
type syntheticOIDC struct {
	server *httptest.Server
	caFile string
}

func newSyntheticOIDC(t *testing.T) syntheticOIDC {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "test-key"))
	type grant struct{ nonce, challenge string }
	grants := map[string]grant{}
	var mutex sync.Mutex
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(writer).Encode(map[string]any{"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/jwks", "code_challenge_methods_supported": []string{"S256"}, "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/jwks":
			_ = json.NewEncoder(writer).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test-key", Algorithm: "RS256", Use: "sig"}}})
		case "/authorize":
			query := request.URL.Query()
			if query.Get("client_id") != "pqcscan-local" || query.Get("code_challenge_method") != "S256" || query.Get("state") == "" || query.Get("nonce") == "" || query.Get("code_challenge") == "" {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			code := "code-" + query.Get("state")[:16]
			mutex.Lock()
			grants[code] = grant{nonce: query.Get("nonce"), challenge: query.Get("code_challenge")}
			mutex.Unlock()
			redirect, _ := url.Parse(query.Get("redirect_uri"))
			values := redirect.Query()
			values.Set("code", code)
			values.Set("state", query.Get("state"))
			redirect.RawQuery = values.Encode()
			http.Redirect(writer, request, redirect.String(), http.StatusSeeOther)
		case "/token":
			clientID, clientSecret, ok := request.BasicAuth()
			if !ok || clientID != "pqcscan-local" || clientSecret != "client-secret-evaluation" || request.ParseForm() != nil {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			code := request.Form.Get("code")
			mutex.Lock()
			value, exists := grants[code]
			delete(grants, code)
			mutex.Unlock()
			digest := sha256.Sum256([]byte(request.Form.Get("code_verifier")))
			if !exists || request.Form.Get("grant_type") != "authorization_code" || base64.RawURLEncoding.EncodeToString(digest[:]) != value.challenge {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			now := time.Now().UTC()
			claims, _ := json.Marshal(map[string]any{"iss": server.URL, "sub": "provider-user-001", "aud": "pqcscan-local", "exp": now.Add(time.Hour).Unix(), "iat": now.Unix(), "nonce": value.nonce, "sid": "synthetic-session"})
			signed, _ := signer.Sign(claims)
			compact, _ := signed.CompactSerialize()
			_ = json.NewEncoder(writer).Encode(map[string]any{"access_token": "synthetic-access-token", "refresh_token": "synthetic-refresh-token", "token_type": "Bearer", "expires_in": 3600, "id_token": compact})
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	caFile := filepath.Join(t.TempDir(), "idp-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return syntheticOIDC{server: server, caFile: caFile}
}

func (provider syntheticOIDC) Close() { provider.server.Close() }

type webTLSFixture struct{ ca, certificate, privateKey string }

func issueWebTLS(t *testing.T) webTLSFixture {
	t.Helper()
	now := time.Now().UTC()
	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "PQCScan Web Test CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	serverKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	serverTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "pqcscan-web"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	serverDER, _ := x509.CreateCertificate(rand.Reader, serverTemplate, ca, &serverKey.PublicKey, caKey)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(serverKey)
	directory := t.TempDir()
	write := func(name string, body []byte, mode os.FileMode) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, body, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return webTLSFixture{ca: write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600),
		certificate: write("web.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}), 0o600),
		privateKey:  write("web-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)}
}

func webStaticFixture(t *testing.T) string {
	t.Helper()
	directory, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.Mkdir(filepath.Join(directory, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "index.html"), []byte("<!doctype html><title>PQCScan</title><main>pqcscan-live-index</main>"), 0o600); err != nil {
		t.Fatal(err)
	}
	return directory
}

func registerWebEvidence(t *testing.T, ctx context.Context, store *postgres.Store, organizationID, assetID string) {
	t.Helper()
	payload := json.RawMessage(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"rsa","properties":{"key_bits":1024}}]}]}`)
	digest, _ := contentdigest.Compute(payload, contentdigest.DefaultAlgorithm)
	gateway, _ := evidence.NewDefault()
	batch, err := gateway.Normalize(ctx, evidence.Envelope{SchemaVersion: evidence.SchemaVersion, ImportID: "web-import", AssetID: assetID, Format: evidence.FormatSARIF,
		Source: evidence.Source{Name: "Synthetic Scanner", Version: "1.0.0", IntegrationID: "web-integration"}, Target: evidence.Target{Kind: "repository", Identifier: "example/payments"}, CollectedAt: time.Now().UTC(), PayloadDigest: digest, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterEvidenceImport(ctx, organizationID, "admin-001", batch); err != nil {
		t.Fatal(err)
	}
}

func webaccessSensitive(value string) (webaccess.SensitiveValue, error) {
	return webaccess.NewSensitiveValue(value)
}

func tlsListener(listener net.Listener, config *tls.Config) net.Listener {
	return tls.NewListener(listener, config)
}

func openWebDB(t *testing.T, ctx context.Context, dsn string) *sql.DB {
	t.Helper()
	database, err := sql.Open("pgx", dsn)
	if err != nil || database.PingContext(ctx) != nil {
		t.Fatal("open web integration database")
	}
	return database
}

func cleanupWebOrganization(t *testing.T, database *sql.DB, organizationID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, statement := range []string{"DELETE FROM platform_component_heartbeats WHERE organization_id=$1", "DELETE FROM web_sessions WHERE organization_id=$1", "DELETE FROM web_local_administrator_mutations WHERE organization_id=$1", "DELETE FROM web_local_principals WHERE organization_id=$1", "DELETE FROM web_local_login_sources WHERE organization_id=$1", "DELETE FROM web_local_accounts WHERE organization_id=$1", "DELETE FROM evidence_imports WHERE organization_id=$1", "DELETE FROM assets WHERE organization_id=$1", "DELETE FROM audit_events WHERE organization_id=$1", "DELETE FROM organizations WHERE id=$1"} {
		_, _ = database.ExecContext(ctx, statement, organizationID)
	}
}

func qualifyInteractiveBrowser(t *testing.T, ctx context.Context, database *sql.DB, organizationID, origin string) {
	t.Helper()
	binary := strings.TrimSpace(os.Getenv("PQC_WEB_BROWSER_BINARY"))
	if binary == "" {
		return
	}
	if !filepath.IsAbs(binary) || filepath.Clean(binary) != binary {
		t.Fatal("PQC_WEB_BROWSER_BINARY must be one clean absolute path")
	}
	browserContext, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	screenshot := filepath.Join(t.TempDir(), "authenticated-dashboard.png")
	command := exec.CommandContext(browserContext, binary, "--headless=new", "--disable-gpu", "--ignore-certificate-errors", "--hide-scrollbars",
		"--disable-background-networking", "--no-first-run", "--no-default-browser-check", "--user-data-dir="+t.TempDir(),
		"--window-size=1440,1200", "--virtual-time-budget=8000", "--screenshot="+screenshot, origin+webbff.LoginPath)
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		t.Fatal("start local browser qualification")
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	qualified := false
	for !qualified {
		select {
		case <-browserContext.Done():
			_ = command.Process.Kill()
			<-done
			t.Fatal("local browser qualification deadline exceeded")
		case <-done:
			qualified = browserQualificationComplete(ctx, database, organizationID, screenshot)
			if !qualified {
				t.Fatal("local browser qualification exited before completion")
			}
		case <-ticker.C:
			qualified = browserQualificationComplete(ctx, database, organizationID, screenshot)
		}
	}
	if command.ProcessState == nil {
		_ = command.Process.Kill()
		<-done
	}
}

func qualifyLocalLoginBrowser(t *testing.T, ctx context.Context, origin, password string) {
	t.Helper()
	binary := strings.TrimSpace(os.Getenv("PQC_WEB_BROWSER_BINARY"))
	if binary == "" {
		return
	}
	if !filepath.IsAbs(binary) || filepath.Clean(binary) != binary {
		t.Fatal("PQC_WEB_BROWSER_BINARY must be one clean absolute path")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("local browser qualification requires Node.js")
	}
	passwordFile := filepath.Join(t.TempDir(), "local-password.fixture")
	if err := os.WriteFile(passwordFile, []byte(password), 0o600); err != nil {
		t.Fatal("write local browser password fixture")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "web", "tooling", "qualify-local-login.mjs"))
	if err != nil || filepath.Clean(script) != script {
		t.Fatal("resolve local browser qualification script")
	}
	browserContext, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	command := exec.CommandContext(browserContext, node, script)
	command.Env = []string{"HOME=" + os.Getenv("HOME"), "PATH=" + os.Getenv("PATH"), "TMPDIR=" + os.TempDir(), "LANG=C",
		"PQC_LOCAL_AUTH_ORIGIN=" + origin, "PQC_LOCAL_AUTH_PASSWORD_FILE=" + passwordFile, "PQC_LOCAL_AUTH_BROWSER_BINARY=" + binary}
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		t.Fatalf("local browser login qualification failed: %s", output.String())
	}
	var result struct {
		HTTPStatus int `json:"httpStatus"`
		Metadata   struct {
			Origin            string   `json:"origin"`
			SecFetchSite      string   `json:"secFetchSite"`
			ContentType       string   `json:"contentType"`
			FormCookiePresent bool     `json:"formCookiePresent"`
			Fields            []string `json:"fields"`
		} `json:"metadata"`
	}
	if json.Unmarshal(output.Bytes(), &result) != nil || result.HTTPStatus != http.StatusSeeOther || result.Metadata.Origin != origin ||
		result.Metadata.SecFetchSite != "same-origin" || result.Metadata.ContentType != "application/x-www-form-urlencoded" ||
		!result.Metadata.FormCookiePresent || strings.Join(result.Metadata.Fields, ",") != "form_token,password,username" {
		t.Fatalf("local browser login metadata is invalid: %s", output.String())
	}
}

func qualifyLocalLifecycleBrowser(t *testing.T, ctx context.Context, origin string, provider *localpassword.Provider,
	organizationID, accountID, currentPassword string) []string {
	t.Helper()
	binary := strings.TrimSpace(os.Getenv("PQC_WEB_BROWSER_BINARY"))
	if binary == "" {
		return nil
	}
	if !filepath.IsAbs(binary) || filepath.Clean(binary) != binary {
		t.Fatal("PQC_WEB_BROWSER_BINARY must be one clean absolute path")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("local browser qualification requires Node.js")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "web", "tooling", "qualify-local-lifecycle.mjs"))
	if err != nil || filepath.Clean(script) != script {
		t.Fatal("resolve local lifecycle browser qualification script")
	}
	directory := t.TempDir()
	writePrivate := func(name, value string) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	type browserResult struct {
		Mode          string `json:"mode"`
		SessionStatus int    `json:"sessionStatus"`
		Results       []struct {
			HTTPStatus int `json:"httpStatus"`
			Metadata   struct {
				Origin               string   `json:"origin"`
				SecFetchSite         string   `json:"secFetchSite"`
				ContentType          string   `json:"contentType"`
				FormCookiePresent    bool     `json:"formCookiePresent"`
				SessionCookiePresent bool     `json:"sessionCookiePresent"`
				CSRFCookiePresent    bool     `json:"csrfCookiePresent"`
				Fields               []string `json:"fields"`
			} `json:"metadata"`
		} `json:"results"`
	}
	runBrowser := func(mode, currentFile, nextFile, recoveryFile string, expectedFields [][]string) {
		browserContext, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		command := exec.CommandContext(browserContext, node, script)
		command.Env = []string{"HOME=" + os.Getenv("HOME"), "PATH=" + os.Getenv("PATH"), "TMPDIR=" + os.TempDir(), "LANG=C",
			"PQC_LOCAL_AUTH_ORIGIN=" + origin, "PQC_LOCAL_AUTH_MODE=" + mode, "PQC_LOCAL_AUTH_USERNAME=admin.one",
			"PQC_LOCAL_AUTH_CURRENT_PASSWORD_FILE=" + currentFile, "PQC_LOCAL_AUTH_NEW_PASSWORD_FILE=" + nextFile,
			"PQC_LOCAL_AUTH_RECOVERY_FILE=" + recoveryFile, "PQC_LOCAL_AUTH_BROWSER_BINARY=" + binary}
		var output bytes.Buffer
		command.Stdout = &output
		command.Stderr = io.Discard
		if err := command.Run(); err != nil {
			t.Fatalf("local lifecycle browser qualification failed: %s", output.String())
		}
		var result browserResult
		if json.Unmarshal(output.Bytes(), &result) != nil || result.Mode != mode || result.SessionStatus != http.StatusOK || len(result.Results) != len(expectedFields) {
			t.Fatalf("local lifecycle browser result is invalid: %s", output.String())
		}
		for index, entry := range result.Results {
			if entry.HTTPStatus != http.StatusSeeOther || entry.Metadata.Origin != origin || entry.Metadata.SecFetchSite != "same-origin" ||
				entry.Metadata.ContentType != "application/x-www-form-urlencoded" || !entry.Metadata.FormCookiePresent ||
				strings.Join(entry.Metadata.Fields, ",") != strings.Join(expectedFields[index], ",") {
				t.Fatalf("local lifecycle browser metadata is invalid: %s", output.String())
			}
		}
		if mode == "password-change" && (!result.Results[1].Metadata.SessionCookiePresent || !result.Results[1].Metadata.CSRFCookiePresent) {
			t.Fatalf("password-change browser request lacks authenticated cookies: %s", output.String())
		}
		if mode == "recovery" && (result.Results[0].Metadata.SessionCookiePresent || result.Results[0].Metadata.CSRFCookiePresent) {
			t.Fatalf("recovery browser request unexpectedly carried session authority: %s", output.String())
		}
	}
	browserChangedPassword := "browser changed local password 2026"
	currentFile := writePrivate("current-password.fixture", currentPassword)
	changedFile := writePrivate("changed-password.fixture", browserChangedPassword)
	runBrowser("password-change", currentFile, changedFile, "", [][]string{
		{"form_token", "password", "username"},
		{"confirm_password", "current_password", "form_token", "new_password"},
	})
	status, err := provider.AccountStatus(ctx, organizationID, accountID)
	if err != nil || status.State != localpassword.AccountActive {
		t.Fatalf("browser password-change status=%+v error=%v", status, err)
	}
	secondRecovery, secondRecoveryDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	now := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := provider.BeginRecovery(ctx, localpassword.RecoveryProvisionRequest{SchemaVersion: localpassword.SchemaVersion,
		OrganizationID: organizationID, AccountID: accountID, ExpectedLifecycleVersion: status.LifecycleVersion,
		RecoveryDigest: secondRecoveryDigest, RequestedAt: now, RecoveryExpiresAt: now.Add(localpassword.ActivationTTL)}); err != nil {
		t.Fatal(err)
	}
	browserRecoveredPassword := browserRecoveredLocalPassword
	recoveryFile := writePrivate("recovery.fixture", secondRecovery.Reveal())
	recoveredFile := writePrivate("recovered-password.fixture", browserRecoveredPassword)
	runBrowser("recovery", "", recoveredFile, recoveryFile, [][]string{
		{"confirm_password", "form_token", "new_password", "recovery_token", "username"},
	})
	status, err = provider.AccountStatus(ctx, organizationID, accountID)
	if err != nil || status.State != localpassword.AccountActive {
		t.Fatalf("browser recovery status=%+v error=%v", status, err)
	}
	return []string{browserChangedPassword, secondRecovery.Reveal(), browserRecoveredPassword}
}

func qualifyLocalAdministrationBrowser(t *testing.T, ctx context.Context, origin string, provider *localpassword.Provider,
	organizationID, actorPassword string) []string {
	t.Helper()
	binary := strings.TrimSpace(os.Getenv("PQC_WEB_BROWSER_BINARY"))
	if binary == "" {
		return nil
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	script, _ := filepath.Abs(filepath.Join("..", "..", "web", "tooling", "qualify-local-administration.mjs"))
	directory := t.TempDir()
	actorFile := filepath.Join(directory, "actor-password.fixture")
	peerFile := filepath.Join(directory, "peer-password.fixture")
	activationFile := filepath.Join(directory, "activation.capture")
	peerPassword := "browser peer administrator password 2026"
	if os.WriteFile(actorFile, []byte(actorPassword), 0o600) != nil || os.WriteFile(peerFile, []byte(peerPassword), 0o600) != nil {
		t.Fatal("write local administration browser fixtures")
	}
	browserContext, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	command := exec.CommandContext(browserContext, node, script)
	command.Env = []string{"HOME=" + os.Getenv("HOME"), "PATH=" + os.Getenv("PATH"), "TMPDIR=" + os.TempDir(), "LANG=C",
		"PQC_LOCAL_ADMIN_ORIGIN=" + origin, "PQC_LOCAL_ADMIN_ACTOR_PASSWORD_FILE=" + actorFile,
		"PQC_LOCAL_ADMIN_PEER_PASSWORD_FILE=" + peerFile, "PQC_LOCAL_ADMIN_ACTIVATION_CAPTURE_FILE=" + activationFile,
		"PQC_LOCAL_ADMIN_BROWSER_BINARY=" + binary}
	var output bytes.Buffer
	var stderr bytes.Buffer
	command.Stdout = &output
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("local administration browser qualification failed: %s %s", output.String(), stderr.String())
	}
	var result struct {
		RemovedVisible bool `json:"removedVisible"`
		Events         []struct {
			Status               int      `json:"status"`
			Pathname             string   `json:"pathname"`
			Origin               string   `json:"origin"`
			SecFetchSite         string   `json:"secFetchSite"`
			FormCookiePresent    bool     `json:"formCookiePresent"`
			SessionCookiePresent bool     `json:"sessionCookiePresent"`
			CSRFCookiePresent    bool     `json:"csrfCookiePresent"`
			Fields               []string `json:"fields"`
		} `json:"events"`
	}
	expectedPaths := []string{"/auth/login", "/admin/local/administrators/add", "/auth/local/activate",
		"/admin/local/administrators/disable", "/admin/local/administrators/remove"}
	expectedFields := [][]string{{"form_token", "password", "username"}, {"account_id", "current_password", "form_token", "subject", "username"},
		{"activation_token", "form_token", "password", "username"}, {"confirmation", "current_password", "form_token"},
		{"confirmation", "current_password", "form_token"}}
	if json.Unmarshal(output.Bytes(), &result) != nil || !result.RemovedVisible || len(result.Events) != len(expectedPaths) {
		t.Fatalf("local administration browser result is invalid: %s", output.String())
	}
	for index, event := range result.Events {
		if event.Pathname != expectedPaths[index] || event.Origin != origin || event.SecFetchSite != "same-origin" ||
			!event.FormCookiePresent || strings.Join(event.Fields, ",") != strings.Join(expectedFields[index], ",") {
			t.Fatalf("local administration browser metadata is invalid: %s", output.String())
		}
		authenticatedMutation := index == 1 || index == 3 || index == 4
		if authenticatedMutation != (event.SessionCookiePresent && event.CSRFCookiePresent) {
			t.Fatalf("local administration cookie authority is invalid: %s", output.String())
		}
	}
	status, err := provider.AccountStatus(ctx, organizationID, "browser-admin-002")
	if err != nil || status.State != localpassword.AccountRemoved {
		t.Fatalf("browser-managed administrator status=%+v error=%v", status, err)
	}
	activationBody, err := os.ReadFile(activationFile)
	if err != nil || len(activationBody) != 43 {
		t.Fatal("read browser activation capture")
	}
	activation := string(activationBody)
	for index := range activationBody {
		activationBody[index] = 0
	}
	return []string{peerPassword, activation}
}

func namedResponseCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	var found *http.Cookie
	for _, cookie := range cookies {
		if cookie.Name != name {
			continue
		}
		if found != nil || cookie.Value == "" {
			t.Fatalf("response cookie %s is missing, empty, or duplicated", name)
		}
		copyCookie := *cookie
		found = &copyCookie
	}
	if found == nil {
		t.Fatalf("response cookie %s is missing", name)
	}
	return found
}

func namedJarCookie(t *testing.T, jar http.CookieJar, origin, name string) *http.Cookie {
	t.Helper()
	parsed, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	return namedResponseCookie(t, jar.Cookies(parsed), name)
}

func browserQualificationComplete(ctx context.Context, database *sql.DB, organizationID, screenshot string) bool {
	info, err := os.Stat(screenshot)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 20<<10 || info.Size() > 4<<20 {
		return false
	}
	var active int
	return database.QueryRowContext(ctx, `SELECT count(*) FROM web_sessions WHERE organization_id=$1 AND state='ACTIVE'`, organizationID).Scan(&active) == nil && active == 1
}
