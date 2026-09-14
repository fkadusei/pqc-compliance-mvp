//go:build postgres_integration

package webdirectruntime

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/materialcustody/vaulttransitkv"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
	"github.com/example/pqcscan/internal/webcustody"
)

type transitEntry struct {
	plaintext string
	aad       string
}

type vaultDouble struct {
	unavailable atomic.Bool
	mu          sync.Mutex
	counter     uint64
	transit     map[string]transitEntry
	records     map[string]json.RawMessage
	kvBodies    [][]byte
}

func newVaultDouble() *vaultDouble {
	return &vaultDouble{transit: map[string]transitEntry{}, records: map[string]json.RawMessage{}}
}

func (vault *vaultDouble) RoundTrip(request *http.Request) (*http.Response, error) {
	if vault.unavailable.Load() {
		return nil, errors.New("RAW-VAULT-OUTAGE-CANARY")
	}
	if request.URL.Scheme != "https" || request.URL.Host != "vault.example" || request.URL.RawQuery != "" {
		return nil, errors.New("invalid Vault authority")
	}
	switch request.URL.Path {
	case "/v1/auth/pqcscan-cert/login":
		return vaultJSON(http.StatusOK, `{"auth":{"client_token":"vault-direct-runtime-memory-token","lease_duration":300,"policies":["default","pqcscan-web-custody"],"token_policies":["pqcscan-web-custody","default"],"token_type":"service"}}`), nil
	case "/v1/transit/keys/pqcscan-web-material":
		return vaultJSON(http.StatusOK, `{"data":{"type":"aes256-gcm96","derived":false,"exportable":false,"allow_plaintext_backup":false,"deletion_allowed":false,"supports_encryption":true,"supports_decryption":true}}`), nil
	case "/v1/secret/config":
		return vaultJSON(http.StatusOK, `{"data":{"max_versions":1,"cas_required":true}}`), nil
	case "/v1/transit/encrypt/pqcscan-web-material":
		return vault.encrypt(request)
	case "/v1/transit/decrypt/pqcscan-web-material":
		return vault.decrypt(request)
	}
	if strings.HasPrefix(request.URL.Path, "/v1/secret/data/pqcscan/web/") {
		return vault.data(request)
	}
	if strings.HasPrefix(request.URL.Path, "/v1/secret/metadata/pqcscan/web/") {
		return vault.metadata(request)
	}
	return nil, errors.New("unexpected Vault path")
}

func (vault *vaultDouble) encrypt(request *http.Request) (*http.Response, error) {
	var input struct {
		Plaintext      string `json:"plaintext"`
		AssociatedData string `json:"associated_data"`
	}
	if decodeRequest(request, &input) != nil || input.Plaintext == "" || input.AssociatedData == "" {
		return vaultJSON(http.StatusBadRequest, `{"errors":["invalid"]}`), nil
	}
	vault.mu.Lock()
	defer vault.mu.Unlock()
	vault.counter++
	ciphertext := "vault:v1:" + base64.StdEncoding.EncodeToString([]byte("direct-runtime-"+strconv.FormatUint(vault.counter, 10)))
	vault.transit[ciphertext] = transitEntry{plaintext: input.Plaintext, aad: input.AssociatedData}
	return vaultJSON(http.StatusOK, `{"data":{"ciphertext":"`+ciphertext+`"}}`), nil
}

func (vault *vaultDouble) decrypt(request *http.Request) (*http.Response, error) {
	var input struct {
		Ciphertext     string `json:"ciphertext"`
		AssociatedData string `json:"associated_data"`
	}
	if decodeRequest(request, &input) != nil {
		return vaultJSON(http.StatusBadRequest, `{"errors":["invalid"]}`), nil
	}
	vault.mu.Lock()
	entry, exists := vault.transit[input.Ciphertext]
	vault.mu.Unlock()
	if !exists || entry.aad != input.AssociatedData {
		return vaultJSON(http.StatusBadRequest, `{"errors":["invalid"]}`), nil
	}
	return vaultJSON(http.StatusOK, `{"data":{"plaintext":"`+entry.plaintext+`"}}`), nil
}

func (vault *vaultDouble) data(request *http.Request) (*http.Response, error) {
	vault.mu.Lock()
	defer vault.mu.Unlock()
	switch request.Method {
	case http.MethodPost:
		body, _ := io.ReadAll(request.Body)
		vault.kvBodies = append(vault.kvBodies, append([]byte(nil), body...))
		var input struct {
			Data    json.RawMessage `json:"data"`
			Options struct {
				CAS int `json:"cas"`
			} `json:"options"`
		}
		if json.Unmarshal(body, &input) != nil || input.Options.CAS != 0 {
			return vaultJSON(http.StatusBadRequest, `{"errors":["invalid"]}`), nil
		}
		if _, exists := vault.records[request.URL.Path]; exists {
			return vaultJSON(http.StatusBadRequest, `{"errors":["conflict"]}`), nil
		}
		vault.records[request.URL.Path] = append(json.RawMessage(nil), input.Data...)
		return vaultJSON(http.StatusOK, `{"data":{"created_time":"2026-09-14T00:00:00Z","custom_metadata":null,"deletion_time":"","destroyed":false,"version":1}}`), nil
	case http.MethodGet:
		record, exists := vault.records[request.URL.Path]
		if !exists {
			return vaultJSON(http.StatusNotFound, `{"errors":[]}`), nil
		}
		return vaultJSON(http.StatusOK, `{"data":{"data":`+string(record)+`,"metadata":{"created_time":"2026-09-14T00:00:00Z","custom_metadata":null,"deletion_time":"","destroyed":false,"version":1}}}`), nil
	default:
		return vaultJSON(http.StatusMethodNotAllowed, `{}`), nil
	}
}

func (vault *vaultDouble) metadata(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodDelete {
		return vaultJSON(http.StatusMethodNotAllowed, `{}`), nil
	}
	dataPath := strings.Replace(request.URL.Path, "/metadata/", "/data/", 1)
	vault.mu.Lock()
	defer vault.mu.Unlock()
	if _, exists := vault.records[dataPath]; !exists {
		return vaultJSON(http.StatusNotFound, `{"errors":[]}`), nil
	}
	delete(vault.records, dataPath)
	return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func TestJoinedDirectRuntimePostgresTLSLoginCustodyAndOutage(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	adminDB := openRuntimeDB(t, ctx, adminDSN)
	defer adminDB.Close()
	if err := postgres.ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openRuntimeDB(t, ctx, appDSN)
	defer appDB.Close()
	organizationID := fmt.Sprintf("web-direct-%d", time.Now().UnixNano())
	defer func() { _, _ = adminDB.Exec(`DELETE FROM organizations WHERE id=$1`, organizationID) }()
	store, _ := postgres.New(appDB)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "Direct web runtime"}); err != nil {
		t.Fatal(err)
	}
	vault := newVaultDouble()
	material, err := vaulttransitkv.New(vaulttransitkv.Config{BaseURL: "https://vault.example",
		AuthMount: "pqcscan-cert", Role: "pqcscan-web", TransitMount: "transit", TransitKey: "pqcscan-web-material",
		KVMount: "secret", KVPathPrefix: "pqcscan/web", ExpectedTokenPolicies: []string{"default", "pqcscan-web-custody"},
		MaximumPreflightAge: 5 * time.Second, RequestTimeout: time.Second,
		MaximumResponseBytes: vaulttransitkv.DefaultMaximumResponseBytes, TokenRefreshBefore: 5 * time.Second}, vault,
		func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) })
	if err != nil {
		t.Fatal(err)
	}
	publicListener := runtimeListen(t)
	privateListener := runtimeListen(t)
	publicOrigin, privateOrigin := "https://"+publicListener.Addr().String(), "https://"+privateListener.Addr().String()
	publicTLS, publicRoots := serverTLSWithRoots(t, 4001)
	privateTLS, privateRoots := serverTLSWithRoots(t, 4002)
	publicProvider, privateProvider := productionProvider("user-oidc"), productionProvider("admin-oidc")
	publicReader := &dashboardFixture{descriptor: webaccess.AdapterDescriptor{Name: "production-dashboard", Class: webaccess.ClassProduction}}
	privateReader := &administrationFixture{descriptor: webaccess.AdapterDescriptor{Name: "production-administration", Class: webaccess.ClassProduction}, now: time.Now().UTC().Truncate(time.Microsecond)}
	providerBoundary, err := webbff.NewProductionProviderBoundary(webbff.ProductionProviderBoundaryConfig{
		PrivateOrigin: privateOrigin, OrganizationID: organizationID, RequestTimeout: 2 * time.Second},
		admissionFixture{}, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusNoContent) }), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	publicConfig := listenerConfig("public-direct", publicListener.Addr().String(), publicOrigin,
		identityprofile.DeploymentProductionUser, identityprofile.IdentityOIDC)
	privateConfig := listenerConfig("private-direct", privateListener.Addr().String(), privateOrigin,
		identityprofile.DeploymentProductionAdmin, identityprofile.IdentityOIDC)
	publicConfig.OrganizationID, privateConfig.OrganizationID = organizationID, organizationID
	publicBFF := bffConfig(publicOrigin, publicProvider.descriptor.Name, webaccess.AuthenticationPlaneUser, publicReader.descriptor.Name)
	privateBFF := bffConfig(privateOrigin, privateProvider.descriptor.Name, webaccess.AuthenticationPlaneAdministration, privateReader.descriptor.Name)
	publicBFF.IdentityOrganizationID, privateBFF.IdentityOrganizationID = organizationID, organizationID
	publicPrincipal := principal(false)
	publicPrincipal.OrganizationID = organizationID
	privatePrincipal := principal(true)
	privatePrincipal.OrganizationID = organizationID
	runtime, err := New(Config{OrganizationID: organizationID, Database: appDB, Material: material,
		PublicListener: publicConfig, PrivateListener: privateConfig, PublicTLS: publicTLS, PrivateTLS: privateTLS,
		PublicBFF: publicBFF, PrivateBFF: privateBFF,
		Public: PlaneDependencies{Provider: publicProvider, DashboardReader: publicReader,
			Governance: principalFixture{publicPrincipal}, SessionAuthority: principalFixture{publicPrincipal}},
		Private: PlaneDependencies{Provider: privateProvider, AdministrationReader: privateReader,
			Governance: principalFixture{privatePrincipal}, SessionAuthority: principalFixture{privatePrincipal}},
		PrivateProviders: providerBoundary, IntentCleanupTimeout: time.Second, TokenOperationTimeout: time.Second,
		ReconciliationTimeout: time.Second, MaximumIntentBatch: 10, MaximumSessionBatch: 10,
		Supervisor: SupervisorSettings{PollInterval: 100 * time.Millisecond, InitialErrorBackoff: 100 * time.Millisecond,
			MaximumErrorBackoff: 200 * time.Millisecond, ShutdownGrace: 100 * time.Millisecond,
			ShutdownAbortWait: 100 * time.Millisecond, Jitter: func(value time.Duration) time.Duration { return value },
			Observer: webcustody.ObserverFunc(func(webcustody.LifecycleEvent) {})},
		RuntimeShutdownTimeout: 2 * time.Second, DatabasePreflightTimeout: time.Second,
		Now: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }})
	if err != nil {
		t.Fatal(err)
	}
	if err := validateRuntimeDatabase(ctx, appDB); err != nil {
		t.Fatalf("restricted application database authority rejected: %v", err)
	}
	if err := validateRuntimeDatabase(ctx, adminDB); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("administrative database authority accepted: %v", err)
	}
	runContext, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- runtime.Serve(runContext, publicListener, privateListener) }()
	publicClient := runtimeClient(publicRoots)
	privateClient := runtimeClient(privateRoots)
	waitForRuntimeStatus(t, publicClient, publicOrigin+"/readyz", http.StatusNoContent)
	waitForRuntimeStatus(t, privateClient, privateOrigin+"/readyz", http.StatusNoContent)
	userSession := runtimeLogin(t, publicClient, publicOrigin,
		func() string { return runtimeDiagnostics(adminDB, organizationID, vault, publicProvider) })
	adminSession := runtimeLogin(t, privateClient, privateOrigin,
		func() string { return runtimeDiagnostics(adminDB, organizationID, vault, privateProvider) })
	assertRuntimeStatus(t, publicClient, requestWithCookie(t, publicOrigin+"/auth/session", userSession), http.StatusOK)
	assertRuntimeStatus(t, privateClient, requestWithCookie(t, privateOrigin+"/auth/session", adminSession), http.StatusOK)
	assertRuntimeStatus(t, publicClient, requestWithCookie(t, publicOrigin+"/auth/session", adminSession), http.StatusBadRequest)
	assertRuntimeStatus(t, privateClient, requestWithCookie(t, privateOrigin+"/auth/session", userSession), http.StatusBadRequest)
	assertRuntimeStatus(t, publicClient, requestWithCookie(t, publicOrigin+"/admin/api/identity-providers", userSession), http.StatusNotFound)
	assertRuntimeStatus(t, privateClient, requestWithCookie(t, privateOrigin+"/admin/api/identity-providers", adminSession), http.StatusNoContent)
	vault.assertNoKVMaterial(t, "access-token-direct-runtime-canary", "refresh-token-direct-runtime-canary")
	assertPostgresHasNoMaterial(t, adminDB, organizationID)
	vault.unavailable.Store(true)
	waitForRuntimeStatus(t, publicClient, publicOrigin+"/readyz", http.StatusServiceUnavailable)
	assertRuntimeStatus(t, publicClient, requestWithCookie(t, publicOrigin+"/auth/session", userSession), http.StatusUnauthorized)
	vault.unavailable.Store(false)
	waitForRuntimeStatus(t, publicClient, publicOrigin+"/readyz", http.StatusNoContent)
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if runtime.Status() != (RuntimeStatus{}) || material.Ready() {
		t.Fatalf("final status=%+v material-ready=%t", runtime.Status(), material.Ready())
	}
}

func runtimeLogin(t *testing.T, client *http.Client, origin string, diagnostics func() string) *http.Cookie {
	t.Helper()
	response, err := client.Get(origin + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status=%d", response.StatusCode)
	}
	location, _ := url.Parse(response.Header.Get("Location"))
	state := location.Query().Get("state")
	var loginCookie *http.Cookie
	for _, cookie := range response.Cookies() {
		if strings.Contains(cookie.Name, "login") && cookie.Value != "" {
			loginCookie = cookie
		}
	}
	if state == "" || loginCookie == nil {
		t.Fatal("login did not return state and binding cookie")
	}
	request, _ := http.NewRequest(http.MethodGet, origin+"/auth/callback?code=opaque-code&state="+url.QueryEscape(state), nil)
	request.AddCookie(loginCookie)
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback status=%d diagnostics=%s", response.StatusCode, diagnostics())
	}
	for _, cookie := range response.Cookies() {
		if strings.Contains(cookie.Name, "session") && cookie.Value != "" {
			return cookie
		}
	}
	t.Fatal("callback did not issue a session cookie")
	return nil
}

func runtimeDiagnostics(database *sql.DB, organizationID string, vault *vaultDouble,
	provider *providerFixture) string {
	counts := make([]string, 0, 4)
	for _, table := range []string{"web_authentication_intents", "web_session_token_custody", "web_sessions"} {
		var count int
		if err := database.QueryRow(`SELECT count(*) FROM `+table+` WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
			counts = append(counts, table+"=error")
		} else {
			counts = append(counts, table+"="+strconv.Itoa(count))
		}
	}
	vault.mu.Lock()
	vaultRecords := len(vault.records)
	vault.mu.Unlock()
	counts = append(counts, "vault_records="+strconv.Itoa(vaultRecords), "provider_calls="+strconv.Itoa(int(provider.calls.Load())))
	for _, query := range []struct {
		label string
		sql   string
	}{
		{"intent_states", `SELECT coalesce(string_agg(state||':'||coalesce(closure_code,''),',' ORDER BY state),'') FROM web_authentication_intents WHERE organization_id=$1`},
		{"token_states", `SELECT coalesce(string_agg(state||':'||coalesce(closure_code,''),',' ORDER BY state),'') FROM web_session_token_custody WHERE organization_id=$1`},
		{"session_states", `SELECT coalesce(string_agg(state,',' ORDER BY state),'') FROM web_sessions WHERE organization_id=$1`},
	} {
		var states string
		if err := database.QueryRow(query.sql, organizationID).Scan(&states); err != nil {
			states = "error"
		}
		counts = append(counts, query.label+"="+states)
	}
	var providerMatch, digestMatch, referenceMatch, schemaMatch, chronologyMatch bool
	if err := database.QueryRow(`SELECT w.provider_id=c.provider_id,
		w.digest_profile=c.session_profile AND w.digest_purpose=c.session_purpose AND w.digest_value=c.session_digest,
		w.custody_adapter=c.custody_adapter AND w.custody_reference=c.custody_reference AND w.custody_version=c.custody_version,
		w.schema_version=$2,
		w.issued_at<=c.authorized_at AND w.idle_expires_at>c.authorized_at AND w.absolute_expires_at>c.authorized_at
		FROM web_sessions w JOIN web_session_token_custody c USING(organization_id)
		WHERE w.organization_id=$1 LIMIT 1`, organizationID, webaccess.SessionSchemaVersion).Scan(
		&providerMatch, &digestMatch, &referenceMatch, &schemaMatch, &chronologyMatch); err != nil {
		counts = append(counts, "authority_match=error")
	} else {
		counts = append(counts, fmt.Sprintf("authority_match=provider:%t/digest:%t/reference:%t/schema:%t/chronology:%t",
			providerMatch, digestMatch, referenceMatch, schemaMatch, chronologyMatch))
	}
	return strings.Join(counts, ",")
}

func runtimeClient(roots *x509.CertPool) *http.Client {
	return &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{ // #nosec G402 -- exact test root, server name and TLS 1.3.
		MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "127.0.0.1"}},
		Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func requestWithCookie(t *testing.T, target string, cookie *http.Cookie) *http.Request {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(cookie)
	return request
}

func waitForRuntimeStatus(t *testing.T, client *http.Client, target string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		response, err := client.Get(target)
		if err == nil {
			response.Body.Close()
			if response.StatusCode == want {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("%s did not reach status %d", target, want)
}

func assertRuntimeStatus(t *testing.T, client *http.Client, request *http.Request, want int) {
	t.Helper()
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != want {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		t.Fatalf("status=%d want=%d body=%s", response.StatusCode, want, body)
	}
}

func assertPostgresHasNoMaterial(t *testing.T, database *sql.DB, organizationID string) {
	t.Helper()
	for _, table := range []string{"web_authentication_intents", "web_session_token_custody", "web_sessions", "audit_events"} {
		var found bool
		query := `SELECT EXISTS(SELECT 1 FROM ` + table + ` AS value WHERE organization_id=$1 AND
			(to_jsonb(value)::text LIKE '%access-token-direct-runtime-canary%' OR
			 to_jsonb(value)::text LIKE '%refresh-token-direct-runtime-canary%'))`
		if err := database.QueryRow(query, organizationID).Scan(&found); err != nil || found {
			t.Fatalf("table=%s secret found=%t error=%v", table, found, err)
		}
	}
}

func (vault *vaultDouble) assertNoKVMaterial(t *testing.T, values ...string) {
	t.Helper()
	vault.mu.Lock()
	defer vault.mu.Unlock()
	for _, body := range vault.kvBodies {
		for _, value := range values {
			if bytes.Contains(body, []byte(value)) || bytes.Contains(body, []byte(base64.StdEncoding.EncodeToString([]byte(value)))) {
				t.Fatal("Vault KV received confidential material")
			}
		}
	}
}

func openRuntimeDB(t *testing.T, ctx context.Context, dsn string) *sql.DB {
	t.Helper()
	database, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(8)
	if err := database.PingContext(ctx); err != nil {
		database.Close()
		t.Fatal(err)
	}
	return database
}

func runtimeListen(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func decodeRequest(request *http.Request, destination any) error {
	decoder := json.NewDecoder(io.LimitReader(request.Body, 256<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func vaultJSON(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
		Body: io.NopCloser(strings.NewReader(body))}
}
