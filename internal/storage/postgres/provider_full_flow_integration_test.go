//go:build postgres_integration

package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/identityprovider/oidc"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/providertestflow"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
	jose "github.com/go-jose/go-jose/v4"
)

type exactTestResolver struct {
	candidate providermanagement.Candidate
	provider  *oidc.Provider
}

func (exactTestResolver) ProviderTestDescriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-exact-provider-test", Class: webaccess.ClassEvaluation}
}

func (r exactTestResolver) ResolveTestAuthenticator(_ context.Context, c providermanagement.Candidate) (providertestflow.Authenticator, error) {
	// The backend verifies the current lifecycle version; this resolver pins
	// immutable configuration so the same unchanged candidate can be retested.
	if c.OrganizationID != r.candidate.OrganizationID || c.ProviderID != r.candidate.ProviderID || c.ConfigurationDigest != r.candidate.ConfigurationDigest {
		return nil, providermanagement.ErrForbidden
	}
	return r.provider, nil
}

type unavailableTestProducer struct{}

func (unavailableTestProducer) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-unavailable-provider-test", Class: webaccess.ClassEvaluation}
}

type labResolvers []exactTestResolver

func (labResolvers) ProviderTestDescriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-provider-test-resolvers", Class: webaccess.ClassEvaluation}
}

func (all labResolvers) ResolveTestAuthenticator(ctx context.Context, c providermanagement.Candidate) (providertestflow.Authenticator, error) {
	for _, resolver := range all {
		if provider, err := resolver.ResolveTestAuthenticator(ctx, c); err == nil {
			return provider, nil
		}
	}
	return nil, providermanagement.ErrForbidden
}

// Inject one unavailable save boundary after the real OIDC exchange. This
// exercises browser retry and real persistence without claiming live DB HA.
type oneSaveInterruption struct {
	*ProviderBrowserStore
	used atomic.Bool
}

func (b *oneSaveInterruption) CompleteProviderTestAttempt(ctx context.Context, session, csrf, confirmation, state webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, proof providermanagement.TestProof, at time.Time) (providermanagement.Result, error) {
	if !b.used.Swap(true) {
		return providermanagement.Result{}, providermanagement.ErrUnavailable
	}
	return b.ProviderBrowserStore.CompleteProviderTestAttempt(ctx, session, csrf, confirmation, state, command, proof, at)
}

func (unavailableTestProducer) TestProvider(context.Context, providermanagement.Candidate, providermanagement.TestRequest) (providermanagement.TestProof, error) {
	return providermanagement.TestProof{}, providermanagement.ErrUnavailable
}

// The lab serves a real OIDC protocol adapter and PostgreSQL-backed private UI.
// Its IdP identity and independent governance sources are controlled fixtures.
func TestPostgresProviderFullBrowserFlow(t *testing.T) {
	if os.Getenv("PQC_PROVIDER_FULL_BROWSER") != "1" {
		t.Skip("opt-in browser qualification")
	}
	adminDSN, appDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if adminDSN == "" || appDSN == "" {
		t.Fatal("disposable database configuration required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	admin := openIntegrationDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openIntegrationDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := NewWithProviderRuntimeCapabilities(app, &providerRuntimeCapabilityFixture{sourceID: "evaluation-browser-flow-runtime"})
	org, _ := randomID("provider-full-")
	defer cleanupIntegrationOrganization(t, admin, org)
	if err := store.UpsertOrganization(ctx, Organization{ID: org, Name: "Disposable provider browser lab"}); err != nil {
		t.Fatal(err)
	}
	localProvider, _ := managedUserTestProvider(t, store)
	hold, _ := strconv.Atoi(os.Getenv("PQC_PROVIDER_FLOW_HOLD_SECONDS"))
	if hold < 0 || hold > 900 {
		t.Fatal("invalid manual hold duration")
	}
	var clockOffset atomic.Int64
	now := func() time.Time { return time.Now().UTC().Add(time.Duration(clockOffset.Load())).Truncate(time.Second) }
	actor, password := activateManagedUserAdministratorFoundation(t, ctx, store, localProvider, org, now().Add(-time.Minute))
	defer password.Destroy()
	// Representative ordinary-user session for the revocation filter; this
	// does not claim qualification of ordinary-user sign-in.
	_, userKey, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	_, userCSRF, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	userAt := now()
	userPolicy := webaccess.SessionPolicy{IdleTTL: 15 * time.Minute, AbsoluteTTL: 30 * time.Minute}
	userSession := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: userKey, CSRF: userCSRF, OrganizationID: org, Subject: "lab-existing-user", ProviderID: localmanaged.AdapterName, Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, Strength: webaccess.StrengthAAL1, State: webaccess.SessionActive, CustodyReference: webaccess.CustodyReference{Adapter: "development-memory", Value: "memory://lab-user", Version: 1}, AuthenticatedAt: userAt, IssuedAt: userAt, LastSeenAt: userAt, IdleExpiresAt: userAt.Add(userPolicy.IdleTTL), AbsoluteExpiresAt: userAt.Add(userPolicy.AbsoluteTTL), RevocationVersion: 1, Version: 1}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "lab-existing-user-session", Record: userSession}, userPolicy); err != nil {
		t.Fatal(err)
	}
	var application http.Handler
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { application.ServeHTTP(w, r) }))
	defer web.Close()
	public := httptest.NewTLSServer(http.NewServeMux())
	defer public.Close()
	callback := web.URL + "/admin/provider-test/callback"
	var expireTest func()
	if hold == 0 {
		expireTest = func() { clockOffset.Store(int64(6 * time.Minute)) }
	}
	idp, exchanges := newProviderLabIDP(t, callback, expireTest)
	defer idp.Close()
	create := providerManagementCreateRequest("lab-oidc", "lab-create")
	create.DisplayName = "Local qualification identity"
	create.Plane = identityprofile.PlaneUser
	create.Configuration.AuthorityURL = idp.URL
	create.Configuration.MetadataURL = idp.URL + "/.well-known/openid-configuration"
	create.Configuration.CallbackURL = callback
	create.Configuration.RelyingPartyID = "lab-client"
	create.Configuration.ExternalGroupID = "lab-stable-group"
	create.Configuration.RequiredACR = "baseline"
	create.Configuration.CredentialReference = ""
	create.Configuration.PublicTrustReference = "trust:lab-idp:v1"
	digest, _ := providermanagement.ConfigurationDigest(create.Configuration)
	created, err := store.CreateCandidate(ctx, providerManagementAuthority(actor, now()), create, digest)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := webaccess.NewSensitiveValue("disposable-oidc-client-canary")
	expiryCreate := create
	expiryCreate.ProviderID = "lab-expiry-oidc"
	expiryCreate.RequestID = "lab-expiry-create"
	expiryCreate.DisplayName = "Expiry qualification identity"
	expiryCreated, err := store.CreateCandidate(ctx, providerManagementAuthority(actor, now()), expiryCreate, digest)
	if err != nil {
		t.Fatal(err)
	}
	client := idp.Client()
	client.Timeout = 10 * time.Second
	oidcConfig := oidc.Config{Name: create.ProviderID, Issuer: idp.URL, AuthorizationEndpoint: idp.URL + "/authorize", TokenEndpoint: idp.URL + "/token", JWKSURI: idp.URL + "/jwks", ClientID: "lab-client", ClientSecret: secret, RedirectURI: callback, Scopes: []string{"openid", "profile"}, SupportedSigningAlgorithms: []string{"RS256"}, Strength: webaccess.StrengthAAL1}
	provider, err := oidc.New(ctx, oidcConfig, client, now)
	if err != nil {
		t.Fatal(err)
	}
	oidcConfig.Name = expiryCreate.ProviderID
	expiryProvider, err := oidc.New(ctx, oidcConfig, client, now)
	if err != nil {
		t.Fatal(err)
	}
	g := &browserGovernanceFixture{true, true, true, now}
	policySource, _ := NewEvaluationBrowserPolicySource(store)
	approvalSource, _ := NewEvaluationBrowserApprovalSource(store)
	governance, _ := providermanagement.NewBrowserGovernance(g, g, policySource, approvalSource)
	backend, err := NewProviderBrowserStore(store, unavailableTestProducer{}, governance, org)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := providertestflow.NewEvaluation(&oneSaveInterruption{ProviderBrowserStore: backend}, labResolvers{{created.Candidate, provider}, {expiryCreated.Candidate, expiryProvider}}, now)
	if err != nil {
		t.Fatal(err)
	}
	config := webbff.ProviderManagementHandlerConfig{SchemaVersion: "1.0.0", PrivateOrigin: web.URL, OrganizationID: org, PrivateOnly: true, MaximumConcurrent: 4}
	reader, _ := providermanagement.NewService(store, unavailableTestProducer{})
	binding, _ := providermanagement.NewBindingStateService(store)
	readHandler, err := webbff.NewProviderManagementHandlerWithBindingAndRuntime(config, store, reader, binding, store, now)
	if err != nil {
		t.Fatal(err)
	}
	mutationHandler, _ := webbff.NewProviderMutationHandler(config, backend, now)
	policyHandler, _ := webbff.NewProviderPolicyHandler(config, backend, now)
	api, err := webbff.NewPrivateProviderAPIMuxWithPolicy(readHandler, mutationHandler, policyHandler)
	if err != nil {
		t.Fatal(err)
	}
	testHandler, err := webbff.NewEvaluationProviderTestHandler(config, flow)
	if err != nil {
		t.Fatal(err)
	}
	tests, _ := webbff.NewPrivateProviderTestMux(testHandler)
	mux := http.NewServeMux()
	mux.Handle("/admin/api/identity-providers/test/", tests)
	mux.Handle("/admin/provider-test/", tests)
	mux.Handle("/admin/api/", api)
	dist, err := filepath.Abs("../../../web/dist/provider-admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dist, "index.html")); err != nil {
		t.Fatal("build private frontend before qualification")
	}
	mux.Handle("/admin/assets/", http.StripPrefix("/admin/", http.FileServer(http.Dir(dist))))
	mux.HandleFunc("/admin/favicon.svg", func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, filepath.Join(dist, "favicon.svg")) })
	mux.HandleFunc("/admin/identity-providers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFile(w, r, filepath.Join(dist, "index.html"))
	})
	mux.HandleFunc("/auth/session", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("__Host-pqcscan-session")
		if err != nil {
			http.Error(w, "unauthenticated", 401)
			return
		}
		s, err := webaccess.ParseOpaqueValue(cookie.Value)
		if err != nil {
			http.Error(w, "unauthenticated", 401)
			return
		}
		a, err := store.AuthorizeProviderRead(r.Context(), s, now())
		if err != nil {
			http.Error(w, "unauthenticated", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(map[string]any{"authenticated": true, "organization_id": org, "subject": a.Principal.Subject, "roles": a.Principal.Roles, "strength": "AAL1", "expires_at": now().Add(10 * time.Minute)})
	})
	mux.Handle("/evaluation/login", providerLabLogin(t, store, localProvider, org, web.URL, now))
	application = mux
	input, _ := json.Marshal(map[string]string{"origin": web.URL, "publicOrigin": public.URL, "browser": os.Getenv("PQC_BROWSER_EXECUTABLE"), "username": "admin.104982", "password": "managed user primary administrator password 2026", "testExpiry": strconv.FormatBool(hold == 0)})
	command := exec.CommandContext(ctx, "node", "../../../web/tooling/qualify-provider-full-flow.mjs")
	command.Stdin = bytes.NewReader(input)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("provider full browser failed: %s", output)
	}
	if exchanges.Load() != 2 {
		t.Fatalf("provider code exchanges=%d want=2 for two distinct tests and one saved-result replay", exchanges.Load())
	}
	var state string
	var completions, proofs int
	expectedState := "TESTED"
	if hold == 0 {
		expectedState = "DISABLED"
	}
	if err := admin.QueryRowContext(ctx, `SELECT state FROM web_identity_provider_candidates WHERE organization_id=$1 AND provider_id=$2`, org, create.ProviderID).Scan(&state); err != nil || state != expectedState {
		t.Fatal("candidate did not reach the expected tested/rolled-back state")
	}
	if hold == 0 {
		var providerID string
		var bindingVersion int
		if err := admin.QueryRowContext(ctx, `SELECT provider_id,version FROM web_identity_provider_bindings WHERE organization_id=$1 AND access_plane='USER'`, org).Scan(&providerID, &bindingVersion); err != nil || providerID != localmanaged.AdapterName || bindingVersion != 2 {
			t.Fatal("user-plane enable/rollback did not restore the exact baseline")
		}
		ordinary, err := store.Load(ctx, org, userKey)
		if err != nil || ordinary.State != webaccess.SessionRevoked {
			t.Fatal("ordinary session was not revoked or was revived by rollback")
		}
		var activeAdmins int
		if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM web_sessions WHERE organization_id=$1 AND state='ACTIVE' AND roles_json @> '["organization-admin"]'::jsonb`, org).Scan(&activeAdmins); err != nil || activeAdmins != 1 {
			t.Fatal("user-plane transition did not preserve administrator session")
		}
	}
	admin.QueryRowContext(ctx, `SELECT count(*) FROM web_provider_test_attempts WHERE organization_id=$1 AND completed_at IS NOT NULL`, org).Scan(&completions)
	admin.QueryRowContext(ctx, `SELECT count(*) FROM web_identity_provider_tests WHERE organization_id=$1`, org).Scan(&proofs)
	if completions != 2 || proofs != 2 {
		t.Fatal("two distinct test completions were not durable")
	}
	var policyVersion int
	var maximumPolicyAge int
	if err := admin.QueryRowContext(ctx, `SELECT version,maximum_authentication_age_seconds FROM web_provider_change_policies
		WHERE organization_id=$1 AND access_plane='USER' ORDER BY version DESC LIMIT 1`, org).Scan(&policyVersion, &maximumPolicyAge); err != nil || policyVersion != 2 || maximumPolicyAge != 600 {
		t.Fatal("browser policy authoring did not activate the reviewed exact policy")
	}
	var persisted string
	if err := admin.QueryRowContext(ctx, `SELECT coalesce(string_agg(row::text,''),'') FROM (
	 SELECT row_to_json(a) row FROM web_provider_test_attempts a WHERE organization_id=$1
	 UNION ALL SELECT row_to_json(a) FROM web_identity_provider_tests a WHERE organization_id=$1
	 UNION ALL SELECT row_to_json(a) FROM web_provider_browser_intents a WHERE organization_id=$1
	 UNION ALL SELECT row_to_json(a) FROM web_provider_change_policy_proposals a WHERE organization_id=$1
	 UNION ALL SELECT row_to_json(a) FROM web_provider_change_policy_apply_receipts a WHERE organization_id=$1
	 UNION ALL SELECT row_to_json(a) FROM audit_events a WHERE organization_id=$1) records`, org).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"disposable-oidc-client-canary", "lab-access-token-canary", "lab-refresh-token-canary", "managed user primary administrator password 2026"} {
		if strings.Contains(persisted, canary) {
			t.Fatal("authentication material persisted")
		}
	}
	if hold > 0 {
		t.Logf("Disposable provider lab: %s/evaluation/login (closes after %d seconds)", web.URL, hold)
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(hold) * time.Second):
		}
	}
}

func providerLabLogin(t *testing.T, store *Store, provider *localmanaged.Provider, org, origin string, now func() time.Time) http.Handler {
	t.Helper()
	var mu sync.Mutex
	forms := map[string]time.Time{}
	tmpl := template.Must(template.New("login").Parse(`<!doctype html><html lang="en"><title>Disposable provider lab</title><main><h1>Local administrator sign-in</h1><p>Disposable qualification environment only.</p><form method="post"><input type="hidden" name="form" value="{{.}}"><label>Username<input name="username" required></label><label>Password<input name="password" type="password" required></label><button>Sign in</button></form></main></html>`))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		if r.Method == "GET" {
			value, key, err := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
			if err != nil {
				http.Error(w, "unavailable", 503)
				return
			}
			mu.Lock()
			for k, expiry := range forms {
				if !now().Before(expiry) {
					delete(forms, k)
				}
			}
			if len(forms) >= 64 {
				mu.Unlock()
				http.Error(w, "unavailable", 503)
				return
			}
			forms[key.Value] = now().Add(2 * time.Minute)
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "__Host-lab-form", Value: value.Reveal(), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			tmpl.Execute(w, value.Reveal())
			return
		}
		if r.Method != "POST" || r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			http.Error(w, "invalid", 400)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if r.ParseForm() != nil || len(r.PostForm) != 3 {
			http.Error(w, "invalid", 400)
			return
		}
		for _, key := range []string{"form", "username", "password"} {
			if len(r.PostForm[key]) != 1 {
				http.Error(w, "invalid", 400)
				return
			}
		}
		cookie, err := r.Cookie("__Host-lab-form")
		if err != nil {
			http.Error(w, "denied", 401)
			return
		}
		v, e := webaccess.ParseOpaqueValue(r.PostForm.Get("form"))
		cv, ce := webaccess.ParseOpaqueValue(cookie.Value)
		key, _ := webaccess.DigestOpaque(cv, webaccess.PurposeLocalForm)
		if e != nil || ce != nil || !webaccess.MatchCorrelation(v, key) {
			http.Error(w, "denied", 401)
			return
		}
		mu.Lock()
		expiry, ok := forms[key.Value]
		delete(forms, key.Value)
		mu.Unlock()
		if !ok || !now().Before(expiry) {
			http.Error(w, "denied", 401)
			return
		}
		password, err := localmanaged.NewPassword([]byte(r.PostForm.Get("password")))
		r.PostForm.Del("password")
		r.Form.Del("password")
		if err != nil {
			http.Error(w, "denied", 401)
			return
		}
		defer password.Destroy()
		source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("127.0.0.1"))
		auth, err := provider.Authenticate(r.Context(), localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion, OrganizationID: org, Username: r.PostForm.Get("username"), Password: password, SourceDigest: source, RequestedAt: now()})
		if err != nil {
			http.Error(w, "denied", 401)
			return
		}
		s, keyS, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
		csrf, keyC, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
		at := now()
		policy := webaccess.SessionPolicy{IdleTTL: 15 * time.Minute, AbsoluteTTL: 30 * time.Minute}
		record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: keyS, CSRF: keyC, OrganizationID: org, Subject: auth.Principal.Subject, ProviderID: auth.ProviderID, Roles: auth.Principal.Roles, Strength: auth.Strength, State: webaccess.SessionActive, CustodyReference: auth.CustodyReference, AuthenticatedAt: auth.AuthenticatedAt, IssuedAt: at, LastSeenAt: at, IdleExpiresAt: at.Add(policy.IdleTTL), AbsoluteExpiresAt: at.Add(policy.AbsoluteTTL), RevocationVersion: auth.Principal.RevocationVersion, Version: 1}
		id, _ := randomID("lab-session-")
		if err := store.Create(r.Context(), webaccess.CreateRequest{RequestID: id, Record: record}, policy); err != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		for _, c := range []*http.Cookie{{Name: "__Host-pqcscan-session", Value: s.Reveal(), HttpOnly: true}, {Name: "__Host-pqcscan-csrf", Value: csrf.Reveal()}} {
			c.Path = "/"
			c.Secure = true
			c.SameSite = http.SameSiteStrictMode
			http.SetCookie(w, c)
		}
		http.Redirect(w, r, "/admin/identity-providers", 303)
	})
}

func newProviderLabIDP(t *testing.T, callback string, expireTest func()) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "lab-key"))
	if err != nil {
		t.Fatal(err)
	}
	type grant struct {
		nonce, challenge, state string
		authenticated           time.Time
	}
	var mu sync.Mutex
	pending := map[string]grant{}
	codes := map[string]grant{}
	count := &atomic.Int32{}
	var server *httptest.Server
	page := template.Must(template.New("idp").Parse(`<!doctype html><html lang="en"><title>Test identity provider</title><main><h1>Test identity provider</h1><p>Controlled test employee; no external account.</p><form method="post"><input type="hidden" name="state" value="{{.State}}"><button name="mode" value="normal">Sign in as test employee</button>{{if .Expiry}}<button name="mode" value="expire">Sign in after test expiry</button>{{end}}</form></main></html>`))
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/jwks", "code_challenge_methods_supported": []string{"S256"}, "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "lab-key", Algorithm: "RS256", Use: "sig"}}})
		case "/authorize":
			if r.Method == "GET" {
				q := r.URL.Query()
				if q.Get("client_id") != "lab-client" || q.Get("redirect_uri") != callback || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" {
					http.Error(w, "invalid", 400)
					return
				}
				if _, err := webaccess.ParseOpaqueValue(q.Get("state")); err != nil {
					http.Error(w, "invalid", 400)
					return
				}
				mu.Lock()
				if len(pending) >= 64 {
					mu.Unlock()
					http.Error(w, "busy", 429)
					return
				}
				pending[q.Get("state")] = grant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), state: q.Get("state")}
				mu.Unlock()
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				page.Execute(w, map[string]any{"State": q.Get("state"), "Expiry": expireTest != nil})
				return
			}
			if r.Method != "POST" {
				http.Error(w, "invalid", 400)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			if r.ParseForm() != nil {
				http.Error(w, "invalid", 400)
				return
			}
			mu.Lock()
			g, ok := pending[r.PostForm.Get("state")]
			delete(pending, r.PostForm.Get("state"))
			if !ok || len(codes) >= 64 {
				mu.Unlock()
				http.Error(w, "denied", 401)
				return
			}
			code, _ := randomID("lab-code-")
			g.authenticated = time.Now().UTC()
			codes[code] = g
			mu.Unlock()
			if r.PostForm.Get("mode") == "expire" && expireTest != nil {
				expireTest()
			}
			http.Redirect(w, r, callback+"?"+url.Values{"code": {code}, "state": {g.state}}.Encode(), 303)
		case "/token":
			id, secret, ok := r.BasicAuth()
			r.Body = http.MaxBytesReader(w, r.Body, 8192)
			if !ok || id != "lab-client" || secret != "disposable-oidc-client-canary" || r.ParseForm() != nil {
				http.Error(w, "denied", 401)
				return
			}
			mu.Lock()
			g, ok := codes[r.PostForm.Get("code")]
			delete(codes, r.PostForm.Get("code"))
			mu.Unlock()
			digest := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if !ok || base64.RawURLEncoding.EncodeToString(digest[:]) != g.challenge {
				http.Error(w, "denied", 401)
				return
			}
			count.Add(1)
			at := time.Now().UTC()
			claims, _ := json.Marshal(map[string]any{"iss": server.URL, "sub": "lab-immutable-employee", "aud": "lab-client", "exp": at.Add(5 * time.Minute).Unix(), "iat": at.Unix(), "auth_time": g.authenticated.Unix(), "nonce": g.nonce, "acr": "baseline", "amr": []string{"pwd"}, "groups": []string{"lab-stable-group"}})
			signed, _ := signer.Sign(claims)
			jwt, _ := signed.CompactSerialize()
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"access_token": "lab-access-token-canary", "refresh_token": "lab-refresh-token-canary", "token_type": "Bearer", "expires_in": 300, "id_token": jwt})
		default:
			http.NotFound(w, r)
		}
	}))
	return server, count
}
