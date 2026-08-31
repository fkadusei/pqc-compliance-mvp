package main

import (
	"context"
	"database/sql"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/example/pqcscan/internal/capabilityhandoff"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/recoveryruntime"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type pageData struct {
	Title, Action, FormToken, Message string
	Fields                            []string
}

var page = template.Must(template.New("recovery").Parse(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{{.Title}} | PQCScan evaluation</title></head><body><main><h1>{{.Title}}</h1><p><strong>Evaluation-only private recovery harness.</strong></p>{{if .Message}}<p>{{.Message}}</p>{{end}}{{if .Action}}<form id="recovery" method="post" action="{{.Action}}"><input type="hidden" name="form_token" value="{{.FormToken}}">{{range .Fields}}<label>{{.}} <input type="password" name="{{.}}" required></label><br>{{end}}<button type="submit">Continue</button></form><p id="result"></p><script>document.getElementById('recovery').addEventListener('submit',async(e)=>{e.preventDefault();const r=await fetch(e.target.action,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(new FormData(e.target)).toString()});if(r.status===204){location.href='{{if eq .Action "/admin/local-managed/recovery/begin"}}/complete{{else}}/done{{end}}'}else{document.getElementById('result').textContent='Request failed safely ('+r.status+').';}});</script>{{end}}</main></body></html>`))

func main() {
	stateRoot := strings.TrimSpace(os.Getenv("PQC_RECOVERY_MANUAL_STATE"))
	organizationID := strings.TrimSpace(os.Getenv("PQC_RECOVERY_MANUAL_ORG"))
	adminDSN, appDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if !filepath.IsAbs(stateRoot) || organizationID == "" || adminDSN == "" || appDSN == "" {
		fail("invalid configuration")
	}
	actorText := readPrivate(filepath.Join(stateRoot, "actor-password"))
	targetText := readPrivate(filepath.Join(stateRoot, "target-password"))
	newText := readPrivate(filepath.Join(stateRoot, "new-password"))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	admin := openDB(ctx, adminDSN)
	defer admin.Close()
	if err := postgres.ApplyMigrations(ctx, admin); err != nil {
		fail("migration unavailable")
	}
	app := openDB(ctx, appDSN)
	defer app.Close()
	store, _ := postgres.New(app)
	defer cleanup(admin, organizationID)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "Manual recovery evaluation"}); err != nil {
		fail("organization unavailable")
	}
	provider, actorResult, target, actorPassword := setup(ctx, admin, store, organizationID, actorText, targetText)
	defer actorPassword.Destroy()
	session, sessionDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, csrfDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	now := time.Now().UTC().Truncate(time.Microsecond)
	policy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionDigest, CSRF: csrfDigest,
		OrganizationID: organizationID, Subject: actorResult.Principal.Subject, ProviderID: localmanaged.AdapterName,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Strength: webaccess.StrengthAAL1, State: webaccess.SessionActive,
		CustodyReference: actorResult.CustodyReference, AuthenticatedAt: actorResult.AuthenticatedAt, IssuedAt: now,
		LastSeenAt: now, IdleExpiresAt: now.Add(policy.IdleTTL), AbsoluteExpiresAt: now.Add(policy.AbsoluteTTL),
		RevocationVersion: actorResult.Principal.RevocationVersion, Version: 1}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "manual-recovery-session", Record: record}, policy); err != nil {
		fail("session unavailable")
	}
	handoffRoot := filepath.Join(stateRoot, "handoff")
	handoff, err := capabilityhandoff.New(handoffRoot)
	if err != nil {
		fail("handoff unavailable")
	}
	binding := identityprofile.PlaneBinding{Plane: identityprofile.PlaneAdministration, Profile: identityprofile.Contract{
		SchemaVersion: identityprofile.SchemaVersion, Deployment: identityprofile.DeploymentProductionAdmin,
		PrimaryIdentity: identityprofile.IdentityLocalManaged, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, Activation: identityprofile.ActivationProductionActive}}
	config := recoveryruntime.Config{OrganizationID: organizationID, PublicOrigin: "https://127.0.0.1", Binding: binding,
		FormTTL: 5 * time.Minute, MaximumPendingForms: 10, MaximumConcurrent: 1, SessionPolicy: policy,
		PollInterval: time.Second, InitialErrorBackoff: 100 * time.Millisecond, MaximumErrorBackoff: time.Second,
		ShutdownGrace: 200 * time.Millisecond, ShutdownAbortWait: 200 * time.Millisecond, ReadinessFailureThreshold: 2}
	var composition *recoveryruntime.Composition
	mux := http.NewServeMux()
	server := httptest.NewUnstartedServer(mux)
	server.StartTLS()
	defer server.Close()
	config.PublicOrigin = server.URL
	composition, err = recoveryruntime.New(config, recoveryruntime.Dependencies{Store: store, Provider: provider, Handoff: handoff, Now: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }})
	if err != nil {
		fail("composition unavailable")
	}
	mux.Handle("/admin/local-managed/recovery/begin", composition.Handler)
	mux.Handle("/auth/local-managed/recovery/complete", composition.Handler)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		presentation, err := composition.Issuer.IssueBegin(r.Context(), webbff.RecoveryBeginFormAuthority{OrganizationID: organizationID,
			SessionKey: sessionDigest, ExpectedActorCredentialVersion: 1, ExpectedActorLifecycleVersion: 1,
			ExpectedActorRevocationVersion: 1, TargetAccountID: target.AccountID, ExpectedTargetLifecycleVersion: 1})
		if err != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		setCookies(w, presentation, session, csrf)
		_ = page.Execute(w, pageData{Title: "Begin administrator recovery", Action: presentation.Action,
			FormToken: presentation.FormToken.Reveal(), Fields: []string{"current_password"}})
	})
	mux.HandleFunc("/complete", func(w http.ResponseWriter, r *http.Request) {
		open, err := store.ListOpenRecoveryIssuances(r.Context(), organizationID, time.Now().UTC(), 10)
		if err != nil || len(open) != 1 {
			http.Error(w, "unavailable", 503)
			return
		}
		pending, err := store.ResolveManagedRecoveryActor(r.Context(), organizationID, target.ApplicationSubject)
		if err != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		presentation, err := composition.Issuer.IssueComplete(r.Context(), webbff.RecoveryCompleteFormAuthority{
			RecoveryRequestID: open[0].Record.RequestID, OrganizationID: organizationID, AccountID: pending.AccountID,
			Username: pending.Username, ExpectedCredentialVersion: pending.CredentialVersion,
			ExpectedLifecycleVersion: pending.LifecycleVersion, ExpectedRevocationVersion: pending.RevocationVersion})
		if err != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		setCookies(w, presentation, webaccess.OpaqueValue{}, webaccess.OpaqueValue{})
		_ = page.Execute(w, pageData{Title: "Complete administrator recovery", Action: presentation.Action,
			FormToken: presentation.FormToken.Reveal(), Fields: []string{"recovery_token", "new_password", "confirm_password"}})
	})
	mux.HandleFunc("/done", func(w http.ResponseWriter, _ *http.Request) {
		_ = page.Execute(w, pageData{Title: "Recovery complete", Message: "The private recovery file has been deleted. Test the new password using the protected local file."})
	})
	if err := os.WriteFile(filepath.Join(stateRoot, "url"), []byte(server.URL), 0o600); err != nil {
		fail("state unavailable")
	}
	go composition.Supervisor.Serve(ctx)
	<-ctx.Done()
	_ = newText
}

func setup(ctx context.Context, admin *sql.DB, store *postgres.Store, org, actorText, targetText string) (*localmanaged.Provider, localmanaged.AuthenticationResult, localmanaged.Principal, *localmanaged.Password) {
	entries := []string{"password password password"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, _ := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "manual-evaluation", Version: "v1", ContentDigest: digest, EntryCount: 1}, entries)
	service, _ := localmanaged.NewService(blocklist, 2)
	provider, _ := localmanaged.NewProvider(store, service)
	actorPassword, _ := localmanaged.NewPassword([]byte(actorText))
	targetPassword, _ := localmanaged.NewPassword([]byte(targetText))
	defer targetPassword.Destroy()
	var target localmanaged.Principal
	for index, value := range []struct {
		id, username, subject string
		password              *localmanaged.Password
	}{{org + "-actor", "actor.admin", "manual-actor", actorPassword}, {org + "-target", "target.admin", "manual-target", targetPassword}} {
		requestedAt := time.Now().UTC().Truncate(time.Microsecond)
		principal, err := provider.StageAccount(ctx, localmanaged.StageAccountRequest{SchemaVersion: localmanaged.SchemaVersion, OrganizationID: org,
			AccountID: value.id, Username: value.username, ApplicationSubject: value.subject, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Password: value.password, RequestedAt: requestedAt})
		if err != nil {
			fail("account unavailable")
		}
		activatedAt := time.Now().UTC().Truncate(time.Microsecond)
		_, _ = admin.ExecContext(ctx, `UPDATE web_production_local_accounts SET state='ACTIVE',activated_at=$3,updated_at=$3 WHERE organization_id=$1 AND account_id=$2`, org, value.id, activatedAt)
		if index == 1 {
			principal.State = localmanaged.AccountActive
			target = principal
		}
	}
	source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("127.0.0.1"))
	result, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion, OrganizationID: org, Username: "actor.admin", Password: actorPassword, SourceDigest: source, RequestedAt: time.Now().UTC().Truncate(time.Microsecond)})
	if err != nil {
		fail("authentication unavailable")
	}
	return provider, result, target, actorPassword
}

func setCookies(w http.ResponseWriter, p webbff.RecoveryFormPresentation, session, csrf webaccess.OpaqueValue) {
	http.SetCookie(w, &http.Cookie{Name: "__Host-pqcscan-local-form", Value: p.FormBinding.Reveal(), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	if session.Reveal() != "" {
		http.SetCookie(w, &http.Cookie{Name: "__Host-pqcscan-session", Value: session.Reveal(), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.SetCookie(w, &http.Cookie{Name: "__Host-pqcscan-csrf", Value: csrf.Reveal(), Path: "/", Secure: true, SameSite: http.SameSiteStrictMode})
	}
}
func readPrivate(path string) string {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		fail("credential unavailable")
	}
	body, err := os.ReadFile(path)
	if err != nil {
		fail("credential unavailable")
	}
	return strings.TrimSpace(string(body))
}
func openDB(ctx context.Context, dsn string) *sql.DB {
	db, err := sql.Open("pgx", dsn)
	if err != nil || db.PingContext(ctx) != nil {
		fail("database unavailable")
	}
	return db
}
func cleanup(db *sql.DB, org string) {
	for _, table := range []string{"recovery_issuance_events", "recovery_issuances", "web_production_recovery_forms", "web_production_recovery_authorities", "web_production_local_recovery_receipts", "web_sessions", "web_production_local_login_sources", "web_production_local_principals", "web_production_local_accounts", "audit_events"} {
		_, _ = db.Exec(`DELETE FROM `+table+` WHERE organization_id=$1`, org)
	}
	_, _ = db.Exec(`DELETE FROM organizations WHERE id=$1`, org)
}
func fail(message string) { fmt.Fprintln(os.Stderr, "manual recovery server: "+message); os.Exit(1) }
