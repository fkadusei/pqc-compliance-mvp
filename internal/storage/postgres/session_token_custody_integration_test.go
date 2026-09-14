//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sessioncustody "github.com/example/pqcscan/internal/sessioncustody/production"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type postgresSessionMaterialFixture struct {
	mu     sync.Mutex
	values map[string]postgresSessionMaterialEntry
}

type postgresSessionMaterialEntry struct {
	authority webaccess.SessionTokenMaterialAuthority
	bundle    webaccess.TokenBundle
}

func newPostgresSessionMaterialFixture() *postgresSessionMaterialFixture {
	return &postgresSessionMaterialFixture{values: map[string]postgresSessionMaterialEntry{}}
}
func (*postgresSessionMaterialFixture) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-postgres-test-session-material", Class: webaccess.ClassProduction}
}
func (material *postgresSessionMaterialFixture) Put(_ context.Context,
	authority webaccess.SessionTokenMaterialAuthority, reference webaccess.SessionTokenMaterialReference,
	bundle webaccess.TokenBundle) error {
	material.mu.Lock()
	defer material.mu.Unlock()
	if webaccess.ValidateTokenBundleForMaterialAuthority(bundle, authority) != nil || reference.Adapter != material.Descriptor().Name {
		return webaccess.ErrInvalidContract
	}
	if _, exists := material.values[reference.Value]; exists {
		return webaccess.ErrConflict
	}
	material.values[reference.Value] = postgresSessionMaterialEntry{authority: authority.DefensiveCopy(), bundle: bundle.DefensiveCopy()}
	return nil
}
func (material *postgresSessionMaterialFixture) Validate(_ context.Context,
	authority webaccess.SessionTokenMaterialAuthority, reference webaccess.SessionTokenMaterialReference,
	at time.Time) error {
	material.mu.Lock()
	defer material.mu.Unlock()
	entry, exists := material.values[reference.Value]
	if !exists {
		return webaccess.ErrNotFound
	}
	if !postgresSessionMaterialAuthorityEqual(entry.authority, authority) || !at.Before(authority.TokenExpiresAt) {
		return webaccess.ErrForbidden
	}
	return nil
}
func (material *postgresSessionMaterialFixture) Load(_ context.Context,
	authority webaccess.SessionTokenMaterialAuthority, reference webaccess.SessionTokenMaterialReference,
	at time.Time) (webaccess.TokenBundle, error) {
	material.mu.Lock()
	defer material.mu.Unlock()
	entry, exists := material.values[reference.Value]
	if !exists || !postgresSessionMaterialAuthorityEqual(entry.authority, authority) || !at.Before(authority.TokenExpiresAt) {
		return webaccess.TokenBundle{}, webaccess.ErrForbidden
	}
	return entry.bundle.DefensiveCopy(), nil
}
func (material *postgresSessionMaterialFixture) Delete(_ context.Context,
	authority webaccess.SessionTokenMaterialAuthority, reference webaccess.SessionTokenMaterialReference) error {
	material.mu.Lock()
	defer material.mu.Unlock()
	entry, exists := material.values[reference.Value]
	if !exists {
		return webaccess.ErrNotFound
	}
	if !postgresSessionMaterialAuthorityEqual(entry.authority, authority) {
		return webaccess.ErrForbidden
	}
	delete(material.values, reference.Value)
	return nil
}

func TestPostgresProductionSessionTokenCustody(t *testing.T) {
	adminDSN, appDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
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
	baseStore, _ := New(app)
	organizationID, _ := randomID("production-session-custody-")
	otherOrganizationID, _ := randomID("production-session-custody-other-")
	defer cleanupIntegrationOrganization(t, admin, organizationID)
	defer cleanupIntegrationOrganization(t, admin, otherOrganizationID)
	if err := baseStore.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Production session custody"}); err != nil {
		t.Fatal(err)
	}
	if err := baseStore.UpsertOrganization(ctx, Organization{ID: otherOrganizationID, Name: "Other session custody"}); err != nil {
		t.Fatal(err)
	}
	scope := webaccess.SessionTokenCustodyScope{SchemaVersion: webaccess.SchemaVersion, OrganizationID: organizationID,
		AccessPlane: webaccess.AuthenticationPlaneUser, BrowserOrigin: "https://users.example.test", ProviderID: "oidc-main"}
	ledger, err := NewProductionSessionTokenCustodyLedger(baseStore, scope)
	if err != nil {
		t.Fatal(err)
	}
	material := newPostgresSessionMaterialFixture()
	now := time.Now().UTC().Truncate(time.Microsecond)
	current := now
	custody, err := sessioncustody.New(ledger, material, func() time.Time { return current }, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	policy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
	session, _ := postgresSessionCustodyRecord(t, organizationID, now, webaccess.CustodyReference{})
	authority := webaccess.CustodyAuthority{OrganizationID: organizationID, SessionKey: session.Key, ProviderID: session.ProviderID}
	bundle := postgresSessionTokenBundle(t, now.Add(time.Hour), "access-token-canary", "refresh-token-canary")
	reference, err := custody.Store(ctx, authority, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.Bind(ctx, authority, reference, now); !errors.Is(err, webaccess.ErrConflict) {
		t.Fatalf("unpersisted session bound token custody: %v", err)
	}
	session.CustodyReference = reference
	if err := baseStore.Create(ctx, webaccess.CreateRequest{RequestID: "create-session-custody", Record: session}, policy); err != nil {
		t.Fatal(err)
	}
	if err := custody.Bind(ctx, authority, reference, now); err != nil {
		t.Fatal(err)
	}
	var durable, state string
	if err := baseStore.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT row_to_json(c)::text,state FROM web_session_token_custody c
			WHERE organization_id=$1 AND session_digest=$2`, organizationID, session.Key.Value).Scan(&durable, &state)
	}); err != nil {
		t.Fatal(err)
	}
	if state != string(sessioncustody.StateBound) {
		t.Fatalf("custody state=%s", state)
	}
	for _, secret := range []string{bundle.AccessToken.Reveal(), bundle.RefreshToken.Reveal()} {
		if strings.Contains(durable, secret) {
			t.Fatal("PostgreSQL session custody row contains token material")
		}
	}
	current = now.Add(time.Minute)
	reconstructedLedger, _ := NewProductionSessionTokenCustodyLedger(baseStore, scope)
	reconstructed, _ := sessioncustody.New(reconstructedLedger, material, func() time.Time { return current }, 3*time.Second)
	if err := reconstructed.Validate(ctx, authority, reference); err != nil {
		t.Fatal(err)
	}
	loaded, err := reconstructed.Load(ctx, authority, reference)
	if err != nil || loaded.AccessToken.Reveal() != bundle.AccessToken.Reveal() {
		t.Fatalf("loaded=%+v error=%v", loaded, err)
	}
	otherScope := scope
	otherScope.OrganizationID = otherOrganizationID
	otherLedger, _ := NewProductionSessionTokenCustodyLedger(baseStore, otherScope)
	otherCustody, _ := sessioncustody.New(otherLedger, material, func() time.Time { return current }, 3*time.Second)
	if err := otherCustody.Validate(ctx, authority, reference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("cross-tenant validation error=%v", err)
	}
	var bindFailures atomic.Int32
	var wait sync.WaitGroup
	for range 20 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if err := reconstructed.Bind(ctx, authority, reference, current); err != nil {
				bindFailures.Add(1)
			}
		}()
	}
	wait.Wait()
	if bindFailures.Load() != 0 {
		t.Fatalf("concurrent bind failures=%d", bindFailures.Load())
	}
	if _, err := baseStore.Revoke(ctx, organizationID, session.Key, webaccess.RevocationRequest{
		RequestID: "revoke-session-custody", ExpectedVersion: session.Version,
		Reason: webaccess.RevocationUserLogout, RequestedAt: current}, policy); err != nil {
		t.Fatal(err)
	}
	if result, err := reconstructed.ReconcileExpired(ctx, current, 10); err != nil || result.Closed != 1 || result.Pending != 0 {
		t.Fatalf("revoked-session reconciliation=%+v error=%v", result, err)
	}
	if err := reconstructed.Validate(ctx, authority, reference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("revoked-session custody remained valid: %v", err)
	}
	orphanAt := time.Now().UTC().Truncate(time.Microsecond)
	current = orphanAt
	orphanSession, _ := postgresSessionCustodyRecord(t, organizationID, orphanAt, webaccess.CustodyReference{})
	orphanAuthority := webaccess.CustodyAuthority{OrganizationID: organizationID,
		SessionKey: orphanSession.Key, ProviderID: orphanSession.ProviderID}
	orphanBundle := postgresSessionTokenBundle(t, orphanAt.Add(time.Hour), "orphan-access", "orphan-refresh")
	orphanReference, err := reconstructed.Store(ctx, orphanAuthority, orphanBundle)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := reconstructed.ReconcileExpired(ctx,
		orphanAt.Add(sessioncustody.MaximumBindingDelay-time.Microsecond), 10); err != nil || result.Inspected != 0 {
		t.Fatalf("early orphan reconciliation=%+v error=%v", result, err)
	}
	if result, err := reconstructed.ReconcileExpired(ctx,
		orphanAt.Add(sessioncustody.MaximumBindingDelay), 10); err != nil || result.Closed != 1 {
		t.Fatalf("orphan reconciliation=%+v error=%v", result, err)
	}
	if err := reconstructed.Validate(ctx, orphanAuthority, orphanReference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("orphan custody remained valid: %v", err)
	}

	rotationAt := time.Now().UTC().Truncate(time.Microsecond)
	current = rotationAt
	rotationCurrent, _ := postgresSessionCustodyRecord(t, organizationID, rotationAt, webaccess.CustodyReference{})
	rotationAuthority := webaccess.CustodyAuthority{OrganizationID: organizationID,
		SessionKey: rotationCurrent.Key, ProviderID: rotationCurrent.ProviderID}
	rotationBundle := postgresSessionTokenBundle(t, rotationAt.Add(time.Hour), "rotation-old-access", "rotation-old-refresh")
	rotationReference, _ := reconstructed.Store(ctx, rotationAuthority, rotationBundle)
	rotationCurrent.CustodyReference = rotationReference
	if err := baseStore.Create(ctx, webaccess.CreateRequest{RequestID: "create-rotation-current", Record: rotationCurrent}, policy); err != nil {
		t.Fatal(err)
	}
	if err := reconstructed.Bind(ctx, rotationAuthority, rotationReference, rotationAt); err != nil {
		t.Fatal(err)
	}
	next, _ := postgresSessionCustodyRecord(t, organizationID, rotationAt, webaccess.CustodyReference{})
	next.Subject, next.ProviderID, next.AuthenticatedAt = rotationCurrent.Subject, rotationCurrent.ProviderID, rotationCurrent.AuthenticatedAt
	next.Roles, next.Strength = append([]webaccess.Role(nil), rotationCurrent.Roles...), rotationCurrent.Strength
	next.RevocationVersion, next.Version = rotationCurrent.RevocationVersion, rotationCurrent.Version+1
	current = rotationAt
	rotationRequest := webaccess.RotationRequest{RequestID: "rotate-production-session",
		ExpectedVersion: rotationCurrent.Version, RequestedAt: current, Next: next}
	nextBundle := postgresSessionTokenBundle(t, current.Add(time.Hour), "rotation-new-access", "rotation-new-refresh")
	rotation, err := reconstructed.Rotate(ctx, baseStore, rotationCurrent, rotationRequest, nextBundle, policy)
	if err != nil || rotation.PreviousCleanupPending {
		t.Fatalf("rotation=%+v error=%v", rotation, err)
	}
	nextAuthority := webaccess.CustodyAuthority{OrganizationID: organizationID,
		SessionKey: rotation.Next.Key, ProviderID: rotation.Next.ProviderID}
	if err := reconstructed.Validate(ctx, nextAuthority, rotation.Next.CustodyReference); err != nil {
		t.Fatal(err)
	}
	if err := reconstructed.Validate(ctx, rotationAuthority, rotationReference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("rotated old custody remained valid: %v", err)
	}

	expiringAt := time.Now().UTC().Truncate(time.Microsecond)
	current = expiringAt
	expiringSession, _ := postgresSessionCustodyRecord(t, organizationID, expiringAt, webaccess.CustodyReference{})
	expiringAuthority := webaccess.CustodyAuthority{OrganizationID: organizationID,
		SessionKey: expiringSession.Key, ProviderID: expiringSession.ProviderID}
	expiringBundle := postgresSessionTokenBundle(t, expiringAt.Add(time.Minute), "expiring-access", "expiring-refresh")
	expiringReference, _ := reconstructed.Store(ctx, expiringAuthority, expiringBundle)
	expiringSession.CustodyReference = expiringReference
	if err := baseStore.Create(ctx, webaccess.CreateRequest{RequestID: "create-expiring-session", Record: expiringSession}, policy); err != nil {
		t.Fatal(err)
	}
	if err := reconstructed.Bind(ctx, expiringAuthority, expiringReference, expiringAt); err != nil {
		t.Fatal(err)
	}
	var reconcileFailures atomic.Int32
	reconcileErrors := make(chan error, 10)
	for range 10 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := reconstructed.ReconcileExpired(ctx, expiringBundle.ExpiresAt, 10); err != nil {
				reconcileFailures.Add(1)
				reconcileErrors <- err
			}
		}()
	}
	wait.Wait()
	close(reconcileErrors)
	if reconcileFailures.Load() != 0 {
		t.Fatalf("concurrent reconciliation failures=%d first=%v", reconcileFailures.Load(), <-reconcileErrors)
	}
	if err := reconstructed.Validate(ctx, expiringAuthority, expiringReference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("expired custody remained valid: %v", err)
	}

	if err := baseStore.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE web_session_token_custody SET provider_id='substituted'
			WHERE organization_id=$1 AND session_digest=$2`, organizationID, expiringSession.Key.Value)
		return err
	}); err == nil {
		t.Fatal("immutable session custody authority was updated")
	}
	if err := baseStore.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM web_session_token_custody
			WHERE organization_id=$1 AND session_digest=$2`, organizationID, expiringSession.Key.Value)
		return err
	}); err == nil {
		t.Fatal("application deleted session custody history")
	}
	for _, forbidden := range []string{"access_token", "refresh_token", "id_token", "token_body", "cookie_value", "authorization_code", "saml_response", "client_secret", "password", "private_key"} {
		var count int
		if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns
			WHERE table_schema='public' AND table_name='web_session_token_custody' AND column_name=$1`, forbidden).Scan(&count); err != nil || count != 0 {
			t.Fatalf("forbidden column=%s count=%d error=%v", forbidden, count, err)
		}
	}
}

func TestPostgresProductionSessionTokenCustodyFreshInstall(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	if dsn == "" {
		t.Skip("set PostgreSQL integration administrator DSN")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, dsn)
	defer admin.Close()
	name, err := randomID("pqc-session-custody-fresh-")
	if err != nil {
		t.Fatal(err)
	}
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("create isolated session-custody database failed")
	}
	configuration, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("parse session-custody database configuration failed")
	}
	configuration.Database = name
	database := stdlib.OpenDB(*configuration)
	defer func() {
		database.Close()
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if _, err := admin.ExecContext(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Errorf("drop isolated session-custody database failed: %s", name)
		}
	}()
	if err := ApplyMigrations(ctx, database); err != nil {
		t.Fatal(err)
	}
	var table string
	var migrations, forcedRLS int
	if err := database.QueryRowContext(ctx, `SELECT to_regclass('public.web_session_token_custody')::text`).Scan(&table); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations
		WHERE version IN ('084_production_session_token_custody.sql','085_session_token_custody_reconciliation_index.sql')`).Scan(&migrations); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRowContext(ctx, `SELECT count(*) FROM pg_class WHERE oid='web_session_token_custody'::regclass
		AND relrowsecurity AND relforcerowsecurity`).Scan(&forcedRLS); err != nil {
		t.Fatal(err)
	}
	if table != "web_session_token_custody" || migrations != 2 || forcedRLS != 1 {
		t.Fatalf("table=%s migrations=%d forced_rls=%d", table, migrations, forcedRLS)
	}
}

func postgresSessionCustodyRecord(t *testing.T, organizationID string, now time.Time,
	reference webaccess.CustodyReference) (webaccess.SessionRecord, webaccess.OpaqueValue) {
	t.Helper()
	cookie, key, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	_, csrf, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	return webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: key, CSRF: csrf,
		OrganizationID: organizationID, Subject: "user-001", ProviderID: "oidc-main",
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, Strength: webaccess.StrengthAAL2,
		State: webaccess.SessionActive, CustodyReference: reference, AuthenticatedAt: now, IssuedAt: now,
		LastSeenAt: now, IdleExpiresAt: now.Add(30 * time.Minute), AbsoluteExpiresAt: now.Add(8 * time.Hour),
		RevocationVersion: 1, Version: 1}, cookie
}
func postgresSessionTokenBundle(t *testing.T, expiresAt time.Time, accessValue, refreshValue string) webaccess.TokenBundle {
	t.Helper()
	access, _ := webaccess.NewSensitiveValue(accessValue)
	refresh, _ := webaccess.NewSensitiveValue(refreshValue)
	return webaccess.TokenBundle{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
		Scopes: []string{"openid", "profile"}, ExpiresAt: expiresAt}
}
func postgresSessionMaterialAuthorityEqual(first, second webaccess.SessionTokenMaterialAuthority) bool {
	return first.Scope == second.Scope && first.Session == second.Session && first.TokenType == second.TokenType &&
		first.TokenExpiresAt.Equal(second.TokenExpiresAt) && strings.Join(first.Scopes, "\x00") == strings.Join(second.Scopes, "\x00")
}

var _ webaccess.SessionTokenMaterialCustody = (*postgresSessionMaterialFixture)(nil)
