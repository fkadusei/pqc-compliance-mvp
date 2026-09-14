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

	authintent "github.com/example/pqcscan/internal/authintent/production"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type postgresIntentCustodyFixture struct {
	mu     sync.Mutex
	values map[string]webaccess.AuthenticationIntentMaterial
}

func newPostgresIntentCustodyFixture() *postgresIntentCustodyFixture {
	return &postgresIntentCustodyFixture{values: map[string]webaccess.AuthenticationIntentMaterial{}}
}
func (*postgresIntentCustodyFixture) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-postgres-test-intent-custody", Class: webaccess.ClassProduction}
}
func (custody *postgresIntentCustodyFixture) Put(_ context.Context,
	authority webaccess.AuthenticationIntentMaterialAuthority, reference webaccess.AuthenticationIntentCustodyReference,
	material webaccess.AuthenticationIntentMaterial) error {
	custody.mu.Lock()
	defer custody.mu.Unlock()
	if webaccess.ValidateAuthenticationIntentMaterial(material, authority) != nil || reference.Adapter != custody.Descriptor().Name {
		return webaccess.ErrInvalidContract
	}
	if _, exists := custody.values[reference.Value]; exists {
		return webaccess.ErrConflict
	}
	custody.values[reference.Value] = material
	return nil
}
func (custody *postgresIntentCustodyFixture) Take(_ context.Context,
	_ webaccess.AuthenticationIntentMaterialAuthority, reference webaccess.AuthenticationIntentCustodyReference) (webaccess.AuthenticationIntentMaterial, error) {
	custody.mu.Lock()
	defer custody.mu.Unlock()
	material, exists := custody.values[reference.Value]
	if !exists {
		return webaccess.AuthenticationIntentMaterial{}, webaccess.ErrNotFound
	}
	delete(custody.values, reference.Value)
	return material, nil
}
func (custody *postgresIntentCustodyFixture) Delete(_ context.Context,
	_ webaccess.AuthenticationIntentMaterialAuthority, reference webaccess.AuthenticationIntentCustodyReference) error {
	custody.mu.Lock()
	defer custody.mu.Unlock()
	if _, exists := custody.values[reference.Value]; !exists {
		return webaccess.ErrNotFound
	}
	delete(custody.values, reference.Value)
	return nil
}

func TestPostgresProductionAuthenticationIntentCustody(t *testing.T) {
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
	organizationID, _ := randomID("production-auth-intents-")
	otherOrganizationID, _ := randomID("production-auth-intents-other-")
	defer cleanupIntegrationOrganization(t, admin, organizationID)
	defer cleanupIntegrationOrganization(t, admin, otherOrganizationID)
	if err := baseStore.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Production authentication intents"}); err != nil {
		t.Fatal(err)
	}
	if err := baseStore.UpsertOrganization(ctx, Organization{ID: otherOrganizationID, Name: "Other authentication intents"}); err != nil {
		t.Fatal(err)
	}
	scope := webaccess.AuthenticationIntentScope{SchemaVersion: webaccess.SchemaVersion, OrganizationID: organizationID,
		AccessPlane: webaccess.AuthenticationPlaneUser, BrowserOrigin: "https://users.example.test", ProviderID: "oidc-main"}
	ledger, err := NewProductionAuthenticationIntentLedger(baseStore, scope)
	if err != nil {
		t.Fatal(err)
	}
	custody := newPostgresIntentCustodyFixture()
	now := time.Now().UTC().Truncate(time.Microsecond)
	current := now
	intentStore, err := authintent.New(ledger, custody, func() time.Time { return current }, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	intent, binding := postgresAuthenticationIntent(t, now, "login-postgres-001")
	if err := intentStore.Put(ctx, intent); err != nil {
		t.Fatal(err)
	}
	var durable, state, adapter string
	if err := baseStore.withTenantTx(ctx, organizationID, 0, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT row_to_json(i)::text,state,custody_adapter FROM web_authentication_intents i
			WHERE organization_id=$1 AND state_digest=$2`, organizationID, intent.StateDigest.Value).Scan(&durable, &state, &adapter)
	}); err != nil {
		t.Fatal(err)
	}
	if state != string(authintent.StateReady) || adapter != custody.Descriptor().Name {
		t.Fatalf("state=%s adapter=%s", state, adapter)
	}
	for _, secret := range []string{intent.State.Reveal(), intent.Nonce.Reveal(), intent.CodeVerifier.Reveal(), binding.Reveal()} {
		if strings.Contains(durable, secret) {
			t.Fatal("PostgreSQL authentication-intent row contains confidential material")
		}
	}
	otherScope := scope
	otherScope.OrganizationID = otherOrganizationID
	otherLedger, _ := NewProductionAuthenticationIntentLedger(baseStore, otherScope)
	otherStore, _ := authintent.New(otherLedger, custody, func() time.Time { return current.Add(time.Minute) }, 3*time.Second)
	if _, err := otherStore.Consume(ctx, intent.State, binding, current.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("cross-tenant consume error=%v", err)
	}
	reconstructedLedger, _ := NewProductionAuthenticationIntentLedger(baseStore, scope)
	reconstructed, _ := authintent.New(reconstructedLedger, custody, func() time.Time { return current.Add(time.Minute) }, 3*time.Second)
	wrongBinding, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	if _, err := reconstructed.Consume(ctx, intent.State, wrongBinding, current.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong-binding error=%v", err)
	}
	var winners atomic.Int32
	var wait sync.WaitGroup
	for range 20 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := reconstructed.Consume(ctx, intent.State, binding, current.Add(time.Minute)); err == nil {
				winners.Add(1)
			}
		}()
	}
	wait.Wait()
	if winners.Load() != 1 {
		t.Fatalf("concurrent PostgreSQL callback winners=%d", winners.Load())
	}
	var closed, closure string
	var auditCount int
	if err := baseStore.withTenantTx(ctx, organizationID, 0, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT state,closure_code FROM web_authentication_intents
			WHERE organization_id=$1 AND state_digest=$2`, organizationID, intent.StateDigest.Value).Scan(&closed, &closure); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1
			AND object_type='web_authentication_intent' AND object_id=$2`, organizationID, intent.RequestID).Scan(&auditCount)
	}); err != nil {
		t.Fatal(err)
	}
	if closed != string(authintent.StateClosed) || closure != string(authintent.ClosureConsumed) || auditCount != 4 {
		t.Fatalf("state=%s closure=%s audits=%d", closed, closure, auditCount)
	}

	expiringAt := time.Now().UTC().Truncate(time.Microsecond)
	expiring, _ := postgresAuthenticationIntent(t, expiringAt, "login-postgres-expiring")
	current = expiring.RequestedAt
	if err := intentStore.Put(ctx, expiring); err != nil {
		t.Fatal(err)
	}
	reconcileAt := expiring.ExpiresAt
	var reconciliationFailures atomic.Int32
	for range 10 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := reconstructed.ReconcileExpired(ctx, reconcileAt, 10); err != nil {
				reconciliationFailures.Add(1)
			}
		}()
	}
	wait.Wait()
	if reconciliationFailures.Load() != 0 {
		t.Fatalf("concurrent PostgreSQL reconciliation failures=%d", reconciliationFailures.Load())
	}
	var expiredState, expiredClosure string
	if err := baseStore.withTenantTx(ctx, organizationID, 0, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT state,closure_code FROM web_authentication_intents
			WHERE organization_id=$1 AND state_digest=$2`, organizationID, expiring.StateDigest.Value).Scan(&expiredState, &expiredClosure)
	}); err != nil {
		t.Fatal(err)
	}
	if expiredState != string(authintent.StateClosed) || expiredClosure != string(authintent.ClosureExpired) {
		t.Fatalf("expired state=%s closure=%s", expiredState, expiredClosure)
	}

	if err := baseStore.withTenantTx(ctx, organizationID, 0, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE web_authentication_intents SET provider_id='substituted'
			WHERE organization_id=$1 AND state_digest=$2`, organizationID, expiring.StateDigest.Value)
		return err
	}); err == nil {
		t.Fatal("immutable authentication-intent authority was updated")
	}
	if err := baseStore.withTenantTx(ctx, organizationID, 0, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM web_authentication_intents
			WHERE organization_id=$1 AND state_digest=$2`, organizationID, expiring.StateDigest.Value)
		return err
	}); err == nil {
		t.Fatal("application deleted authentication-intent history")
	}
	for _, forbidden := range []string{"authorization_code", "saml_response", "nonce_body", "pkce_verifier", "access_token", "refresh_token", "id_token", "password", "private_key"} {
		var count int
		if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns
			WHERE table_schema='public' AND table_name='web_authentication_intents' AND column_name=$1`, forbidden).Scan(&count); err != nil || count != 0 {
			t.Fatalf("forbidden column=%s count=%d error=%v", forbidden, count, err)
		}
	}
}

func TestPostgresProductionAuthenticationIntentFreshInstall(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	if dsn == "" {
		t.Skip("set PostgreSQL integration administrator DSN")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, dsn)
	defer admin.Close()
	name, err := randomID("pqc-auth-intent-fresh-")
	if err != nil {
		t.Fatal(err)
	}
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("create isolated authentication-intent database failed")
	}
	configuration, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("parse authentication-intent database configuration failed")
	}
	configuration.Database = name
	database := stdlib.OpenDB(*configuration)
	defer func() {
		database.Close()
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if _, err := admin.ExecContext(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Errorf("drop isolated authentication-intent database failed: %s", name)
		}
	}()
	if err := ApplyMigrations(ctx, database); err != nil {
		t.Fatal(err)
	}
	var table string
	var versions, forcedRLS int
	if err := database.QueryRowContext(ctx, `SELECT to_regclass('public.web_authentication_intents')::text`).Scan(&table); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations
		WHERE version IN ('082_production_authentication_intent_custody.sql','083_authentication_intent_reference_constraint.sql')`).Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRowContext(ctx, `SELECT count(*) FROM pg_class WHERE oid='web_authentication_intents'::regclass
		AND relrowsecurity AND relforcerowsecurity`).Scan(&forcedRLS); err != nil {
		t.Fatal(err)
	}
	if table != "web_authentication_intents" || versions != 2 || forcedRLS != 1 {
		t.Fatalf("table=%s migrations=%d forced_rls=%d", table, versions, forcedRLS)
	}
}

func postgresAuthenticationIntent(t *testing.T, now time.Time, requestID string) (webaccess.AuthenticationIntent, webaccess.OpaqueValue) {
	t.Helper()
	state, stateDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	nonce, nonceDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	binding, bindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	verifier, challenge, _ := webaccess.IssuePKCE()
	return webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: "oidc-main",
		RequestID: requestID, CallbackID: "oidc-callback", ReturnRouteID: "portfolio", State: state,
		StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest, LoginBinding: bindingDigest,
		CodeVerifier: verifier, CodeChallenge: challenge, RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}, binding
}

var _ webaccess.AuthenticationIntentMaterialCustody = (*postgresIntentCustodyFixture)(nil)
