//go:build postgres_integration

package postgres

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresWebSessionLifecycle(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	adminDB := openIntegrationDB(t, ctx, adminDSN)
	t.Cleanup(func() { adminDB.Close() })
	if err := ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openIntegrationDB(t, ctx, appDSN)
	t.Cleanup(func() { appDB.Close() })
	store, err := New(appDB)
	if err != nil {
		t.Fatal(err)
	}
	organizationID, _ := randomID("web-session-")
	otherID, _ := randomID("web-session-other-")
	for _, id := range []string{organizationID, otherID} {
		id := id
		t.Cleanup(func() { cleanupIntegrationOrganization(t, adminDB, id) })
		if err := store.UpsertOrganization(ctx, Organization{ID: id, Name: "Web Session Integration"}); err != nil {
			t.Fatal(err)
		}
	}
	_, key, err := webaccess.IssueCorrelation(webaccess.PurposeSession)
	if err != nil {
		t.Fatal(err)
	}
	_, csrf, err := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	policy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: key, CSRF: csrf, OrganizationID: organizationID, Subject: "user-001", ProviderID: "oidc-main", Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, Strength: webaccess.StrengthAAL2, State: webaccess.SessionActive, CustodyReference: webaccess.CustodyReference{Adapter: "development-memory", Value: "memory://session/ref-001", Version: 1}, AuthenticatedAt: now, IssuedAt: now, LastSeenAt: now, IdleExpiresAt: now.Add(30 * time.Minute), AbsoluteExpiresAt: now.Add(8 * time.Hour), RevocationVersion: 1, Version: 1}
	create := webaccess.CreateRequest{RequestID: "create-session-001", Record: record}
	if err := store.Create(ctx, create, policy); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, create, policy); err != nil {
		t.Fatalf("exact create retry: %v", err)
	}
	changed := create
	changed.Record.ProviderID = "oidc-substituted"
	if err := store.Create(ctx, changed, policy); !errors.Is(err, webaccess.ErrConflict) {
		t.Fatalf("changed create replay error=%v", err)
	}
	located, err := store.Locate(ctx, key)
	if err != nil || located != organizationID {
		t.Fatalf("located=%q error=%v", located, err)
	}
	loaded, err := store.Load(ctx, organizationID, key)
	if err != nil || webaccess.ValidateSessionForUse(loaded, policy, now.Add(time.Minute), 1) != nil {
		t.Fatalf("loaded=%+v error=%v", loaded, err)
	}
	if _, err := store.Load(ctx, otherID, key); !errors.Is(err, webaccess.ErrNotFound) {
		t.Fatalf("cross-tenant load error=%v", err)
	}
	_, nextKey, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	next := record.DefensiveCopy()
	next.Key, next.Version = nextKey, 2
	next.IssuedAt, next.LastSeenAt = now.Add(2*time.Minute), now.Add(2*time.Minute)
	next.IdleExpiresAt, next.AbsoluteExpiresAt = next.IssuedAt.Add(policy.IdleTTL), next.IssuedAt.Add(policy.AbsoluteTTL)
	next.CustodyReference = webaccess.CustodyReference{Adapter: "development-memory", Value: "memory://session/ref-002", Version: 1}
	_, next.CSRF, _ = webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	rotate := webaccess.RotationRequest{RequestID: "rotate-session-001", ExpectedVersion: 1, RequestedAt: next.IssuedAt, Next: next}
	if err := store.Rotate(ctx, organizationID, key, rotate, policy); err != nil {
		t.Fatal(err)
	}
	if err := store.Rotate(ctx, organizationID, key, rotate, policy); err != nil {
		t.Fatalf("exact rotate retry: %v", err)
	}
	old, _ := store.Load(ctx, organizationID, key)
	if old.State != webaccess.SessionRevoked {
		t.Fatalf("old state=%s", old.State)
	}
	current, err := store.Load(ctx, organizationID, nextKey)
	if err != nil || current.State != webaccess.SessionActive {
		t.Fatalf("current=%+v error=%v", current, err)
	}
	revokeAt := next.IssuedAt.Add(time.Minute)
	revoke := webaccess.RevocationRequest{RequestID: "revoke-session-001", ExpectedVersion: 2, Reason: webaccess.RevocationUserLogout, RequestedAt: revokeAt}
	revoked, err := store.Revoke(ctx, organizationID, nextKey, revoke, policy)
	if err != nil || revoked.State != webaccess.SessionRevoked || revoked.RevocationVersion != 2 {
		t.Fatalf("revoked=%+v error=%v", revoked, err)
	}
	retry, err := store.Revoke(ctx, organizationID, nextKey, revoke, policy)
	if err != nil || retry.Version != revoked.Version {
		t.Fatalf("revoke retry=%+v error=%v", retry, err)
	}
}
