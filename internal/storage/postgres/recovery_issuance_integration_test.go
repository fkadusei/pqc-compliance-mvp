//go:build postgres_integration

package postgres

import (
	"context"
	"github.com/example/pqcscan/internal/recoveryissuance"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPostgresRecoveryIssuanceLifecycle(t *testing.T) {
	adminDSN, appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN")), strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openIntegrationDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := New(app)
	org, _ := randomID("issuance-")
	defer cleanupIntegrationOrganization(t, admin, org)
	if err := store.UpsertOrganization(ctx, Organization{ID: org, Name: "Issuance"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	r := recoveryissuance.Record{SchemaVersion: recoveryissuance.SchemaVersion, OrganizationID: org, RequestID: "request-1", AccountID: "account-1", State: recoveryissuance.Authorized, Version: 1}
	if err := store.CreateRecoveryIssuance(ctx, r, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	for _, state := range []recoveryissuance.State{recoveryissuance.FilePublished, recoveryissuance.RecoveryActivated, recoveryissuance.Retrieved, recoveryissuance.Deleted, recoveryissuance.Closed} {
		n := r
		n.State = state
		n.Version++
		if state == recoveryissuance.Closed {
			n.Outcome = recoveryissuance.OutcomeSuccess
		}
		if err := store.TransitionRecoveryIssuance(ctx, r, n, now.Add(time.Duration(n.Version)*time.Second)); err != nil {
			t.Fatal(err)
		}
		r = n
	}
	var events int
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM recovery_issuance_events WHERE organization_id=$1`, org).Scan(&events); err != nil || events != 6 {
		t.Fatalf("events=%d err=%v", events, err)
	}
	failure := recoveryissuance.Record{SchemaVersion: recoveryissuance.SchemaVersion, OrganizationID: org, RequestID: "request-expired", AccountID: "account-2", State: recoveryissuance.Authorized, Version: 1}
	if err := store.CreateRecoveryIssuance(ctx, failure, now.Add(time.Minute), now); err != nil {
		t.Fatal(err)
	}
	for _, state := range []recoveryissuance.State{recoveryissuance.CleanupRequired, recoveryissuance.Deleted, recoveryissuance.Closed} {
		next := failure
		next.State = state
		next.Version++
		if state == recoveryissuance.Closed {
			next.Outcome = recoveryissuance.OutcomeExpired
		}
		if err := store.TransitionRecoveryIssuance(ctx, failure, next, now.Add(time.Duration(next.Version)*time.Second)); err != nil {
			t.Fatal(err)
		}
		failure = next
	}
}
