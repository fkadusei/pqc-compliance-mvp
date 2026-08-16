//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/dispatch"
	"github.com/example/pqcscan/internal/execution"
)

func TestPostgresGovernedDispatch(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PQC_POSTGRES_ADMIN_TEST_DSN and PQC_POSTGRES_APP_TEST_DSN to run PostgreSQL integration tests")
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
	organizationID, err := randomID("dispatch-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupIntegrationOrganization(t, adminDB, organizationID) })
	now := time.Date(2026, time.August, 15, 18, 0, 0, 0, time.UTC)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Dispatch Integration"}); err != nil {
		t.Fatal(err)
	}
	profile := integrationPolicyProfile(organizationID, now)
	if _, err := store.RegisterPolicyProfile(ctx, organizationID, "admin-001", profile); err != nil {
		t.Fatal(err)
	}

	asset := dispatchAsset("payments-api")
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	config := dispatchConfig(asset.ID, profile.ID, profile.Version)
	record, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001", config)
	if err != nil || !strings.HasPrefix(record.Digest, "sha3-384:") {
		t.Fatalf("register config=%+v error=%v", record, err)
	}
	retry, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-999", config)
	if err != nil || retry.Digest != record.Digest || retry.CreatedBy != record.CreatedBy || !retry.CreatedAt.Equal(record.CreatedAt) {
		t.Fatalf("config retry=%+v error=%v", retry, err)
	}
	changed := config
	changed.ExecutionMode = execution.ExecutionConnector
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001", changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed immutable config error=%v", err)
	}
	gap := config
	gap.Version = 3
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001", gap); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("version gap error=%v", err)
	}

	firstCommit := strings.Repeat("a", 40)
	acceptDispatchObservation(t, ctx, store, organizationID, asset.ID, now, "event-001", "delivery-001", firstCommit)
	first, err := store.DispatchNextScanIntent(ctx, organizationID, now.Add(2*time.Minute))
	if err != nil || first.State != dispatch.OutcomeJobCreated || first.JobID == "" || first.RejectionCode != "" {
		t.Fatalf("first dispatch=%+v error=%v", first, err)
	}
	assertDispatchedJob(t, ctx, appDB, organizationID, first, asset, firstCommit)
	if _, err := store.DispatchNextScanIntent(ctx, organizationID, now.Add(3*time.Minute)); !errors.Is(err, ErrNoScanIntentAvailable) {
		t.Fatalf("empty dispatch error=%v", err)
	}

	secondCommit := strings.Repeat("b", 40)
	acceptDispatchObservation(t, ctx, store, organizationID, asset.ID, now.Add(3*time.Minute), "event-002", "delivery-002", secondCommit)
	second, err := store.DispatchNextScanIntent(ctx, organizationID, now.Add(4*time.Minute))
	if err != nil || second.State != dispatch.OutcomeJobCreated || second.JobID == first.JobID {
		t.Fatalf("changed-state dispatch=%+v error=%v", second, err)
	}
	acceptDispatchObservation(t, ctx, store, organizationID, asset.ID, now.Add(5*time.Minute), "event-003", "delivery-003", firstCommit)
	duplicate, err := store.DispatchNextScanIntent(ctx, organizationID, now.Add(6*time.Minute))
	if err != nil || duplicate.State != dispatch.OutcomeRejected || duplicate.RejectionCode != dispatch.RejectDuplicateScanJob || duplicate.JobID != "" {
		t.Fatalf("duplicate dispatch=%+v error=%v", duplicate, err)
	}

	ungoverned := dispatchAsset("ungoverned-repo")
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", ungoverned); err != nil {
		t.Fatal(err)
	}
	acceptDispatchObservation(t, ctx, store, organizationID, ungoverned.ID, now.Add(7*time.Minute), "event-004", "delivery-004", strings.Repeat("c", 40))
	rejected, err := store.DispatchNextScanIntent(ctx, organizationID, now.Add(8*time.Minute))
	if err != nil || rejected.RejectionCode != dispatch.RejectConfigNotFound {
		t.Fatalf("missing-config dispatch=%+v error=%v", rejected, err)
	}
	testGovernedDispatchRejections(t, ctx, store, organizationID, profile.ID, profile.Version, now.Add(10*time.Minute))

	testConcurrentGovernedDispatch(t, ctx, store, organizationID, profile.ID, profile.Version, now.Add(30*time.Minute))
	testDispatchRecovery(t, ctx, store, appDB, organizationID, profile.ID, profile.Version, now.Add(40*time.Minute))
	assertDispatchRuntimeImmutability(t, ctx, appDB, organizationID)
	assertTenantDefaultDeny(t, ctx, appDB, organizationID)
}

func testDispatchRecovery(t *testing.T, ctx context.Context, store *Store, db *sql.DB, organizationID, profileID, profileVersion string, now time.Time) {
	t.Helper()
	autoAsset := dispatchAsset("automatic-recovery-repo")
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", autoAsset); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001", dispatchConfig(autoAsset.ID, profileID, profileVersion)); err != nil {
		t.Fatal(err)
	}
	autoAccepted := acceptDispatchObservation(t, ctx, store, organizationID, autoAsset.ID, now,
		"automatic-recovery-event", "automatic-recovery-delivery", strings.Repeat("e", 40))
	autoAsset.Type = "tls-endpoint"
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", autoAsset); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DispatchNextScanIntent(ctx, organizationID, now.Add(2*time.Minute)); !errors.Is(err, ErrDispatchRetryScheduled) {
		t.Fatalf("unexpected internal dispatch failure was not converted to bounded recovery: %v", err)
	}
	var automaticAttempts int
	if err := withTenantQuery(ctx, db, organizationID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM discovery_dispatch_attempts
			WHERE organization_id=$1 AND observation_digest=$2 AND disposition='RETRY_SCHEDULED'`,
			organizationID, autoAccepted.Intent.ObservationDigest).Scan(&automaticAttempts)
	}); err != nil {
		t.Fatal(err)
	}
	if automaticAttempts != 1 {
		t.Fatalf("automatic dispatch recovery attempts=%d want=1", automaticAttempts)
	}

	asset := dispatchAsset("recovery-repo")
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	accepted := acceptDispatchObservation(t, ctx, store, organizationID, asset.ID, now,
		"recovery-event", "recovery-delivery", strings.Repeat("f", 40))
	policy := dispatch.RecoveryPolicy{MaxAttempts: 3, BaseDelay: 5 * time.Second, MaxDelay: 20 * time.Second}
	first, dead, err := store.RecordDispatchFailure(ctx, organizationID, accepted.Intent.ObservationDigest, now.Add(time.Minute), policy)
	if err != nil || dead != nil || first.Number != 1 || first.Disposition != dispatch.AttemptRetryScheduled ||
		first.NextAttemptAt == nil || !first.NextAttemptAt.Equal(now.Add(time.Minute+5*time.Second)) {
		t.Fatalf("first recovery=%+v dead=%+v error=%v", first, dead, err)
	}
	if _, err := store.DispatchNextScanIntent(ctx, organizationID, now.Add(time.Minute+4*time.Second)); !errors.Is(err, ErrNoScanIntentAvailable) {
		t.Fatalf("retry was eligible before durable schedule: %v", err)
	}
	second, dead, err := store.RecordDispatchFailure(ctx, organizationID, accepted.Intent.ObservationDigest, now.Add(2*time.Minute), policy)
	if err != nil || dead != nil || second.Number != 2 || second.Disposition != dispatch.AttemptRetryScheduled {
		t.Fatalf("second recovery=%+v dead=%+v error=%v", second, dead, err)
	}
	third, dead, err := store.RecordDispatchFailure(ctx, organizationID, accepted.Intent.ObservationDigest, now.Add(3*time.Minute), policy)
	if err != nil || dead == nil || third.Number != 3 || third.Disposition != dispatch.AttemptDeadLettered ||
		dead.State != dispatch.OutcomeDeadLettered || dead.RejectionCode != dispatch.RejectDispatchRetryExhausted {
		t.Fatalf("final recovery=%+v dead=%+v error=%v", third, dead, err)
	}
	if _, _, err := store.RecordDispatchFailure(ctx, organizationID, accepted.Intent.ObservationDigest, now.Add(4*time.Minute), policy); !errors.Is(err, ErrNoScanIntentAvailable) {
		t.Fatalf("dead-lettered intent accepted another attempt: %v", err)
	}
	if err := withTenantQuery(ctx, db, organizationID, func(tx *sql.Tx) error {
		var attempts, outcomes int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM discovery_dispatch_attempts
			WHERE organization_id=$1 AND observation_digest=$2`, organizationID, accepted.Intent.ObservationDigest).Scan(&attempts); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM discovery_scan_dispatches
			WHERE organization_id=$1 AND observation_digest=$2 AND state='DEAD_LETTERED'`, organizationID, accepted.Intent.ObservationDigest).Scan(&outcomes); err != nil {
			return err
		}
		if attempts != 3 || outcomes != 1 {
			return fmt.Errorf("attempts=%d dead_letter_outcomes=%d", attempts, outcomes)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func testGovernedDispatchRejections(t *testing.T, ctx context.Context, store *Store, organizationID, profileID, profileVersion string, now time.Time) {
	t.Helper()
	tests := []struct {
		assetID string
		code    dispatch.RejectionCode
		mutate  func(*dispatch.Config)
	}{
		{"disabled-repo", dispatch.RejectConfigDisabled, func(config *dispatch.Config) { config.Enabled = false }},
		{"unauthorized-target", dispatch.RejectTargetNotAuthorized, func(config *dispatch.Config) { config.Repository.Ref = "refs/tags/v1.0.0" }},
		{"incompatible-policy", dispatch.RejectPolicyIncompatible, func(config *dispatch.Config) { config.EngineVersion = "0.24.0" }},
	}
	for index, test := range tests {
		asset := dispatchAsset(test.assetID)
		if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
			t.Fatal(err)
		}
		config := dispatchConfig(asset.ID, profileID, profileVersion)
		test.mutate(&config)
		if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001", config); err != nil {
			t.Fatal(err)
		}
		observedAt := now.Add(time.Duration(index*3) * time.Minute)
		acceptDispatchObservation(t, ctx, store, organizationID, asset.ID, observedAt,
			fmt.Sprintf("rejection-event-%d", index), fmt.Sprintf("rejection-delivery-%d", index), strings.Repeat(fmt.Sprintf("%x", index+4), 40))
		outcome, err := store.DispatchNextScanIntent(ctx, organizationID, observedAt.Add(2*time.Minute))
		if err != nil || outcome.State != dispatch.OutcomeRejected || outcome.RejectionCode != test.code {
			t.Fatalf("%s outcome=%+v error=%v", test.assetID, outcome, err)
		}
	}

	futureProfile := integrationPolicyProfile(organizationID, now.Add(24*time.Hour))
	futureProfile.ID = organizationID + ".future-baseline"
	futureProfile.Name = "Future integration cryptographic baseline"
	if _, err := store.RegisterPolicyProfile(ctx, organizationID, "admin-001", futureProfile); err != nil {
		t.Fatal(err)
	}
	asset := dispatchAsset("inactive-policy")
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001", dispatchConfig(asset.ID, futureProfile.ID, futureProfile.Version)); err != nil {
		t.Fatal(err)
	}
	acceptDispatchObservation(t, ctx, store, organizationID, asset.ID, now.Add(12*time.Minute),
		"rejection-event-inactive", "rejection-delivery-inactive", strings.Repeat("8", 40))
	outcome, err := store.DispatchNextScanIntent(ctx, organizationID, now.Add(14*time.Minute))
	if err != nil || outcome.State != dispatch.OutcomeRejected || outcome.RejectionCode != dispatch.RejectPolicyInactive {
		t.Fatalf("inactive policy outcome=%+v error=%v", outcome, err)
	}
}

func dispatchAsset(id string) execution.AssetContext {
	return execution.AssetContext{ID: id, Name: id, Type: "repository", Platform: "Kubernetes",
		Owner: execution.OwnerSnapshot{DirectoryID: "owner-001", Name: "Alex Morgan", Email: "alex@example.com", Team: "Platform"}}
}

func dispatchConfig(assetID, profileID, profileVersion string) dispatch.Config {
	return dispatch.Config{SchemaVersion: dispatch.ConfigSchemaVersion, AssetID: assetID, Version: 1, Enabled: true,
		Repository: dispatch.RepositoryAuthority{IntegrationID: "github-app-001", RepositoryID: "example/" + assetID, Ref: "refs/heads/main"},
		Policy:     dispatch.PolicySelection{ProfileID: profileID, ProfileVersion: profileVersion},
		Ruleset:    execution.RulesetRef{Name: "pqcscan-default", Version: "1.0.0", Digest: integrationDigest},
		Evidence:   execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}, ExecutionMode: execution.ExecutionManaged,
		EngineVersion: "0.23.0", ReportSchemaVersion: "1.4.0", DeadlineSeconds: 900}
}

func acceptDispatchObservation(t *testing.T, ctx context.Context, store *Store, organizationID, assetID string, observedAt time.Time, eventID, deliveryID, commit string) discovery.DurableAcceptance {
	t.Helper()
	observation := discovery.Observation{SchemaVersion: discovery.ObservationSchemaVersion, ObservationID: eventID,
		OrganizationID: organizationID, AssetID: assetID,
		Source:     discovery.ObservationSource{Kind: "repository-webhook", IntegrationID: "github-app-001", DeliveryID: deliveryID},
		Target:     discovery.RepositoryTarget{Kind: "repository", RepositoryID: "example/" + assetID, Ref: "refs/heads/main", CommitSHA: commit},
		ObservedAt: observedAt}
	accepted, err := store.AcceptAssetObservation(ctx, organizationID, observation, observedAt.Add(time.Minute))
	if err != nil || accepted.Intent == nil {
		t.Fatalf("accept dispatch observation=%+v error=%v", accepted, err)
	}
	return accepted
}

func assertDispatchedJob(t *testing.T, ctx context.Context, db *sql.DB, organizationID string, outcome dispatch.Outcome, asset execution.AssetContext, commit string) {
	t.Helper()
	if err := withTenantQuery(ctx, db, organizationID, func(tx *sql.Tx) error {
		var body []byte
		if err := tx.QueryRowContext(ctx, `SELECT job_json FROM scan_jobs WHERE organization_id=$1 AND id=$2`, organizationID, outcome.JobID).Scan(&body); err != nil {
			return err
		}
		job, err := execution.ParseJob(body)
		if err != nil {
			return err
		}
		if job.Asset != asset || job.RequestedBy != dispatch.SystemActorID || job.Target.Repository == nil || job.Target.Repository.CommitSHA != commit {
			return fmt.Errorf("job does not retain governed snapshot: %+v", job)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func testConcurrentGovernedDispatch(t *testing.T, ctx context.Context, store *Store, organizationID, profileID, profileVersion string, now time.Time) {
	t.Helper()
	for index, assetID := range []string{"concurrent-a", "concurrent-b"} {
		asset := dispatchAsset(assetID)
		if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
			t.Fatal(err)
		}
		if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001", dispatchConfig(assetID, profileID, profileVersion)); err != nil {
			t.Fatal(err)
		}
		acceptDispatchObservation(t, ctx, store, organizationID, assetID, now.Add(time.Duration(index)*time.Minute),
			fmt.Sprintf("concurrent-event-%d", index), fmt.Sprintf("concurrent-delivery-%d", index), strings.Repeat(fmt.Sprintf("%x", index+13), 40))
	}
	results := make(chan dispatch.Outcome, 2)
	errorsFound := make(chan error, 2)
	var group sync.WaitGroup
	for range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			outcome, err := store.DispatchNextScanIntent(ctx, organizationID, now.Add(5*time.Minute))
			if err != nil {
				errorsFound <- err
				return
			}
			results <- outcome
		}()
	}
	group.Wait()
	close(results)
	close(errorsFound)
	for err := range errorsFound {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for outcome := range results {
		if outcome.State != dispatch.OutcomeJobCreated || seen[outcome.JobID] {
			t.Fatalf("invalid concurrent outcome=%+v", outcome)
		}
		seen[outcome.JobID] = true
	}
	if len(seen) != 2 {
		t.Fatalf("concurrent dispatch created %d jobs", len(seen))
	}
}

func assertDispatchRuntimeImmutability(t *testing.T, ctx context.Context, db *sql.DB, organizationID string) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE discovery_scan_dispatches SET state='REJECTED' WHERE organization_id=$1`, organizationID); err == nil {
		t.Fatal("runtime role updated immutable dispatch outcomes")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE discovery_dispatch_configs SET enabled=false WHERE organization_id=$1`, organizationID); err == nil {
		t.Fatal("runtime role updated immutable dispatch config")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE discovery_dispatch_attempts SET disposition='DEAD_LETTERED' WHERE organization_id=$1`, organizationID); err == nil {
		t.Fatal("runtime role updated immutable dispatch attempts")
	}
}
