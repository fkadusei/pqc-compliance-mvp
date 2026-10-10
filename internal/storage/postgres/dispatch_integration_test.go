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
	"github.com/example/pqcscan/internal/providerauth"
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
	store := creationIntegrationStore(t, ctx, adminDB, appDB, appDSN)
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

func TestPostgresScheduledDiscoveryLifecycle(t *testing.T) {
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
	store := creationIntegrationStore(t, ctx, adminDB, appDB, appDSN)
	organizationID, err := randomID("lifecycle-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupIntegrationOrganization(t, adminDB, organizationID) })
	now := time.Now().UTC().Truncate(time.Second)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Lifecycle Integration"}); err != nil {
		t.Fatal(err)
	}
	profile := integrationPolicyProfile(organizationID, now)
	if _, err := store.RegisterPolicyProfile(ctx, organizationID, "admin-001", profile); err != nil {
		t.Fatal(err)
	}
	asset := dispatchAsset("scheduled-repo")
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001", dispatchConfig(asset.ID, profile.ID, profile.Version)); err != nil {
		t.Fatal(err)
	}
	config := discovery.LifecycleConfig{SchemaVersion: discovery.LifecycleConfigSchemaVersion, AssetID: asset.ID, Version: 1,
		SourceKind: "repository-webhook", IntegrationID: "github-app-001", ScopeID: "scheduled-repo-main",
		CadenceSeconds: 3600, StaleAfterSeconds: 7200, MissingAfterSeconds: 21600}
	registered, err := store.RegisterDiscoveryLifecycleConfig(ctx, organizationID, "admin-001", config)
	if err != nil || !strings.HasPrefix(registered.Digest, "sha3-384:") {
		t.Fatalf("register lifecycle config=%+v error=%v", registered, err)
	}
	replay, err := store.RegisterDiscoveryLifecycleConfig(ctx, organizationID, "admin-999", config)
	if err != nil || replay.Digest != registered.Digest || replay.CreatedBy != registered.CreatedBy || !replay.CreatedAt.Equal(registered.CreatedAt) {
		t.Fatalf("lifecycle config replay=%+v error=%v", replay, err)
	}
	changed := config
	changed.ScopeID = "changed-scope"
	if _, err := store.RegisterDiscoveryLifecycleConfig(ctx, organizationID, "admin-001", changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed lifecycle config error=%v", err)
	}
	wrongIntegration := config
	wrongIntegration.Version = 2
	wrongIntegration.IntegrationID = "github-other"
	if _, err := store.RegisterDiscoveryLifecycleConfig(ctx, organizationID, "admin-001", wrongIntegration); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ungoverned lifecycle integration error=%v", err)
	}

	transitionAt := registered.CreatedAt.Add(time.Minute)
	results := make(chan discovery.LifecycleEventRecord, 2)
	errorsFound := make(chan error, 2)
	var group sync.WaitGroup
	for range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			record, err := store.ReconcileNextDiscoveryLifecycle(ctx, organizationID, transitionAt)
			if err != nil {
				errorsFound <- err
				return
			}
			results <- record
		}()
	}
	group.Wait()
	close(results)
	close(errorsFound)
	if len(results) != 1 || len(errorsFound) != 1 {
		t.Fatalf("concurrent lifecycle results=%d errors=%d", len(results), len(errorsFound))
	}
	awaiting := <-results
	if awaiting.Event.State != discovery.VisibilityAwaiting || awaiting.RecordedBy != discovery.LifecycleSystemActorID {
		t.Fatalf("awaiting=%+v", awaiting)
	}
	if err := <-errorsFound; !errors.Is(err, ErrNoLifecycleTransitionAvailable) {
		t.Fatalf("concurrent lifecycle loser error=%v", err)
	}
	if _, err := store.ReconcileNextDiscoveryLifecycle(ctx, organizationID, registered.CreatedAt.Add(time.Hour)); !errors.Is(err, ErrNoLifecycleTransitionAvailable) {
		t.Fatalf("unchanged lifecycle error=%v", err)
	}
	missingAt := registered.CreatedAt.Add(6 * time.Hour)
	missing, err := store.ReconcileNextDiscoveryLifecycle(ctx, organizationID, missingAt)
	if err != nil || missing.Event.State != discovery.VisibilityMissing || !missing.Event.EffectiveAt.Equal(missingAt) {
		t.Fatalf("missing=%+v error=%v", missing, err)
	}

	observedAt := registered.CreatedAt.Add(7 * time.Hour)
	accepted := acceptDispatchObservation(t, ctx, store, organizationID, asset.ID, observedAt,
		"lifecycle-event-001", "lifecycle-delivery-001", strings.Repeat("9", 40))
	current, err := store.ReconcileNextDiscoveryLifecycle(ctx, organizationID, observedAt.Add(time.Minute))
	if err != nil || current.Event.State != discovery.VisibilityCurrent {
		t.Fatalf("current recovery=%+v error=%v", current, err)
	}
	staleAt := observedAt.Add(2 * time.Hour)
	stale, err := store.ReconcileNextDiscoveryLifecycle(ctx, organizationID, staleAt)
	if err != nil || stale.Event.State != discovery.VisibilityStale || !stale.Event.EffectiveAt.Equal(staleAt) {
		t.Fatalf("stale=%+v error=%v", stale, err)
	}

	retiredAt := observedAt.Add(3 * time.Hour)
	request := discovery.RetirementRequest{SchemaVersion: discovery.RetirementSchemaVersion, RequestID: "retire-scheduled-001",
		AssetID: asset.ID, ReasonCode: discovery.RetirementDecommissioned, EffectiveAt: observedAt.Add(30 * time.Minute)}
	retired, err := store.RetireDiscoveryAsset(ctx, organizationID, "admin-001", request, retiredAt)
	if err != nil || retired.Event.State != discovery.VisibilityRetired || retired.Event.RetirementCode != request.ReasonCode {
		t.Fatalf("retired=%+v error=%v", retired, err)
	}
	retirementReplay, err := store.RetireDiscoveryAsset(ctx, organizationID, "admin-999", request, retiredAt.Add(time.Minute))
	if err != nil || retirementReplay.Digest != retired.Digest || retirementReplay.RecordedBy != retired.RecordedBy {
		t.Fatalf("retirement replay=%+v error=%v", retirementReplay, err)
	}
	conflict := request
	conflict.ReasonCode = discovery.RetirementReplaced
	if _, err := store.RetireDiscoveryAsset(ctx, organizationID, "admin-001", conflict, retiredAt.Add(time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed retirement replay error=%v", err)
	}
	newObservation := discovery.Observation{SchemaVersion: discovery.ObservationSchemaVersion, ObservationID: "lifecycle-event-002",
		OrganizationID: organizationID, AssetID: asset.ID,
		Source:     discovery.ObservationSource{Kind: "repository-webhook", IntegrationID: "github-app-001", DeliveryID: "lifecycle-delivery-002"},
		Target:     discovery.RepositoryTarget{Kind: "repository", RepositoryID: "example/" + asset.ID, Ref: "refs/heads/main", CommitSHA: strings.Repeat("a", 40)},
		ObservedAt: retiredAt.Add(time.Minute)}
	if _, err := store.AcceptAssetObservation(ctx, organizationID, newObservation, retiredAt.Add(2*time.Minute)); !errors.Is(err, discovery.ErrAssetRetired) {
		t.Fatalf("retired asset accepted new observation: %v", err)
	}
	if exactReplay, err := store.AcceptAssetObservation(ctx, organizationID, accepted.Acceptance.Record.Observation, retiredAt.Add(2*time.Minute)); err != nil || !exactReplay.Acceptance.Replay {
		t.Fatalf("retirement broke exact historical replay: %+v error=%v", exactReplay, err)
	}
	if _, err := store.ReconcileNextDiscoveryLifecycle(ctx, organizationID, retiredAt.Add(24*time.Hour)); !errors.Is(err, ErrNoLifecycleTransitionAvailable) {
		t.Fatalf("retirement was changed by scheduled time: %v", err)
	}
	config.Version = 2
	if _, err := store.RegisterDiscoveryLifecycleConfig(ctx, organizationID, "admin-001", config); !errors.Is(err, discovery.ErrAssetRetired) {
		t.Fatalf("retired asset accepted new lifecycle config: %v", err)
	}
	outcome, err := store.DispatchNextScanIntent(ctx, organizationID, retiredAt.Add(time.Minute))
	if err != nil || outcome.State != dispatch.OutcomeRejected || outcome.RejectionCode != dispatch.RejectAssetRetired {
		t.Fatalf("pre-retirement pending intent dispatched=%+v error=%v", outcome, err)
	}

	assertLifecycleRuntimeImmutability(t, ctx, appDB, organizationID)
	assertTenantDefaultDeny(t, ctx, appDB, organizationID)
}

func TestPostgresAuthenticatedCollectorLifecycle(t *testing.T) {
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
	store := creationIntegrationStore(t, ctx, adminDB, appDB, appDSN)
	organizationID, err := randomID("collector-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupIntegrationOrganization(t, adminDB, organizationID) })
	now := time.Now().UTC().Truncate(time.Second)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Collector Integration"}); err != nil {
		t.Fatal(err)
	}
	profile := integrationPolicyProfile(organizationID, now)
	if _, err := store.RegisterPolicyProfile(ctx, organizationID, "admin-001", profile); err != nil {
		t.Fatal(err)
	}
	asset := dispatchAsset("collector-repo")
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001", dispatchConfig(asset.ID, profile.ID, profile.Version)); err != nil {
		t.Fatal(err)
	}
	lifecycle := discovery.LifecycleConfig{SchemaVersion: discovery.LifecycleConfigSchemaVersion, AssetID: asset.ID, Version: 1,
		SourceKind: discovery.SourceRepositoryCollector, IntegrationID: "github-app-001", ScopeID: "collector-repo-main",
		CadenceSeconds: 3600, StaleAfterSeconds: 7200, MissingAfterSeconds: 21600}
	if _, err := store.RegisterDiscoveryLifecycleConfig(ctx, organizationID, "admin-001", lifecycle); err != nil {
		t.Fatal(err)
	}

	type leaseResult struct {
		authority discovery.CollectorAuthority
		err       error
	}
	start := make(chan struct{})
	results := make(chan leaseResult, 2)
	for _, collectorID := range []string{"collector-001", "collector-002"} {
		go func(id string) {
			<-start
			authority, leaseErr := store.LeaseNextCollectorRun(ctx, organizationID, id, now.Add(time.Second))
			results <- leaseResult{authority: authority, err: leaseErr}
		}(collectorID)
	}
	close(start)
	var authority discovery.CollectorAuthority
	successes, closedNoWork := 0, 0
	for range 2 {
		result := <-results
		switch {
		case result.err == nil:
			successes++
			authority = result.authority
		case errors.Is(result.err, discovery.ErrNoCollectorRunAvailable):
			closedNoWork++
		default:
			t.Fatalf("concurrent collector lease error=%v", result.err)
		}
	}
	if successes != 1 || closedNoWork != 1 || authority.AssetID != asset.ID ||
		authority.RepositoryID != "example/"+asset.ID || authority.Ref != "refs/heads/main" {
		t.Fatalf("concurrent collector lease successes=%d closed_no_work=%d authority=%+v", successes, closedNoWork, authority)
	}
	collectorGrant, err := store.AuthorizeCollectorCredential(ctx, organizationID, "broker-001",
		discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority}, now.Add(2*time.Second))
	if err != nil || !collectorGrant.AuthorizedUntil.Equal(authority.ExpiresAt) ||
		providerauth.ValidateAuthorization(collectorGrant, now.Add(2*time.Second)) != nil {
		t.Fatalf("collector credential authorization=%+v error=%v", collectorGrant, err)
	}
	collectorFingerprint, err := providerauth.CredentialFingerprint("ghs_collector-postgres-canary")
	if err != nil {
		t.Fatal(err)
	}
	collectorIssuance := discovery.CollectorCredentialIssuance{SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion,
		CredentialID: collectorGrant.CredentialID, CollectorID: authority.CollectorID,
		TokenFingerprint: collectorFingerprint, ProviderExpiresAt: now.Add(40 * time.Minute)}
	if err := store.RecordCollectorCredentialIssued(ctx, organizationID, "broker-001", collectorIssuance, now.Add(2*time.Second)); err != nil {
		t.Fatalf("record collector credential issuance: %v", err)
	}
	var collectorPending []discovery.CollectorCredentialAuthorizationGrant
	for offset := 0; offset < maximumUnresolvedCollectorCredentialsPerRun-1; offset++ {
		pending, err := store.AuthorizeCollectorCredential(ctx, organizationID, "broker-001",
			discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority},
			now.Add(2*time.Second))
		if err != nil {
			t.Fatalf("same-run bounded collector authorization %d: %v", offset, err)
		}
		collectorPending = append(collectorPending, pending)
	}
	if _, err := store.AuthorizeCollectorCredential(ctx, organizationID, "broker-001",
		discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority},
		now.Add(2*time.Second)); !errors.Is(err, ErrCredentialNotAuthorized) {
		t.Fatalf("same-run unresolved collector credential ceiling error=%v", err)
	}
	for offset, pending := range collectorPending {
		if err := store.RecordCollectorCredentialNotIssued(ctx, organizationID, "broker-001", discovery.CollectorCredentialNonIssuance{
			SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion, CredentialID: pending.CredentialID,
			CollectorID: authority.CollectorID}, now.Add(2*time.Second)); err != nil {
			t.Fatalf("close same-run collector non-issuance %d: %v", offset, err)
		}
	}
	collectorCleanup := discovery.CollectorCredentialCleanup{SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion,
		CredentialID: collectorGrant.CredentialID, CollectorID: authority.CollectorID, TokenFingerprint: collectorFingerprint}
	wrongCollectorCleanup := collectorCleanup
	wrongCollectorCleanup.TokenFingerprint = "sha3-384:" + strings.Repeat("0", 96)
	if err := store.AuthorizeCollectorCredentialCleanup(ctx, organizationID, "broker-001", wrongCollectorCleanup, now.Add(2*time.Second)); !errors.Is(err, ErrCredentialNotAuthorized) {
		t.Fatalf("substituted collector cleanup authorization error=%v", err)
	}
	if err := store.AuthorizeCollectorCredentialCleanup(ctx, organizationID, "broker-001", collectorCleanup, now.Add(2*time.Second)); err != nil {
		t.Fatalf("authorize collector credential cleanup: %v", err)
	}
	if err := store.ConfirmCollectorCredentialCleanup(ctx, organizationID, "broker-001", collectorCleanup, now.Add(2*time.Second)); err != nil {
		t.Fatalf("confirm collector credential cleanup: %v", err)
	}
	prematureComplete := discovery.CollectorRunOutcome{SchemaVersion: discovery.CollectorRunOutcomeSchemaVersion, RunID: authority.RunID,
		Coverage:    discovery.CollectorCoverage{ScopeID: authority.ScopeID, State: discovery.CoverageComplete, ExpectedTargets: 1, ObservedTargets: 1},
		CompletedAt: now.Add(3 * time.Second)}
	if err := store.CompleteCollectorRun(ctx, organizationID, authority.CollectorID, prematureComplete, prematureComplete.CompletedAt); !errors.Is(err, ErrConflict) {
		t.Fatalf("complete coverage without durable observation error=%v", err)
	}
	observation := discovery.Observation{SchemaVersion: discovery.ObservationSchemaVersion, ObservationID: authority.RunID,
		OrganizationID: organizationID, AssetID: authority.AssetID,
		Source: discovery.ObservationSource{Kind: discovery.SourceRepositoryCollector, IntegrationID: authority.IntegrationID, DeliveryID: authority.RunID},
		Target: discovery.RepositoryTarget{Kind: "repository", RepositoryID: authority.RepositoryID, Ref: authority.Ref,
			CommitSHA: strings.Repeat("c", 40)}, ObservedAt: now.Add(3 * time.Second)}
	accepted, err := store.AcceptCollectorObservation(ctx, organizationID, authority.CollectorID, authority.RunID, observation, now.Add(4*time.Second))
	if err != nil || accepted.Acceptance.Replay {
		t.Fatalf("collector observation=%+v error=%v", accepted, err)
	}
	replay, err := store.AcceptCollectorObservation(ctx, organizationID, authority.CollectorID, authority.RunID, observation, now.Add(5*time.Second))
	if err != nil || !replay.Acceptance.Replay {
		t.Fatalf("collector observation replay=%+v error=%v", replay, err)
	}
	outcome := discovery.CollectorRunOutcome{SchemaVersion: discovery.CollectorRunOutcomeSchemaVersion, RunID: authority.RunID,
		Coverage:    discovery.CollectorCoverage{ScopeID: authority.ScopeID, State: discovery.CoverageComplete, ExpectedTargets: 1, ObservedTargets: 1},
		CompletedAt: now.Add(6 * time.Second)}
	if err := store.CompleteCollectorRun(ctx, organizationID, authority.CollectorID, outcome, outcome.CompletedAt); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteCollectorRun(ctx, organizationID, authority.CollectorID, outcome, outcome.CompletedAt); err != nil {
		t.Fatalf("exact outcome replay: %v", err)
	}
	if _, err := store.AuthorizeCollectorCredential(ctx, organizationID, "broker-001",
		discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority}, now.Add(7*time.Second)); !errors.Is(err, ErrCredentialNotAuthorized) {
		t.Fatalf("completed run credential authorization error=%v", err)
	}
	if _, err := store.AcceptCollectorObservation(ctx, organizationID, authority.CollectorID, authority.RunID, observation, now.Add(8*time.Second)); !errors.Is(err, ErrCredentialNotAuthorized) {
		t.Fatalf("completed run observation error=%v", err)
	}
	assertCollectorRunImmutability(t, ctx, appDB, organizationID, authority.RunID)

	recoveryAsset := dispatchAsset("collector-recovery-repo")
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", recoveryAsset); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001", dispatchConfig(recoveryAsset.ID, profile.ID, profile.Version)); err != nil {
		t.Fatal(err)
	}
	recoveryLifecycle := lifecycle
	recoveryLifecycle.AssetID, recoveryLifecycle.ScopeID = recoveryAsset.ID, "collector-recovery-main"
	if _, err := store.RegisterDiscoveryLifecycleConfig(ctx, organizationID, "admin-001", recoveryLifecycle); err != nil {
		t.Fatal(err)
	}
	failedAuthority, err := store.LeaseNextCollectorRun(ctx, organizationID, "collector-001", now.Add(10*time.Second))
	if err != nil || failedAuthority.AssetID != recoveryAsset.ID {
		t.Fatalf("failed authority=%+v error=%v", failedAuthority, err)
	}
	failedGrant, err := store.AuthorizeCollectorCredential(ctx, organizationID, "broker-001",
		discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: failedAuthority},
		now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("authorize failed-run collector credential: %v", err)
	}
	failedFingerprint, err := providerauth.CredentialFingerprint("ghs_collector-quarantine-canary")
	if err != nil {
		t.Fatal(err)
	}
	failedIssuance := discovery.CollectorCredentialIssuance{SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion,
		CredentialID: failedGrant.CredentialID, CollectorID: failedAuthority.CollectorID,
		TokenFingerprint: failedFingerprint, ProviderExpiresAt: failedAuthority.AuthorizedAt.Add(65 * time.Minute)}
	if err := store.RecordCollectorCredentialIssued(ctx, organizationID, "broker-001", failedIssuance, now.Add(10*time.Second)); err != nil {
		t.Fatalf("record failed-run collector credential issuance: %v", err)
	}
	failedOutcome := discovery.CollectorRunOutcome{SchemaVersion: discovery.CollectorRunOutcomeSchemaVersion, RunID: failedAuthority.RunID,
		Coverage: discovery.CollectorCoverage{ScopeID: failedAuthority.ScopeID, State: discovery.CoverageFailed,
			ExpectedTargets: 1, ObservedTargets: 0, FailureCode: "PROVIDER_UNAVAILABLE"}, CompletedAt: now.Add(11 * time.Second)}
	if err := store.CompleteCollectorRun(ctx, organizationID, failedAuthority.CollectorID, failedOutcome, failedOutcome.CompletedAt); err != nil {
		t.Fatal(err)
	}
	inspection, err := store.GetCollectorRunInspection(ctx, organizationID, failedAuthority.RunID, now.Add(12*time.Second))
	if err != nil || inspection.State != discovery.CollectorRunFailed || !inspection.RetryEligible || inspection.FailureCode != "PROVIDER_UNAVAILABLE" {
		t.Fatalf("failed inspection=%+v error=%v", inspection, err)
	}
	if _, err := store.GetCollectorRunInspection(ctx, organizationID+"-other", failedAuthority.RunID,
		now.Add(12*time.Second)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant inspection error=%v", err)
	}
	recoveryRequest := discovery.CollectorRecoveryRequest{SchemaVersion: discovery.CollectorOperationsSchemaVersion,
		RequestID: "recovery-integration-001", ReasonCode: discovery.CollectorRecoveryTransient}
	if _, err := store.RequestCollectorRunRecovery(ctx, organizationID+"-other", "admin-001", failedAuthority.RunID,
		recoveryRequest, failedAuthority.AuthorizedAt.Add(time.Duration(recoveryLifecycle.CadenceSeconds)*time.Second+time.Second)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant recovery error=%v", err)
	}
	if _, err := store.RequestCollectorRunRecovery(ctx, organizationID, "admin-001", failedAuthority.RunID,
		recoveryRequest, now.Add(13*time.Second)); !errors.Is(err, ErrConflict) {
		t.Fatalf("recovery bypassed administrator cadence: %v", err)
	}
	recoveryAt := failedAuthority.AuthorizedAt.Add(time.Duration(recoveryLifecycle.CadenceSeconds)*time.Second + time.Second)
	recoveryRecord, err := store.RequestCollectorRunRecovery(ctx, organizationID, "admin-001", failedAuthority.RunID,
		recoveryRequest, recoveryAt)
	if err != nil || recoveryRecord.State != "DISPATCHED" || recoveryRecord.SourceRunID != failedAuthority.RunID {
		t.Fatalf("recovery record=%+v error=%v", recoveryRecord, err)
	}
	replayedRecovery, err := store.RequestCollectorRunRecovery(ctx, organizationID, "admin-001", failedAuthority.RunID,
		recoveryRequest, recoveryAt.Add(time.Second))
	if err != nil || replayedRecovery != recoveryRecord {
		t.Fatalf("recovery replay=%+v error=%v", replayedRecovery, err)
	}
	changedRecovery := recoveryRequest
	changedRecovery.ReasonCode = discovery.CollectorRecoveryLostResponse
	if _, err := store.RequestCollectorRunRecovery(ctx, organizationID, "admin-001", failedAuthority.RunID,
		changedRecovery, recoveryAt.Add(time.Second)); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed recovery replay error=%v", err)
	}
	replacement, err := store.LeaseNextCollectorRun(ctx, organizationID, failedAuthority.CollectorID, recoveryAt.Add(time.Second))
	if err != nil || replacement.RunID != recoveryRecord.ReplacementRunID || replacement.AssetID != failedAuthority.AssetID {
		t.Fatalf("replacement authority=%+v error=%v", replacement, err)
	}
	replacementAuthorization := discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion,
		Authority: replacement}
	if _, err := store.AuthorizeCollectorCredential(ctx, organizationID, "broker-001", replacementAuthorization,
		recoveryAt.Add(2*time.Second)); !errors.Is(err, ErrCredentialNotAuthorized) {
		t.Fatalf("uncertain source run did not quarantine replacement collector credential: %v", err)
	}
	failedCleanup := discovery.CollectorCredentialCleanup{SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion,
		CredentialID: failedGrant.CredentialID, CollectorID: failedAuthority.CollectorID, TokenFingerprint: failedFingerprint}
	if err := store.AuthorizeCollectorCredentialCleanup(ctx, organizationID, "broker-001", failedCleanup, recoveryAt.Add(3*time.Second)); err != nil {
		t.Fatalf("authorize failed-run collector cleanup: %v", err)
	}
	if err := store.ConfirmCollectorCredentialCleanup(ctx, organizationID, "broker-001", failedCleanup, recoveryAt.Add(3*time.Second)); err != nil {
		t.Fatalf("confirm failed-run collector cleanup: %v", err)
	}
	replacementGrant, err := store.AuthorizeCollectorCredential(ctx, organizationID, "broker-001", replacementAuthorization,
		recoveryAt.Add(4*time.Second))
	if err != nil {
		t.Fatalf("collector quarantine did not release after cleanup: %v", err)
	}
	if err := store.RecordCollectorCredentialNotIssued(ctx, organizationID, "broker-001", discovery.CollectorCredentialNonIssuance{
		SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion, CredentialID: replacementGrant.CredentialID,
		CollectorID: replacement.CollectorID}, recoveryAt.Add(5*time.Second)); err != nil {
		t.Fatalf("record replacement collector non-issuance: %v", err)
	}
	var collectorLifecycleEvents, collectorFingerprintEvents, collectorTokenCanaries int
	if err := withTenantQuery(ctx, appDB, organizationID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*),count(credential_fingerprint),
			count(*) FILTER (WHERE row_to_json(collector_credential_revocation_events)::text LIKE '%ghs_collector%')
			FROM collector_credential_revocation_events WHERE organization_id=$1`, organizationID).
			Scan(&collectorLifecycleEvents, &collectorFingerprintEvents, &collectorTokenCanaries)
	}); err != nil || collectorLifecycleEvents != 14 || collectorFingerprintEvents != 4 || collectorTokenCanaries != 0 {
		t.Fatalf("collector credential lifecycle events=%d fingerprints=%d token_canaries=%d error=%v",
			collectorLifecycleEvents, collectorFingerprintEvents, collectorTokenCanaries, err)
	}
	var collectorRowsWithoutTenant int
	if err := appDB.QueryRowContext(ctx, `SELECT count(*) FROM collector_credential_revocation_events
		WHERE organization_id=$1`, organizationID).Scan(&collectorRowsWithoutTenant); err != nil || collectorRowsWithoutTenant != 0 {
		t.Fatalf("collector credential lifecycle RLS rows=%d error=%v", collectorRowsWithoutTenant, err)
	}
	telemetry, err := store.GetCollectorTelemetry(ctx, organizationID, recoveryAt.Add(2*time.Second))
	if err != nil || telemetry.AuthorizedRuns < 3 || telemetry.CompletedRuns < 1 || telemetry.FailedRuns < 1 ||
		telemetry.RecoveryRequests != 1 || telemetry.FailureCodeCounts["PROVIDER_UNAVAILABLE"] != 1 {
		t.Fatalf("collector telemetry=%+v error=%v", telemetry, err)
	}
	inspection, err = store.GetCollectorRunInspection(ctx, organizationID, failedAuthority.RunID, recoveryAt.Add(2*time.Second))
	if err != nil || !inspection.RecoveryRequested || inspection.RetryEligible {
		t.Fatalf("recovered inspection=%+v error=%v", inspection, err)
	}
	assertCollectorRecoveryImmutability(t, ctx, appDB, organizationID, recoveryRecord.RequestID)
}

func assertCollectorRunImmutability(t *testing.T, ctx context.Context, db *sql.DB, organizationID, runID string) {
	t.Helper()
	if err := withTenantQuery(ctx, db, organizationID, func(tx *sql.Tx) error {
		for _, statement := range []string{
			`UPDATE discovery_collector_run_authorities SET collector_id='changed' WHERE organization_id=$1 AND run_id=$2`,
			`DELETE FROM discovery_collector_run_outcomes WHERE organization_id=$1 AND run_id=$2`,
			`UPDATE collector_credential_revocation_events SET event_type='NOT_ISSUED' WHERE organization_id=$1 AND run_id=$2`,
			`DELETE FROM collector_credential_revocation_events WHERE organization_id=$1 AND run_id=$2`,
		} {
			if _, err := tx.ExecContext(ctx, statement, organizationID, runID); err == nil {
				return errors.New("collector runtime row unexpectedly mutable")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func assertCollectorRecoveryImmutability(t *testing.T, ctx context.Context, db *sql.DB, organizationID, requestID string) {
	t.Helper()
	if err := withTenantQuery(ctx, db, organizationID, func(tx *sql.Tx) error {
		for _, statement := range []string{
			`UPDATE discovery_collector_run_recoveries SET reason_code='OPERATOR_RETRY' WHERE organization_id=$1 AND request_id=$2`,
			`DELETE FROM discovery_collector_run_recoveries WHERE organization_id=$1 AND request_id=$2`,
		} {
			if _, err := tx.ExecContext(ctx, statement, organizationID, requestID); err == nil {
				return errors.New("collector recovery row unexpectedly mutable")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func assertLifecycleRuntimeImmutability(t *testing.T, ctx context.Context, db *sql.DB, organizationID string) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE discovery_lifecycle_configs SET scope_id='changed' WHERE organization_id=$1`, organizationID); err == nil {
		t.Fatal("runtime role updated immutable lifecycle config")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE discovery_lifecycle_events SET state='CURRENT' WHERE organization_id=$1`, organizationID); err == nil {
		t.Fatal("runtime role updated immutable lifecycle event")
	}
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
		EngineVersion: "0.23.0", ReportSchemaVersion: "1.5.0", DeadlineSeconds: 900}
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
