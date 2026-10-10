//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresCurrentManagedJobSelection(t *testing.T) {
	aDSN, pDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if aDSN == "" || pDSN == "" {
		t.Skip("local PostgreSQL sources required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	admin := openIntegrationDB(t, ctx, aDSN)
	t.Cleanup(func() { admin.Close() })
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openIntegrationDB(t, ctx, pDSN)
	t.Cleanup(func() { app.Close() })
	store := creationIntegrationStore(t, ctx, admin, app, pDSN)
	org, _ := randomID("selection-")
	defer cleanupIntegrationOrganization(t, admin, org)
	if err := store.UpsertOrganization(ctx, Organization{ID: org, Name: "Selection fixture"}); err != nil {
		t.Fatal(err)
	}
	provider, _ := managedUserTestProvider(t, store)
	base := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Minute)
	actor, password := activateManagedUserAdministratorFoundation(t, ctx, store, provider, org, base)
	defer password.Destroy()
	session, csrf := createPolicyAuthoringSession(t, ctx, store, provider, org, "admin.104982", password, "192.0.2.231", "selection-session", base.Add(10*time.Second))
	job, _, _ := integrationFixture(org)
	job.SchemaVersion = execution.PolicyJobSchemaVersion
	job.RequestedBy = actor.ApplicationSubject
	if err := store.UpsertAsset(ctx, org, actor.ApplicationSubject, job.Asset); err != nil {
		t.Fatal(err)
	}
	profile := integrationPolicyProfile(org, base)
	profile.Compatibility.JobSchemaVersions = append(profile.Compatibility.JobSchemaVersions, execution.NPMJobSchemaVersion)
	profile.Compatibility.ReportSchemaVersions = append(profile.Compatibility.ReportSchemaVersions, "1.6.0")
	registered, err := store.RegisterPolicyProfile(ctx, org, actor.ApplicationSubject, profile)
	if err != nil {
		t.Fatal(err)
	}
	jobDigest, err := policyprofile.DigestWithAlgorithm(profile, policyprofile.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	job.Policy = execution.PolicyRef{Name: profile.ID, Version: profile.Version, Digest: jobDigest}
	job.RequestedAt = time.Now().UTC()
	job.Deadline = job.RequestedAt.Add(20 * time.Minute)
	// Deliberate counterexample: CreateJob accepts a creator string, not this
	// session/CSRF proof. A successful later current-selection check MUST NOT
	// be described as authenticating the original creation event.
	if err := store.CreateJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	selection := CurrentJobSelection{JobID: job.JobID, AssetID: job.Asset.ID, SourceCommit: job.Target.Repository.CommitSHA, Policy: job.Policy, RegistryDigest: registered.Digest}
	check := func() error { return store.CheckCurrentManagedJobSelection(ctx, org, session, csrf, selection) }
	if err := check(); err != nil {
		t.Fatal("current selection", err)
	}
	if err := check(); err != nil {
		t.Fatal("read-only retry", err)
	}
	npmJob := job
	npmJob.SchemaVersion = execution.NPMJobSchemaVersion
	npmJob.JobID = "npm-job"
	if err := store.CreateJob(ctx, npmJob); err != nil {
		t.Fatal("npm fixture", err)
	}
	npmSelection := selection
	npmSelection.JobID = npmJob.JobID
	if err := store.CheckCurrentManagedJobSelection(ctx, org, session, csrf, npmSelection); err != nil {
		t.Fatal("current npm selection", err)
	}
	before := selectionFixtureSnapshot(t, ctx, admin, org)
	for _, tc := range []struct {
		name   string
		mutate func(*CurrentJobSelection)
	}{
		{"job", func(s *CurrentJobSelection) { s.JobID = "other-job" }}, {"asset", func(s *CurrentJobSelection) { s.AssetID = "other-asset" }},
		{"commit", func(s *CurrentJobSelection) { s.SourceCommit = strings.Repeat("b", 40) }}, {"policy ID", func(s *CurrentJobSelection) { s.Policy.Name = "other-policy" }},
		{"policy version", func(s *CurrentJobSelection) { s.Policy.Version = "other-version" }}, {"policy digest", func(s *CurrentJobSelection) { s.Policy.Digest = "sha256:" + strings.Repeat("0", 64) }},
		{"registry digest", func(s *CurrentJobSelection) { s.RegistryDigest = "sha3-384:" + strings.Repeat("0", 96) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := selection
			tc.mutate(&changed)
			if err := store.CheckCurrentManagedJobSelection(ctx, org, session, csrf, changed); err != ErrCurrentJobSelectionUnavailable {
				t.Fatal("substitution admitted", err)
			}
		})
	}
	wrongSession, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	wrongCSRF, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	for _, proof := range []struct{ session, csrf webaccess.OpaqueValue }{{wrongSession, csrf}, {session, wrongCSRF}, {webaccess.OpaqueValue{}, csrf}} {
		if err := store.CheckCurrentManagedJobSelection(ctx, org, proof.session, proof.csrf, selection); err != ErrCurrentJobSelectionUnavailable {
			t.Fatal("wrong proof admitted", err)
		}
	}
	if err := store.CheckCurrentManagedJobSelection(ctx, org+"-other", session, csrf, selection); err != ErrCurrentJobSelectionUnavailable {
		t.Fatal("cross-tenant check admitted", err)
	}
	elevated, _ := New(admin)
	if err := elevated.CheckCurrentManagedJobSelection(ctx, org, session, csrf, selection); err != ErrCurrentJobSelectionUnavailable {
		t.Fatal("elevated reader admitted", err)
	}
	for _, db := range []*sql.DB{store.jobIssuer, store.resultReceiver} {
		wrong, _ := New(db)
		if err := wrong.CheckCurrentManagedJobSelection(ctx, org, session, csrf, selection); err != ErrCurrentJobSelectionUnavailable {
			t.Fatal("creation-role reader admitted", err)
		}
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if err := store.CheckCurrentManagedJobSelection(cancelled, org, session, csrf, selection); err != ErrCurrentJobSelectionUnavailable {
		t.Fatal("cancelled check admitted", err)
	}
	borrowed := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{store: store, organizationID: org})
	if err := store.CheckCurrentManagedJobSelection(borrowed, org, session, csrf, selection); err != ErrCurrentJobSelectionUnavailable {
		t.Fatal("borrowed transaction admitted", err)
	}
	// Disposable DBA-side mutations are isolated and exactly restored. This
	// proves detection, not a new privilege grant or a production recovery path.
	for _, tc := range []struct{ name, statement string }{
		{"revocation", "UPDATE web_production_local_principals SET revocation_version=revocation_version+1 WHERE organization_id=$1 AND application_subject='managed-user-primary'"},
		{"credential rotation", "UPDATE web_production_local_accounts SET credential_version=credential_version+1 WHERE organization_id=$1 AND account_id=$1||'-primary'"},
		{"disabled account", "UPDATE web_production_local_accounts SET state='DISABLED' WHERE organization_id=$1 AND account_id=$1||'-primary'"},
		{"removed membership", "UPDATE web_administrator_group_memberships SET state='REMOVED',removed_at=clock_timestamp() WHERE organization_id=$1 AND application_subject='managed-user-primary'"},
		{"future group", "UPDATE web_administrator_groups SET activated_at=clock_timestamp()+interval '1 hour' WHERE organization_id=$1"},
		{"retired group", "UPDATE web_administrator_groups SET state='RETIRED',retired_at=clock_timestamp() WHERE organization_id=$1"},
		{"expired session", "UPDATE web_sessions SET last_seen_at=issued_at,idle_expires_at=issued_at WHERE organization_id=$1"},
		{"stale authentication", "UPDATE web_sessions SET authenticated_at=issued_at-interval '16 minutes' WHERE organization_id=$1"},
		{"ordinary role", "UPDATE web_sessions SET roles_json='[\"security-analyst\"]'::jsonb WHERE organization_id=$1"},
		{"external provider", "UPDATE web_sessions SET provider_id='external-provider' WHERE organization_id=$1"},
		{"oversized session roles", "UPDATE web_sessions SET roles_json=jsonb_build_array(repeat('x',2048)) WHERE organization_id=$1"},
		{"bad custody", "UPDATE web_sessions SET custody_reference='production-local-account:'||$1||'-recovery' WHERE organization_id=$1"},
		{"current owner changed", "UPDATE assets SET owner_name='Changed owner' WHERE organization_id=$1"},
		{"forged creator", "UPDATE scan_jobs SET requested_by='forged-admin',job_json=jsonb_set(job_json,'{requested_by}','\"forged-admin\"'::jsonb) WHERE organization_id=$1"},
		{"cancelled job", "UPDATE scan_jobs SET cancel_requested_at=clock_timestamp(),cancel_requested_by='managed-user-primary' WHERE organization_id=$1"},
		{"retroactive registration", "UPDATE policy_profiles SET created_at=clock_timestamp()+interval '1 hour' WHERE organization_id=$1"},
		{"digest field substitution", "UPDATE policy_profiles SET digest='sha3-384:'||repeat('0',96) WHERE organization_id=$1"},
		{"profile content substitution", "UPDATE policy_profiles SET profile_json=jsonb_set(profile_json,'{name}','\"PRIVATE KEY CANARY\"'::jsonb) WHERE organization_id=$1"},
		{"oversized profile", "UPDATE policy_profiles SET profile_json=profile_json||jsonb_build_object('canary',repeat('x',1048576)) WHERE organization_id=$1"},
		{"oversized job", "UPDATE scan_jobs SET job_json=job_json||jsonb_build_object('canary',repeat('x',65536)) WHERE organization_id=$1"},
		{"oversized creator column", "UPDATE scan_jobs SET requested_by=repeat('x',1024) WHERE organization_id=$1"},
		{"old job schema", "UPDATE scan_jobs SET job_schema_version='1.0.0',job_json=jsonb_set(job_json,'{schema_version}','\"1.0.0\"'::jsonb) WHERE organization_id=$1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := selectionFixtureSnapshot(t, ctx, admin, org)
			t.Cleanup(func() { restoreSelectionFixture(t, ctx, admin, org, original) })
			if _, err := admin.ExecContext(ctx, tc.statement, org); err != nil {
				t.Fatal("fixture mutation", err)
			}
			if err := check(); err != ErrCurrentJobSelectionUnavailable {
				t.Fatal("changed state admitted", err)
			}
		})
	}
	if err := check(); err != nil {
		t.Fatal("restored fixture", err)
	}
	var wg sync.WaitGroup
	errors := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); errors <- check() }()
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal("concurrent read-only check", err)
		}
	}
	if got := selectionFixtureSnapshot(t, ctx, admin, org); got != before {
		t.Fatal("checkpoint mutated persistent state")
	}
}

const selectionSnapshotSQL = `SELECT jsonb_build_object(
	'sessions',(SELECT jsonb_agg(to_jsonb(t) ORDER BY digest_value) FROM web_sessions t WHERE organization_id=$1),
	'accounts',(SELECT jsonb_agg(to_jsonb(t) ORDER BY account_id) FROM web_production_local_accounts t WHERE organization_id=$1),
	'principals',(SELECT jsonb_agg(to_jsonb(t) ORDER BY account_id) FROM web_production_local_principals t WHERE organization_id=$1),
	'memberships',(SELECT jsonb_agg(to_jsonb(t) ORDER BY account_id) FROM web_administrator_group_memberships t WHERE organization_id=$1),
	'groups',(SELECT jsonb_agg(to_jsonb(t) ORDER BY group_id) FROM web_administrator_groups t WHERE organization_id=$1),
	'jobs',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM scan_jobs t WHERE organization_id=$1),
	'assets',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM assets t WHERE organization_id=$1),
	'profiles',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id,version) FROM policy_profiles t WHERE organization_id=$1),
	'audit',(SELECT jsonb_agg(to_jsonb(t) ORDER BY sequence) FROM audit_events t WHERE organization_id=$1))::text`

func selectionFixtureSnapshot(t *testing.T, ctx context.Context, db *sql.DB, org string) string {
	t.Helper()
	var body string
	if err := db.QueryRowContext(ctx, selectionSnapshotSQL, org).Scan(&body); err != nil {
		t.Fatal(err)
	}
	return body
}

func restoreSelectionFixture(t *testing.T, ctx context.Context, db *sql.DB, org, body string) {
	t.Helper()
	var snapshot map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &snapshot) != nil {
		t.Fatal("invalid private fixture snapshot")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// Exact original values only; no secrets are printed or written to files.
	for _, tc := range []struct{ key, table, identity, columns string }{
		{"sessions", "web_sessions", "digest_value", "authenticated_at,last_seen_at,idle_expires_at,roles_json,provider_id,custody_reference"},
		{"accounts", "web_production_local_accounts", "account_id", "state,credential_version"},
		{"principals", "web_production_local_principals", "account_id", "revocation_version"},
		{"memberships", "web_administrator_group_memberships", "account_id", "state,removed_at"},
		{"groups", "web_administrator_groups", "group_id", "activated_at,state,retired_at"},
		{"jobs", "scan_jobs", "id", "requested_by,job_json,job_schema_version,cancel_requested_at,cancel_requested_by"},
		{"assets", "assets", "id", "owner_name"},
		{"profiles", "policy_profiles", "id", "state,created_at,digest,profile_json"},
	} {
		query := "UPDATE " + tc.table + " t SET (" + tc.columns + ")=(SELECT " + tc.columns + " FROM jsonb_populate_record(NULL::" + tc.table + ",r)) FROM jsonb_array_elements($2::jsonb) r WHERE t.organization_id=$1 AND t." + tc.identity + "=r->>'" + tc.identity + "'"
		if _, err := tx.ExecContext(ctx, query, org, []byte(snapshot[tc.key])); err != nil {
			t.Fatal("restore disposable fixture", err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if selectionFixtureSnapshot(t, ctx, db, org) != body {
		t.Fatal("fixture restoration was not exact")
	}
}
