//go:build postgres_integration

package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresManagedAcceptedReview(t *testing.T) {
	aDSN, pDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if aDSN == "" || pDSN == "" {
		t.Skip("local PostgreSQL test sources required")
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
	s := creationIntegrationStore(t, ctx, admin, app, pDSN)
	org, _ := randomID("joint-review-")
	defer cleanupIntegrationOrganization(t, admin, org)
	if err := s.UpsertOrganization(ctx, Organization{ID: org, Name: "Joint review fixture"}); err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time {
		var at time.Time
		if err := admin.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at.UTC()
	}
	base := clock().Truncate(time.Second).Add(-2 * time.Minute)
	provider, _ := managedUserTestProvider(t, s)
	actor, password := activateManagedUserAdministratorFoundation(t, ctx, s, provider, org, base)
	defer password.Destroy()
	session, csrf := createPolicyAuthoringSession(t, ctx, s, provider, org, "admin.104982", password, "192.0.2.232", "joint-session", base.Add(10*time.Second))
	job, envelope, _ := integrationFixture(org)
	job.SchemaVersion = execution.PolicyJobSchemaVersion
	job.RequestedBy = actor.ApplicationSubject
	if err := s.UpsertAsset(ctx, org, actor.ApplicationSubject, job.Asset); err != nil {
		t.Fatal(err)
	}
	p := integrationPolicyProfile(org, base)
	registered, err := s.RegisterPolicyProfile(ctx, org, actor.ApplicationSubject, p)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := policyprofile.DigestWithAlgorithm(p, policyprofile.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	job.Policy = execution.PolicyRef{Name: p.ID, Version: p.Version, Digest: digest}
	job.RequestedAt = registered.CreatedAt.UTC()
	job.Deadline = job.RequestedAt.Add(20 * time.Minute)
	// No session proof enters ordinary creation: composition cannot invent
	// original human creation provenance merely by matching its creator string.
	if err := s.CreateJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	compat := execution.CompatibilityPolicy{ResultSchemaVersions: []string{execution.PolicyResultSchemaVersion}, ReportSchemaVersions: []string{"1.5.0"}, RunnerVersions: []string{"0.23.0"}, MaxClockSkew: 30 * time.Second}
	selection := CurrentJobSelection{JobID: job.JobID, AssetID: job.Asset.ID, SourceCommit: job.Target.Repository.CommitSHA, Policy: job.Policy, RegistryDigest: registered.Digest}
	check := func() error { return s.CheckManagedAcceptedReview(ctx, org, session, csrf, selection, compat) }
	if err := s.CheckCurrentManagedJobSelection(ctx, org, session, csrf, selection); err != nil {
		t.Fatal("queued current selection", err)
	}
	if err := check(); err != ErrManagedAcceptedReviewUnavailable {
		t.Fatal("unaccepted job admitted", err)
	}
	var seed [mldsa65.SeedSize]byte
	mlPublic, mlPrivate := mldsa65.NewKeyFromSeed(&seed)
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x46}, ed25519.SeedSize))
	for _, key := range []execution.RunnerVerificationKey{
		{OrganizationID: org, RunnerID: envelope.Runner.ID, KeyID: "ml", Algorithm: execution.SignatureMLDSA65, PublicKey: mlPublic.Bytes(), ValidFrom: base, ValidUntil: base.Add(time.Hour)},
		{OrganizationID: org, RunnerID: envelope.Runner.ID, KeyID: "ed", Algorithm: execution.SignatureEd25519, PublicKey: edPrivate.Public().(ed25519.PublicKey), ValidFrom: base, ValidUntil: base.Add(time.Hour)},
	} {
		if err := s.RegisterRunnerKey(ctx, actor.ApplicationSubject, key); err != nil {
			t.Fatal(err)
		}
	}
	signers := execution.HybridSignatureKeyRefs("ml", "ed")
	leased, err := s.LeaseNextPolicyJob(ctx, org, envelope.Runner.ID, envelope.Runner.Version, execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], clock(), 5*time.Minute, compat)
	if err != nil {
		t.Fatal(err)
	}
	envelope.SchemaVersion = execution.PolicyResultSchemaVersion
	envelope.Policy = job.Policy
	envelope.StartedAt = leased.Lease.AcquiredAt.UTC()
	envelope.CompletedAt = clock()
	envelope.Report.SchemaVersion = "1.5.0"
	envelope.Report.GeneratedAt = envelope.CompletedAt
	envelope.Report.Asset.LastScanned = envelope.CompletedAt
	assessment := policy.Overall(envelope.Report.Findings, envelope.Report.Coverage, 0)
	envelope.Report.Assessment = &assessment
	envelope.Report.Status = policy.Evaluate(envelope.Report.Findings, envelope.Report.Coverage, 0)
	envelope.Report.Summary = map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 0}
	decision, err := policyeval.EvaluateHosted(ctx, policyeval.Request{Profile: p, ExpectedProfileDigest: registered.Digest, Report: envelope.Report, At: envelope.Report.GeneratedAt}, job.SchemaVersion, job.Ruleset.Digest, job.Ruleset.Version)
	if err != nil {
		t.Fatal("fixture policy", err)
	}
	envelope.PolicyDecision = &decision
	submission, err := execution.SignHybridResultSubmission(mlPrivate, edPrivate, leased.Lease.ID, leased.Lease.Attempt, strings.Repeat("a", 32), "ml", "ed", clock(), envelope)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := s.AcceptHybridResult(ctx, org, submission, clock(), compat)
	if err != nil || accepted.Status != execution.AcceptanceNew {
		t.Fatal("fixture acceptance", err)
	}
	if err := s.CheckAcceptedHybridResult(ctx, org, job.JobID, compat); err != nil {
		t.Fatal("standalone integrity", err)
	}
	if err := check(); err != nil {
		t.Fatal("composed review", err)
	}
	before := managedReviewFixtureSnapshot(t, ctx, admin, org)
	for _, tc := range []struct{ name, table, column, change string }{
		{"ML signature", "scan_results", "submission_json", `jsonb_set(submission_json,'{signatures,0,signature}','"AAAA"')`},
		{"Ed signature", "scan_results", "submission_json", `jsonb_set(submission_json,'{signatures,1,signature}','"AAAA"')`},
		{"report canary", "scan_results", "report_json", `jsonb_set(report_json,'{conclusion}','"PRIVATE KEY CANARY"')`},
		{"policy decision substitution", "scan_results", "submission_json", `jsonb_set(submission_json,'{envelope,policy_decision,profile_digest}',to_jsonb('sha3-384:'||repeat('0',96)))`},
		{"active lease", "scan_leases", "active", `true`},
		{"report 1.7 displacement", "scan_results", "report_schema_version", `'1.7.0'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var original []byte
			if err := admin.QueryRowContext(ctx, "SELECT to_jsonb("+tc.column+") FROM "+tc.table+" WHERE organization_id=$1 AND job_id=$2", org, job.JobID).Scan(&original); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := admin.ExecContext(ctx, "UPDATE "+tc.table+" SET "+tc.column+"=(jsonb_populate_record(NULL::"+tc.table+",jsonb_build_object('"+tc.column+"',$3::jsonb)))."+tc.column+" WHERE organization_id=$1 AND job_id=$2", org, job.JobID, string(original)); err != nil {
					t.Fatal("restore changed evidence", err)
				}
			})
			if _, err := admin.ExecContext(ctx, "UPDATE "+tc.table+" SET "+tc.column+"="+tc.change+" WHERE organization_id=$1 AND job_id=$2", org, job.JobID); err != nil {
				t.Fatal(err)
			}
			if err := check(); err != ErrManagedAcceptedReviewUnavailable || strings.Contains(err.Error(), "CANARY") {
				t.Fatal("changed evidence admitted or reflected", err)
			}
		})
	}
	if managedReviewFixtureSnapshot(t, ctx, admin, org) != before {
		t.Fatal("evidence restoration incomplete")
	}
	for _, mutate := range []func(*CurrentJobSelection){func(x *CurrentJobSelection) { x.JobID = "other-job" }, func(x *CurrentJobSelection) { x.AssetID = "other-asset" }, func(x *CurrentJobSelection) { x.SourceCommit = strings.Repeat("b", 40) }, func(x *CurrentJobSelection) { x.RegistryDigest = "sha3-384:" + strings.Repeat("0", 96) }} {
		changed := selection
		mutate(&changed)
		if err := s.CheckManagedAcceptedReview(ctx, org, session, csrf, changed, compat); err != ErrManagedAcceptedReviewUnavailable {
			t.Fatal("tuple substitution admitted", err)
		}
	}
	for _, db := range []*sql.DB{admin, s.jobIssuer, s.resultReceiver} {
		bad, _ := New(db)
		if err := bad.CheckManagedAcceptedReview(ctx, org, session, csrf, selection, compat); err != ErrManagedAcceptedReviewUnavailable {
			t.Fatal("wrong reader admitted", err)
		}
	}
	if err := s.CheckManagedAcceptedReview(ctx, org+"-other", session, csrf, selection, compat); err != ErrManagedAcceptedReviewUnavailable {
		t.Fatal("cross-tenant review admitted", err)
	}
	wrong, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	if err := s.CheckManagedAcceptedReview(ctx, org, session, wrong, selection, compat); err != ErrManagedAcceptedReviewUnavailable {
		t.Fatal("wrong proof admitted", err)
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if err := s.CheckManagedAcceptedReview(cancelled, org, session, csrf, selection, compat); err != ErrManagedAcceptedReviewUnavailable {
		t.Fatal("cancelled review admitted", err)
	}
	borrowed := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{store: s, organizationID: org})
	if err := s.CheckManagedAcceptedReview(borrowed, org, session, csrf, selection, compat); err != ErrManagedAcceptedReviewUnavailable {
		t.Fatal("borrowed review admitted", err)
	}
	rollback := compat
	rollback.RunnerVersions = []string{"99.0.0"}
	if err := s.CheckManagedAcceptedReview(ctx, org, session, csrf, selection, rollback); err != ErrManagedAcceptedReviewUnavailable {
		t.Fatal("compatibility rollback admitted", err)
	}
	duplicate, err := s.AcceptHybridResult(ctx, org, submission, clock(), rollback)
	if err != nil || duplicate.Status != execution.AcceptanceDuplicate {
		t.Fatal("ordinary receipt retry changed", err)
	}
	// Mutate committed receipt evidence BETWEEN the two private cores. The
	// original view must remain coherent; a fresh exported call must see denial.
	var original string
	if err := admin.QueryRowContext(ctx, `SELECT submission_digest FROM result_receipts WHERE organization_id=$1 AND job_id=$2`, org, job.JobID).Scan(&original); err != nil {
		t.Fatal(err)
	}
	restore := func() {
		if _, err := admin.ExecContext(ctx, `UPDATE result_receipts SET submission_digest=$3 WHERE organization_id=$1 AND job_id=$2`, org, job.JobID, original); err != nil {
			t.Fatal("restore receipt", err)
		}
	}
	key, _ := webaccess.DigestOpaque(session, webaccess.PurposeSession)
	err = s.withReadOnlyReviewSnapshot(ctx, org, func(bounded context.Context, tx *sql.Tx, at time.Time) error {
		if err := checkCurrentManagedSelectionSnapshot(bounded, tx, org, key, csrf, selection, at); err != nil {
			return err
		}
		if _, err := admin.ExecContext(ctx, `UPDATE result_receipts SET submission_digest=$3 WHERE organization_id=$1 AND job_id=$2`, org, job.JobID, "sha256:"+strings.Repeat("f", 64)); err != nil {
			return err
		}
		return checkAcceptedHybridSnapshot(bounded, tx, org, job.JobID, compat, at)
	})
	if err != nil {
		restore()
		t.Fatal("shared snapshot mixed committed views", err)
	}
	if err := check(); err != ErrManagedAcceptedReviewUnavailable {
		restore()
		t.Fatal("fresh view ignored receipt change", err)
	}
	restore()
	// Current authority changes also deny a fresh composed view. Restore only
	// disposable test rows, never production records or signed bytes.
	if _, err := admin.ExecContext(ctx, `UPDATE web_production_local_accounts SET credential_version=credential_version+1 WHERE organization_id=$1 AND account_id=$1||'-primary'`, org); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != ErrManagedAcceptedReviewUnavailable {
		t.Fatal("rotated credential admitted", err)
	}
	if _, err := admin.ExecContext(ctx, `UPDATE web_production_local_accounts SET credential_version=credential_version-1 WHERE organization_id=$1 AND account_id=$1||'-primary'`, org); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal("restored composed view", err)
	}
	if _, err := admin.ExecContext(ctx, `UPDATE runner_keys SET revoked_at=clock_timestamp() WHERE organization_id=$1`, org); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal("later revocation erased historical integrity", err)
	}
	if _, err := admin.ExecContext(ctx, `UPDATE runner_keys SET revoked_at=NULL WHERE organization_id=$1`, org); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); results <- check() }()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal("concurrent review", err)
		}
	}
	if got := managedReviewFixtureSnapshot(t, ctx, admin, org); got != before {
		t.Fatal("composed reader mutated persistence or restore was incomplete")
	}
}

func managedReviewFixtureSnapshot(t *testing.T, ctx context.Context, db *sql.DB, org string) string {
	t.Helper()
	var evidence string
	if err := db.QueryRowContext(ctx, `SELECT jsonb_build_object(
		'results',(SELECT jsonb_agg(to_jsonb(t) ORDER BY job_id) FROM scan_results t WHERE organization_id=$1),
		'receipts',(SELECT jsonb_agg(to_jsonb(t) ORDER BY job_id,idempotency_key) FROM result_receipts t WHERE organization_id=$1),
		'leases',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM scan_leases t WHERE organization_id=$1),
		'keys',(SELECT jsonb_agg(to_jsonb(t) ORDER BY runner_id,key_id) FROM runner_keys t WHERE organization_id=$1))::text`, org).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	return selectionFixtureSnapshot(t, ctx, db, org) + evidence // private in-process snapshot only
}
