//go:build postgres_integration

package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/dashboard"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/worker"
)

type policyFixtureAcquirer struct{ path string }

func (a policyFixtureAcquirer) Acquire(_ context.Context, req worker.RepositoryAcquisitionRequest) (worker.AcquiredRepository, error) {
	return worker.AcquiredRepository{Path: a.path, RepositoryID: req.Target.RepositoryID, CommitSHA: req.Target.CommitSHA, Cleanup: func() error { return nil }}, nil
}

func TestHostedPolicyDecisionSignedAndAccepted(t *testing.T) {
	adminDSN, appDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if adminDSN == "" || appDSN == "" {
		t.Skip("local PostgreSQL test DSNs required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	admin := openAPIIntegrationDB(t, ctx, adminDSN)
	t.Cleanup(func() { admin.Close() })
	if err := postgres.ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	db := openAPIIntegrationDB(t, ctx, appDSN)
	t.Cleanup(func() { db.Close() })
	store, err := postgres.New(db)
	if err != nil {
		t.Fatal(err)
	}
	org := fmt.Sprintf("hosted-policy-%d", time.Now().UnixNano())
	t.Cleanup(func() { cleanupAPIOrganization(t, admin, org) })
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: org, Name: "Hosted policy fixture"}); err != nil {
		t.Fatal(err)
	}
	asset := execution.AssetContext{ID: "fixture", Name: "Fixture", Type: "repository", Platform: "Go", Owner: execution.OwnerSnapshot{DirectoryID: "owner-001", Name: "Fixture Owner", Email: "owner@example.invalid"}}
	if err := store.UpsertAsset(ctx, org, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	rules, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	rulesDigest, err := cryptodb.EmbeddedDigestWithAlgorithm(contentdigest.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	p := apiPolicyProfile(now)
	p.ID, p.Issuer.ID, p.EffectiveAt = "fixture-policy", org, now.Add(-time.Minute)
	p.Compatibility = policyprofile.Compatibility{EngineVersions: []string{"0.100.0"}, JobSchemaVersions: []string{execution.PolicyJobSchemaVersion, execution.NPMJobSchemaVersion}, ReportSchemaVersions: []string{engine.ReportSchemaVersion, "1.6.0"}, RulesetDigests: []string{rulesDigest}}
	p.Rules[0].Selector.Operations = nil
	if _, err := store.RegisterPolicyProfile(ctx, org, "admin-001", p); err != nil {
		t.Fatal(err)
	}
	jobDigest, err := policyprofile.DigestWithAlgorithm(p, policyprofile.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	job := execution.ScanJob{SchemaVersion: execution.PolicyJobSchemaVersion, JobID: "policy-job", OrganizationID: org, RequestedAt: now, RequestedBy: "admin-001", Deadline: now.Add(15 * time.Minute), ExecutionMode: execution.ExecutionManaged, Asset: asset, Target: execution.Target{Kind: "repository", Repository: &execution.RepositoryTarget{IntegrationID: "integration-001", RepositoryID: "fixture/repo", Ref: "refs/heads/main", CommitSHA: strings.Repeat("a", 40)}}, Ruleset: execution.RulesetRef{Name: "embedded", Version: rules.Version, Digest: rulesDigest}, Policy: execution.PolicyRef{Name: p.ID, Version: p.Version, Digest: jobDigest}, Evidence: execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}}
	var seed [mldsa65.SeedSize]byte
	mlPublic, mlPrivate := mldsa65.NewKeyFromSeed(&seed)
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, ed25519.SeedSize))
	for _, key := range []execution.RunnerVerificationKey{{OrganizationID: org, RunnerID: "runner-001", KeyID: "ml", Algorithm: execution.SignatureMLDSA65, PublicKey: mlPublic.Bytes(), ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)}, {OrganizationID: org, RunnerID: "runner-001", KeyID: "ed", Algorithm: execution.SignatureEd25519, PublicKey: edPrivate.Public().(ed25519.PublicKey), ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)}} {
		if err := store.RegisterRunnerKey(ctx, "admin-001", key); err != nil {
			t.Fatal(err)
		}
	}
	compat := execution.CompatibilityPolicy{ResultSchemaVersions: []string{execution.PolicyResultSchemaVersion, execution.ResultSchemaVersion}, ReportSchemaVersions: []string{engine.ReportSchemaVersion, "1.6.0"}, RunnerVersions: []string{"0.100.0"}, MaxClockSkew: 30 * time.Second}
	signers := execution.HybridSignatureKeyRefs("ml", "ed")
	fixture := t.TempDir()
	if err := os.WriteFile(filepath.Join(fixture, "main.go"), []byte("package fixture\nimport \"crypto/rsa\"\nfunc key() { _, _ = rsa.GenerateKey(nil, 2048) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture, "package.json"), []byte(`{"name":"fixture","dependencies":{"jose":"6.0.0"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{"name":"fixture","dependencies":{"jose":"6.0.0"}},"node_modules/jose":{"version":"6.0.0"},"node_modules/other/node_modules/jose":{"version":"5.9.0"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := NewStaticAuthenticator([]StaticCredential{{Token: strings.Repeat("r", 40), Principal: Principal{OrganizationID: org, Subject: "runner-001", Type: PrincipalRunner, Roles: []string{RoleRunner}}}, {Token: strings.Repeat("a", 40), Principal: Principal{OrganizationID: org, Subject: "admin-001", Type: PrincipalUser, Roles: []string{RoleOrganizationAdmin}}}})
	if err != nil {
		t.Fatal(err)
	}
	api, err := NewServer(Config{Authenticator: auth, Store: store, Clock: func() time.Time { return time.Now().UTC() }, Compatibility: compat})
	if err != nil {
		t.Fatal(err)
	}
	badPolicy := job.Policy
	badPolicy.Digest = "sha256:" + strings.Repeat("0", 64)
	denied := performJSON(t, api, http.MethodPost, "/v1/scan-jobs", strings.Repeat("a", 40), map[string]any{"asset_id": asset.ID, "deadline": job.Deadline, "execution_mode": job.ExecutionMode, "target": job.Target, "ruleset": job.Ruleset, "policy": badPolicy, "evidence": job.Evidence})
	if denied.Code != http.StatusBadRequest {
		t.Fatal("administrator selected a substituted policy", denied.Code)
	}
	unsupported := p
	unsupported.ID = "unsupported-policy"
	unsupported.Rules = append([]policyprofile.Rule(nil), p.Rules...)
	unsupported.Rules[0].Requirement = policyprofile.Requirement{Kind: policyprofile.RequirementCertificateValidAtScan}
	if _, err := store.RegisterPolicyProfile(ctx, org, "admin-001", unsupported); err != nil {
		t.Fatal(err)
	}
	unsupportedDigest, err := policyprofile.DigestWithAlgorithm(unsupported, policyprofile.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	denied = performJSON(t, api, http.MethodPost, "/v1/scan-jobs", strings.Repeat("a", 40), map[string]any{"asset_id": asset.ID, "deadline": job.Deadline, "execution_mode": job.ExecutionMode, "target": job.Target, "ruleset": job.Ruleset, "policy": execution.PolicyRef{Name: unsupported.ID, Version: unsupported.Version, Digest: unsupportedDigest}, "evidence": job.Evidence})
	if denied.Code != http.StatusBadRequest {
		t.Fatal("unsupported policy requirements were queued", denied.Code)
	}
	oldProfile := p
	oldProfile.ID = "old-report-policy"
	oldProfile.Compatibility.JobSchemaVersions = []string{execution.PolicyJobSchemaVersion}
	oldProfile.Compatibility.ReportSchemaVersions = []string{"1.5.0"}
	if _, err := store.RegisterPolicyProfile(ctx, org, "admin-001", oldProfile); err != nil {
		t.Fatal(err)
	}
	oldDigest, err := policyprofile.DigestWithAlgorithm(oldProfile, policyprofile.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	denied = performJSON(t, api, http.MethodPost, "/v1/scan-jobs", strings.Repeat("a", 40), map[string]any{"asset_id": asset.ID, "deadline": job.Deadline, "execution_mode": job.ExecutionMode, "target": job.Target, "ruleset": job.Ruleset, "policy": execution.PolicyRef{Name: oldProfile.ID, Version: oldProfile.Version, Digest: oldDigest}, "evidence": job.Evidence, "npm_reconciliation_required": true})
	if denied.Code != http.StatusBadRequest {
		t.Fatal("policy lacking report 1.6 authorized npm job", denied.Code)
	}
	created := performJSON(t, api, http.MethodPost, "/v1/scan-jobs", strings.Repeat("a", 40), map[string]any{"asset_id": asset.ID, "deadline": job.Deadline, "execution_mode": job.ExecutionMode, "target": job.Target, "ruleset": job.Ruleset, "policy": job.Policy, "evidence": job.Evidence})
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &job) != nil || job.SchemaVersion != execution.PolicyJobSchemaVersion {
		t.Fatal("administrator API did not create a policy-bound job", created.Code, created.Body.String())
	}
	badCapability := performJSON(t, api, http.MethodPost, "/v1/runner/leases", strings.Repeat("r", 40), map[string]any{"runner_version": "0.100.0", "execution_mode": "managed", "signature_profile": execution.HybridSignatureProfile, "signers": signers, "ttl_seconds": 300, "policy_result_schema_version": "1.2.0"})
	if badCapability.Code != http.StatusBadRequest {
		t.Fatal("unsupported runner policy-result capability was accepted", badCapability.Code)
	}
	badNPMCapability := performJSON(t, api, http.MethodPost, "/v1/runner/leases", strings.Repeat("r", 40), map[string]any{"runner_version": "0.100.0", "execution_mode": "managed", "signature_profile": execution.HybridSignatureProfile, "signers": signers, "ttl_seconds": 300, "policy_result_schema_version": "1.3.0", "npm_reconciliation_schema_version": "2.0.0"})
	if badNPMCapability.Code != http.StatusBadRequest {
		t.Fatal("unsupported runner npm capability was accepted", badNPMCapability.Code)
	}
	if _, err := store.LeaseNextJob(ctx, org, "runner-001", "0.100.0", execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], now, 5*time.Minute, compat); err != postgres.ErrNoJobAvailable {
		t.Fatal("legacy runner leased a policy-bound job", err)
	}
	ts := httptest.NewTLSServer(api)
	defer ts.Close()
	httpClient := ts.Client()
	httpClient.Timeout = 10 * time.Second
	control, err := worker.NewHTTPControlPlane(worker.HTTPControlPlaneConfig{BaseURL: ts.URL, Client: httpClient, TokenSource: func(context.Context) (string, error) { return strings.Repeat("r", 40), nil }})
	if err != nil {
		t.Fatal(err)
	}
	scanEngine, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := worker.NewFileOutbox(filepath.Join(t.TempDir(), "outbox"), 10)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := worker.New(worker.Config{RunnerID: "runner-001", Version: "0.100.0", Mode: execution.ExecutionManaged, LeaseTTL: 5 * time.Minute, HeartbeatInterval: time.Second, Now: func() time.Time { return time.Now().UTC() }, NewID: func() (string, error) { return strings.Repeat("i", 32), nil }, Control: control, Acquirer: policyFixtureAcquirer{path: fixture}, Engine: scanEngine, Signer: worker.MemoryHybridSigner{MLKeyID: "ml", EdKeyID: "ed", MLPrivate: mlPrivate, EdPrivate: edPrivate}, Outbox: outbox})
	if err != nil {
		t.Fatal(err)
	}
	result, err := runner.RunOnce(ctx)
	if err != nil || result.Status != execution.AcceptanceNew {
		t.Fatal("policy-bound worker result was not accepted", err, result.Status)
	}
	var body []byte
	if err := admin.QueryRowContext(ctx, `SELECT envelope_json FROM scan_results WHERE organization_id=$1 AND job_id=$2`, org, job.JobID).Scan(&body); err != nil {
		t.Fatal(err)
	}
	var envelope execution.ScanResultEnvelope
	if err := json.Unmarshal(body, &envelope); err != nil || envelope.PolicyDecision == nil || envelope.PolicyDecision.Outcome != "FAIL" || envelope.Report.Assessment == nil || envelope.Report.Assessment.Status != "RED" {
		t.Fatal("stored signed result did not retain separate built-in and organization decisions", err)
	}
	detail, err := store.GetDashboardAssetDetail(ctx, org, asset.ID, time.Now().UTC())
	if err != nil || detail.LatestEvidence == nil || detail.LatestEvidence.OrganizationPolicy.State != dashboard.PolicyEvaluated || detail.LatestEvidence.OrganizationPolicy.Evaluation == nil || detail.LatestEvidence.OrganizationPolicy.Evaluation.Outcome != "FAIL" || detail.LatestEvidence.PQCStatus != "RED" || detail.LatestEvidence.NPMReconciliation.State != dashboard.NPMLegacyNotRecorded {
		t.Fatal("accepted policy and built-in posture were not projected separately", err)
	}
	history, err := store.ListDashboardAssetHistory(ctx, org, asset.ID, dashboard.PageQuery{Limit: 20}, time.Now().UTC())
	if err != nil || len(history.Entries) != 1 || history.Entries[0].OrganizationPolicy.State != dashboard.PolicyEvaluated || history.Entries[0].OrganizationPolicy.Evaluation == nil || history.Entries[0].OrganizationPolicy.Evaluation.ProfileDigest != detail.LatestEvidence.OrganizationPolicy.Evaluation.ProfileDigest {
		t.Fatal("accepted policy identity did not reach bounded history", err)
	}
	for _, path := range []string{"/v1/dashboard/assets/" + asset.ID, "/v1/dashboard/assets/" + asset.ID + "/history?limit=20"} {
		response := performGET(t, api, path, strings.Repeat("a", 40))
		if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"organization_policy":{"state":"EVALUATED"`)) {
			t.Fatal("authorized API did not expose the minimized accepted policy", response.Code)
		}
		for _, forbidden := range []string{p.Description, p.Source.Title, p.Rules[0].Reference, `"evaluated_policy"`, `"rules"`, `"decisions"`} {
			if strings.Contains(response.Body.String(), forbidden) {
				t.Fatal("dashboard disclosed full policy or decision content")
			}
		}
	}
	if denied := performGET(t, api, "/v1/dashboard/assets/"+asset.ID, strings.Repeat("r", 40)); denied.Code != http.StatusForbidden {
		t.Fatal("runner gained dashboard read authority", denied.Code)
	}
	var submissionBody []byte
	if err := admin.QueryRowContext(ctx, `SELECT submission_json FROM scan_results WHERE organization_id=$1 AND job_id=$2`, org, job.JobID).Scan(&submissionBody); err != nil {
		t.Fatal(err)
	}
	submission, err := execution.ParseHybridResultSubmission(submissionBody)
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := store.AcceptHybridResult(ctx, org, submission, time.Now().UTC(), compat)
	if err != nil || duplicate.Status != execution.AcceptanceDuplicate {
		t.Fatal("exact signed retry did not return the original receipt", err)
	}
	if err := store.CheckAcceptedHybridResult(ctx, org, job.JobID, compat); err != nil {
		t.Fatal("policy-bound accepted snapshot did not revalidate", err)
	}
	if _, err := store.AcceptHybridResult(ctx, "other-org", submission, time.Now().UTC(), compat); err == nil {
		t.Fatal("cross-tenant signed submission was accepted")
	}
	for name, mutate := range map[string]func(*execution.HybridResultSubmission){
		"asset substitution":       func(s *execution.HybridResultSubmission) { s.Envelope.AssetID = "other-asset" },
		"commit substitution":      func(s *execution.HybridResultSubmission) { s.Envelope.Target.CommitSHA = strings.Repeat("b", 40) },
		"idempotency substitution": func(s *execution.HybridResultSubmission) { s.IdempotencyKey = strings.Repeat("z", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			encoded, err := json.Marshal(submission)
			if err != nil {
				t.Fatal(err)
			}
			var changed execution.HybridResultSubmission
			if err := json.Unmarshal(encoded, &changed); err != nil {
				t.Fatal(err)
			}
			mutate(&changed)
			if _, err := store.AcceptHybridResult(ctx, org, changed, time.Now().UTC(), compat); err == nil {
				t.Fatal("substituted signed result was accepted after terminal commit")
			}
		})
	}
	resigned, err := execution.SignHybridResultSubmission(mlPrivate, edPrivate, submission.LeaseID, submission.LeaseAttempt,
		submission.IdempotencyKey, submission.Signatures[0].KeyID, submission.Signatures[1].KeyID,
		submission.SignedAt, submission.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptHybridResult(ctx, org, resigned, time.Now().UTC(), compat); err == nil {
		t.Fatal("same idempotency key with re-signed content replayed as a duplicate")
	}
	var acceptedCount int
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM scan_results WHERE organization_id=$1 AND job_id=$2`, org, job.JobID).Scan(&acceptedCount); err != nil || acceptedCount != 1 {
		t.Fatalf("adversarial attempts changed accepted result count: %d %v", acceptedCount, err)
	}
	var auditCount int
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1 AND action='runner.policy_resolved'`, org).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatal("policy disclosure audit was missing or repeated", err, auditCount)
	}
	createdNPM := performJSON(t, api, http.MethodPost, "/v1/scan-jobs", strings.Repeat("a", 40), map[string]any{"asset_id": asset.ID, "deadline": job.Deadline, "execution_mode": job.ExecutionMode, "target": job.Target, "ruleset": job.Ruleset, "policy": job.Policy, "evidence": job.Evidence, "npm_reconciliation_required": true})
	var npmJob execution.ScanJob
	if createdNPM.Code != http.StatusCreated || json.Unmarshal(createdNPM.Body.Bytes(), &npmJob) != nil || npmJob.SchemaVersion != execution.NPMJobSchemaVersion {
		t.Fatal("administrator npm job was not governed as schema 1.2", createdNPM.Code, createdNPM.Body.String())
	}
	if _, err := store.LeaseNextPolicyJob(ctx, org, "runner-001", "0.100.0", execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], time.Now().UTC(), 5*time.Minute, compat); err != postgres.ErrNoJobAvailable {
		t.Fatal("older policy-only runner leased npm job", err)
	}
	if _, err := store.LeaseNextJob(ctx, org, "runner-001", "0.100.0", execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], time.Now().UTC(), 5*time.Minute, compat); err != postgres.ErrNoJobAvailable {
		t.Fatal("legacy runner leased npm job", err)
	}
	npmResult, err := runner.RunOnce(ctx)
	if err != nil || npmResult.Status != execution.AcceptanceNew {
		t.Fatal("npm-capable worker did not complete exact governed job", err, npmResult.Status)
	}
	var npmBody []byte
	if err := admin.QueryRowContext(ctx, `SELECT envelope_json FROM scan_results WHERE organization_id=$1 AND job_id=$2`, org, npmJob.JobID).Scan(&npmBody); err != nil {
		t.Fatal(err)
	}
	var npmEnvelope execution.ScanResultEnvelope
	if err := json.Unmarshal(npmBody, &npmEnvelope); err != nil || npmEnvelope.Report.SchemaVersion != "1.6.0" || npmEnvelope.PolicyDecision == nil || npmEnvelope.Report.NPMReconciliation == nil || len(npmEnvelope.Report.NPMReconciliation.Claims) != 1 || npmEnvelope.Report.NPMReconciliation.Claims[0].State != "MATCHED_ROOT_RECORD" || npmEnvelope.Report.NPMReconciliation.Claims[0].AdditionalRecordedVersions != 1 || npmEnvelope.Report.Status != "RED" {
		t.Fatal("accepted signed result lost npm comparison or changed posture", err)
	}
	var npmSubmissionBody []byte
	if err := admin.QueryRowContext(ctx, `SELECT submission_json FROM scan_results WHERE organization_id=$1 AND job_id=$2`, org, npmJob.JobID).Scan(&npmSubmissionBody); err != nil {
		t.Fatal(err)
	}
	npmSubmission, err := execution.ParseHybridResultSubmission(npmSubmissionBody)
	if err != nil {
		t.Fatal(err)
	}
	rolledBack := compat
	rolledBack.ReportSchemaVersions = []string{"1.5.0"}
	if replay, err := store.AcceptHybridResult(ctx, org, npmSubmission, time.Now().UTC(), rolledBack); err != nil || replay.Status != execution.AcceptanceDuplicate {
		t.Fatalf("exact accepted npm retry failed after compatibility rollback: %v", err)
	}
	newNPMSubmission, err := execution.SignHybridResultSubmission(mlPrivate, edPrivate,
		npmSubmission.LeaseID, npmSubmission.LeaseAttempt, strings.Repeat("q", 32),
		npmSubmission.Signatures[0].KeyID, npmSubmission.Signatures[1].KeyID,
		npmSubmission.SignedAt, npmSubmission.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptHybridResult(ctx, org, newNPMSubmission, time.Now().UTC(), rolledBack); err == nil {
		t.Fatal("compatibility rollback accepted a new npm submission")
	}
	projected := performGET(t, api, "/v1/dashboard/assets/"+asset.ID, strings.Repeat("a", 40))
	if projected.Code != http.StatusOK || !bytes.Contains(projected.Body.Bytes(), []byte(`"schema_version":"1.4.0"`)) || !bytes.Contains(projected.Body.Bytes(), []byte(`"npm_reconciliation":{"state":"RECORDED_COMPARISON"`)) || !bytes.Contains(projected.Body.Bytes(), []byte(`"evidence_basis":"TARGET_CONTROLLED_RECORDS"`)) || !bytes.Contains(projected.Body.Bytes(), []byte(`"name":"jose"`)) || bytes.Contains(projected.Body.Bytes(), []byte(`"top_level_slot"`)) || bytes.Contains(projected.Body.Bytes(), []byte(`"integrity"`)) {
		t.Fatal("dashboard did not expose only minimized accepted npm comparison", projected.Code)
	}
	if denied := performGET(t, api, "/v1/dashboard/assets/"+asset.ID, strings.Repeat("r", 40)); denied.Code != http.StatusForbidden {
		t.Fatal("runner gained npm dashboard access", denied.Code)
	}
	if _, err := store.GetDashboardAssetDetail(ctx, "other-"+org, asset.ID, time.Now().UTC()); !errors.Is(err, postgres.ErrNotFound) {
		t.Fatal("cross-tenant npm detail was readable", err)
	}
	if err := os.WriteFile(filepath.Join(fixture, "package.json"), []byte(`{"name":"fixture","dependencies":{"jose":"^6.0.0"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{"name":"fixture","dependencies":{"jose":"^6.0.0"}},"node_modules/jose":{"version":"6.0.0"},"node_modules/other/node_modules/jose":{"version":"5.9.0"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rangeCreated := performJSON(t, api, http.MethodPost, "/v1/scan-jobs", strings.Repeat("a", 40), map[string]any{"asset_id": asset.ID, "deadline": job.Deadline, "execution_mode": job.ExecutionMode, "target": job.Target, "ruleset": job.Ruleset, "policy": job.Policy, "evidence": job.Evidence, "npm_reconciliation_required": true})
	var rangeJob execution.ScanJob
	if rangeCreated.Code != http.StatusCreated || json.Unmarshal(rangeCreated.Body.Bytes(), &rangeJob) != nil {
		t.Fatal("range evidence job was not created", rangeCreated.Code)
	}
	rangeResult, err := runner.RunOnce(ctx)
	if err != nil || rangeResult.Status != execution.AcceptanceNew {
		t.Fatal("unresolved range report was not accepted as partial evidence", err, rangeResult.Status)
	}
	var rangeBody []byte
	if err := admin.QueryRowContext(ctx, `SELECT envelope_json FROM scan_results WHERE organization_id=$1 AND job_id=$2`, org, rangeJob.JobID).Scan(&rangeBody); err != nil {
		t.Fatal(err)
	}
	var rangeEnvelope execution.ScanResultEnvelope
	if err := json.Unmarshal(rangeBody, &rangeEnvelope); err != nil || rangeEnvelope.Outcome != execution.OutcomePartial || rangeEnvelope.Report.NPMReconciliation == nil || rangeEnvelope.Report.NPMReconciliation.Claims[0].State != "UNKNOWN" || len(rangeEnvelope.Report.Errors) != 1 || rangeEnvelope.Report.Errors[0].Message != model.NPMReconciliationUnresolvedMessage || rangeEnvelope.Report.Status == model.Green {
		t.Fatal("unresolved npm record lost incomplete accepted evidence", err)
	}
	partialDetail := performGET(t, api, "/v1/dashboard/assets/"+asset.ID, strings.Repeat("a", 40))
	if partialDetail.Code != http.StatusOK || !bytes.Contains(partialDetail.Body.Bytes(), []byte(`"visibility":"PARTIAL"`)) || !bytes.Contains(partialDetail.Body.Bytes(), []byte(`"unknown":1`)) || !bytes.Contains(partialDetail.Body.Bytes(), []byte(`"reason":"REQUEST_RANGE_NOT_EVALUATED"`)) || bytes.Contains(partialDetail.Body.Bytes(), []byte(`"top_level_slot"`)) {
		t.Fatal("partial accepted range was not safely projected", partialDetail.Code)
	}
	if err := os.Remove(filepath.Join(fixture, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	missingPair := performJSON(t, api, http.MethodPost, "/v1/scan-jobs", strings.Repeat("a", 40), map[string]any{"asset_id": asset.ID, "deadline": job.Deadline, "execution_mode": job.ExecutionMode, "target": job.Target, "ruleset": job.Ruleset, "policy": job.Policy, "evidence": job.Evidence, "npm_reconciliation_required": true})
	var missingJob execution.ScanJob
	if missingPair.Code != http.StatusCreated || json.Unmarshal(missingPair.Body.Bytes(), &missingJob) != nil || missingJob.SchemaVersion != execution.NPMJobSchemaVersion {
		t.Fatal("missing-pair job was not governed", missingPair.Code)
	}
	failed, err := runner.RunOnce(ctx)
	if err != nil || failed.JobID != missingJob.JobID || failed.FailureDisposition == "" {
		t.Fatal("missing root pair did not fail through governed worker disposition", err, failed)
	}
	var signedMissing int
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM scan_results WHERE organization_id=$1 AND job_id=$2`, org, missingJob.JobID).Scan(&signedMissing); err != nil || signedMissing != 0 {
		t.Fatal("missing npm pair silently produced a signed fallback report", err, signedMissing)
	}
}
