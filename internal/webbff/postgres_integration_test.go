//go:build postgres_integration

package webbff

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/assetgraph"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/controlplane"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/evidence"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresOIDCBFFLifecycle(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	adminDB := openDB(t, ctx, adminDSN)
	t.Cleanup(func() { adminDB.Close() })
	if err := postgres.ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openDB(t, ctx, appDSN)
	defer appDB.Close()
	store := creationBFFStore(t, ctx, adminDB, appDB, appDSN)
	organizationID := fmt.Sprintf("webbff-%d", time.Now().UnixNano())
	defer cleanupOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "Web BFF Integration"}); err != nil {
		t.Fatal(err)
	}
	asset := execution.AssetContext{ID: "payments-api", Name: "Payments API", Type: "repository", Platform: "GitHub",
		Owner: execution.OwnerSnapshot{DirectoryID: "user-002", Name: "Alex Morgan", Email: "alex@example.com", Team: "Payments"}}
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	acceptRealScannedDashboardResult(t, ctx, store, organizationID, asset, now)
	seedDashboardHistoryAndRelationship(t, ctx, store, organizationID, asset, now)
	adminToken := strings.Repeat("a", 40)
	authenticator, err := controlplane.NewStaticAuthenticator([]controlplane.StaticCredential{{Token: adminToken, Principal: controlplane.Principal{
		OrganizationID: organizationID, Subject: "admin-001", Type: controlplane.PrincipalUser, Roles: []string{controlplane.RoleOrganizationAdmin},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	controlPlane, err := controlplane.NewServer(controlplane.Config{Authenticator: authenticator, Store: store, Clock: func() time.Time { return now.Add(3 * time.Minute) },
		Compatibility: execution.CompatibilityPolicy{ResultSchemaVersions: []string{execution.ResultSchemaVersion}, ReportSchemaVersions: []string{engine.ReportSchemaVersion}, RunnerVersions: []string{app.Version}, MaxClockSkew: 30 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	upstreamServer := httptest.NewTLSServer(controlPlane)
	defer upstreamServer.Close()
	upstreamClient := upstreamServer.Client()
	upstreamClient.Timeout = 5 * time.Second
	credential, _ := webaccess.NewSensitiveValue(adminToken)
	dashboardReader, err := NewEvaluationDashboardReader(EvaluationDashboardReaderConfig{OrganizationID: organizationID,
		BaseURL: upstreamServer.URL, Credential: credential}, upstreamClient)
	if err != nil {
		t.Fatal(err)
	}
	principal := webaccess.GovernedPrincipal{OrganizationID: organizationID, Subject: "user-001",
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}
	harness := newHarnessWithReader(t, webaccess.ModeEvaluation, store, principal, dashboardReader)
	sessionCookie, csrfCookie, _, _ := harness.login(t)

	sessionRequest, _ := http.NewRequest(http.MethodGet, harness.server.URL+SessionPath, nil)
	sessionRequest.AddCookie(sessionCookie)
	response, err := harness.client.Do(sessionRequest)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("session status=%d", response.StatusCode)
	}
	detailFragment := `"key_sizes_bits":[2048,3072],"estimated_security_strengths_bits":[112,128]`
	if strings.TrimSpace(os.Getenv("PQC_REAL_SCAN_REPOSITORY")) != "" {
		detailFragment = `"source_kind":"NATIVE_SIGNED_SCAN"`
	}
	for path, fragment := range map[string]string{
		"/v1/dashboard/portfolio-summary":                    `"total_assets":2`,
		"/v1/dashboard/assets/payments-api":                  detailFragment,
		"/v1/dashboard/assets/payments-api/history?limit=20": `"total":2`,
		"/v1/dashboard/assets/payments-api/history/compare?baseline_kind=EXTERNAL_EVIDENCE_IMPORT&baseline_id=dashboard-import-001&current_kind=NATIVE_SIGNED_SCAN&current_id=dashboard-real-scan": `"non_equivalence_reason":"NON_EQUIVALENT_ACQUISITION"`,
		"/v1/dashboard/assets/payments-api/relationships?limit=20": `"related_asset_id":"identity-service"`,
	} {
		request, _ := http.NewRequest(http.MethodGet, harness.server.URL+path, nil)
		request.AddCookie(sessionCookie)
		response, err := harness.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || !strings.Contains(string(body), fragment) {
			t.Fatalf("path=%s status=%d body=%s", path, response.StatusCode, body)
		}
		if path == "/v1/dashboard/assets/payments-api" {
			for _, forbidden := range []string{"semantic_facts", "rsa.GenerateKey", "testdata/repositories", "PRIVATE KEY", `"signatures"`} {
				if strings.Contains(string(body), forbidden) {
					t.Fatalf("real scan dashboard detail exposed forbidden material %q", forbidden)
				}
			}
			t.Logf("real scan dashboard detail=%s", body)
			writeRealScanQualificationOutput(t, body)
		}
	}

	logout, _ := http.NewRequest(http.MethodPost, harness.server.URL+LogoutPath, nil)
	logout.Header.Set("Origin", harness.server.URL)
	logout.Header.Set("Sec-Fetch-Site", "same-origin")
	logout.Header.Set("X-PQCScan-CSRF", csrfCookie.Value)
	logout.AddCookie(sessionCookie)
	logout.AddCookie(csrfCookie)
	response, err = harness.client.Do(logout)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status=%d", response.StatusCode)
	}
}

func seedDashboardHistoryAndRelationship(t *testing.T, ctx context.Context, store *postgres.Store, organizationID string, asset execution.AssetContext, now time.Time) {
	t.Helper()
	identity := execution.AssetContext{ID: "identity-service", Name: "Identity Service", Type: "repository", Platform: "GitHub",
		Owner: execution.OwnerSnapshot{DirectoryID: "user-003", Name: "Jordan Lee", Email: "jordan@example.com", Team: "Identity"}}
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", identity); err != nil {
		t.Fatal(err)
	}
	relationship := assetgraph.Relationship{SchemaVersion: assetgraph.SchemaVersion, ID: "payments-calls-identity", Version: 1,
		SourceAssetID: asset.ID, TargetAssetID: identity.ID, TypeID: "calls",
		Attributes: map[string]any{},
		Provenance: assetgraph.Provenance{Kind: "manual", SourceID: "admin-001", ObservedAt: now.Add(-2 * time.Hour), Confidence: "verified"},
		ValidFrom:  now.Add(-2 * time.Hour)}
	if _, err := store.RegisterAssetRelationship(ctx, organizationID, "admin-001", relationship); err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"rsa","properties":{"key_bits":1024}}]}]}`)
	digest, err := contentdigest.Compute(payload, contentdigest.DefaultAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := evidence.NewDefault()
	if err != nil {
		t.Fatal(err)
	}
	batch, err := gateway.Normalize(ctx, evidence.Envelope{SchemaVersion: evidence.SchemaVersion, ImportID: "dashboard-import-001", AssetID: asset.ID,
		Format: evidence.FormatSARIF, Source: evidence.Source{Name: "Synthetic Qualification Import", Version: "1.0.0", IntegrationID: "qualification-import"},
		Target: evidence.Target{Kind: "repository", Identifier: "qualification/payments", Revision: "baseline"}, CollectedAt: now.Add(-time.Hour),
		PayloadDigest: digest, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterEvidenceImport(ctx, organizationID, "admin-001", batch); err != nil {
		t.Fatal(err)
	}
}

func writeRealScanQualificationOutput(t *testing.T, body []byte) {
	t.Helper()
	output := strings.TrimSpace(os.Getenv("PQC_REAL_SCAN_DASHBOARD_OUTPUT"))
	if output == "" {
		return
	}
	if !filepath.IsAbs(output) {
		t.Fatal("PQC_REAL_SCAN_DASHBOARD_OUTPUT must be an absolute private temporary path")
	}
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatalf("create real scan dashboard qualification output: %v", err)
	}
	if _, err := file.Write(body); err != nil {
		file.Close()
		t.Fatalf("write real scan dashboard qualification output: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close real scan dashboard qualification output: %v", err)
	}
}

func acceptRealScannedDashboardResult(t *testing.T, ctx context.Context, store *postgres.Store, organizationID string, asset execution.AssetContext, now time.Time) {
	t.Helper()
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const commit = "0123456789abcdef0123456789abcdef01234567"
	job := execution.ScanJob{SchemaVersion: execution.JobSchemaVersion, JobID: "dashboard-real-scan", OrganizationID: organizationID,
		RequestedAt: now.Add(-time.Minute), RequestedBy: "admin-001", Deadline: now.Add(10 * time.Minute), ExecutionMode: execution.ExecutionManaged, Asset: asset,
		Target:  execution.Target{Kind: "repository", Repository: &execution.RepositoryTarget{IntegrationID: "local-real-scan", RepositoryID: "qualification/rsa", Ref: "refs/heads/main", CommitSHA: commit}},
		Ruleset: execution.RulesetRef{Name: "pqcscan-default", Version: "1.0.0", Digest: digest}, Policy: execution.PolicyRef{Name: "pqc-readiness", Version: "1.0.0", Digest: digest},
		Evidence: execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}}
	runnerID := "dashboard-runner"
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x47}, ed25519.SeedSize))
	var mlSeed [mldsa65.SeedSize]byte
	for index := range mlSeed {
		mlSeed[index] = byte(index + 9)
	}
	mlPublic, mlPrivate := mldsa65.NewKeyFromSeed(&mlSeed)
	for _, key := range []execution.RunnerVerificationKey{
		{OrganizationID: organizationID, RunnerID: runnerID, KeyID: "dashboard-ml-key", Algorithm: execution.SignatureMLDSA65, PublicKey: mlPublic.Bytes(), ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)},
		{OrganizationID: organizationID, RunnerID: runnerID, KeyID: "dashboard-ed-key", Algorithm: execution.SignatureEd25519, PublicKey: edPrivate.Public().(ed25519.PublicKey), ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)},
	} {
		if err := store.RegisterRunnerKey(ctx, "admin-001", key); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.CreateJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	compatibility := execution.CompatibilityPolicy{ResultSchemaVersions: []string{execution.ResultSchemaVersion}, ReportSchemaVersions: []string{engine.ReportSchemaVersion}, RunnerVersions: []string{app.Version}, MaxClockSkew: 30 * time.Second}
	signers := execution.HybridSignatureKeyRefs("dashboard-ml-key", "dashboard-ed-key")
	leased, err := store.LeaseNextJob(ctx, organizationID, runnerID, app.Version, execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], now, 5*time.Minute, compatibility)
	if err != nil {
		t.Fatal(err)
	}
	scanEngine, err := engine.NewDefault(app.Version)
	if err != nil {
		t.Fatal(err)
	}
	scanRoot := realScanRepository(t)
	reportValue, err := scanEngine.ScanRepository(ctx, engine.RepositoryRequest{Target: scanRoot, Asset: executionAsset(asset)})
	if err != nil {
		t.Fatal(err)
	}
	completedAt := now.Add(time.Minute)
	reportValue.Target = job.Target.Repository.RepositoryID + "@" + commit
	reportValue.GeneratedAt = completedAt
	reportValue.Asset.LastScanned = completedAt
	for index := range reportValue.Findings {
		reportValue.Findings[index].Evidence = ""
		reportValue.Findings[index].SemanticFacts = nil
	}
	envelope := execution.ScanResultEnvelope{SchemaVersion: execution.ResultSchemaVersion, JobID: job.JobID, OrganizationID: organizationID, AssetID: asset.ID,
		Outcome: execution.OutcomeCompleted, Runner: execution.RunnerIdentity{ID: runnerID, Version: app.Version, Mode: execution.ExecutionManaged},
		StartedAt: now.Add(time.Second), CompletedAt: completedAt, Target: execution.TargetIdentity{Kind: "repository", RepositoryID: job.Target.Repository.RepositoryID, CommitSHA: commit},
		Ruleset: job.Ruleset, Policy: job.Policy, Evidence: job.Evidence, Report: reportValue}
	submission, err := execution.SignHybridResultSubmission(mlPrivate, edPrivate, leased.Lease.ID, leased.Lease.Attempt, strings.Repeat("r", 32), signers[0].KeyID, signers[1].KeyID, completedAt.Add(time.Second), envelope)
	if err != nil {
		t.Fatal(err)
	}
	if decision, err := store.AcceptHybridResult(ctx, organizationID, submission, now.Add(2*time.Minute), compatibility); err != nil || decision.Status != execution.AcceptanceNew {
		t.Fatalf("accept real scanned result decision=%+v error=%v", decision, err)
	}
}

func realScanRepository(t *testing.T) string {
	t.Helper()
	configured := strings.TrimSpace(os.Getenv("PQC_REAL_SCAN_REPOSITORY"))
	if configured == "" {
		return filepath.Join("..", "..", "testdata", "repositories", "rsa")
	}
	if !filepath.IsAbs(configured) || filepath.Clean(configured) != configured {
		t.Fatal("PQC_REAL_SCAN_REPOSITORY must be a clean absolute path")
	}
	info, err := os.Lstat(configured)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("PQC_REAL_SCAN_REPOSITORY must be an existing non-symlink directory")
	}
	resolved, err := filepath.EvalSymlinks(configured)
	if err != nil || filepath.Clean(resolved) != configured {
		t.Fatal("PQC_REAL_SCAN_REPOSITORY must have a stable canonical path")
	}
	return configured
}

func executionAsset(asset execution.AssetContext) model.Asset {
	return model.Asset{ID: asset.ID, Name: asset.Name, Type: asset.Type, Platform: asset.Platform,
		Owner: &model.Owner{Name: asset.Owner.Name, Email: asset.Owner.Email, Team: asset.Owner.Team}}
}

func openDB(t *testing.T, ctx context.Context, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		t.Fatal(err)
	}
	return db
}

func cleanupOrganization(t *testing.T, db *sql.DB, organizationID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Errorf("cleanup begin: %v", err)
		return
	}
	defer tx.Rollback()
	for _, statement := range []string{
		`DELETE FROM platform_component_heartbeats WHERE organization_id=$1`,
		`DELETE FROM result_receipts WHERE organization_id=$1`,
		`DELETE FROM scan_results WHERE organization_id=$1`,
		`DELETE FROM scan_leases WHERE organization_id=$1`,
		`DELETE FROM scan_jobs WHERE organization_id=$1`,
		`DELETE FROM runner_keys WHERE organization_id=$1`,
		`DELETE FROM web_sessions WHERE organization_id=$1`,
		`DELETE FROM evidence_imports WHERE organization_id=$1`,
		`DELETE FROM asset_relationships WHERE organization_id=$1`,
		`DELETE FROM assets WHERE organization_id=$1`,
		`DELETE FROM audit_events WHERE organization_id=$1`,
		`DELETE FROM organizations WHERE id=$1`,
	} {
		if _, err := tx.ExecContext(ctx, statement, organizationID); err != nil {
			t.Errorf("cleanup statement: %v", err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		t.Errorf("cleanup commit: %v", err)
	}
}
