//go:build postgres_integration

package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/evidence"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/storage/postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestAuthenticatedPostgresLifecycle(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"))
	appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PQC_POSTGRES_ADMIN_TEST_DSN and PQC_POSTGRES_APP_TEST_DSN to run API integration tests")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	adminDB := openAPIIntegrationDB(t, ctx, adminDSN)
	t.Cleanup(func() { adminDB.Close() })
	if err := postgres.ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openAPIIntegrationDB(t, ctx, appDSN)
	t.Cleanup(func() { appDB.Close() })
	store, err := postgres.New(appDB)
	if err != nil {
		t.Fatal(err)
	}
	organizationID := fmt.Sprintf("api-integration-%d", time.Now().UnixNano())
	t.Cleanup(func() { cleanupAPIOrganization(t, adminDB, organizationID) })
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "API Integration"}); err != nil {
		t.Fatal(err)
	}

	adminToken, runnerToken, controllerToken := strings.Repeat("a", 40), strings.Repeat("r", 40), strings.Repeat("c", 40)
	authenticator, err := NewStaticAuthenticator([]StaticCredential{
		{Token: adminToken, Principal: Principal{OrganizationID: organizationID, Subject: "admin-001", Type: PrincipalUser, Roles: []string{RoleOrganizationAdmin}}},
		{Token: runnerToken, Principal: Principal{OrganizationID: organizationID, Subject: "runner-001", Type: PrincipalRunner, Roles: []string{RoleRunner}}},
		{Token: controllerToken, Principal: Principal{OrganizationID: organizationID, Subject: "controller-001", Type: PrincipalDiscoveryController, Roles: []string{RoleDiscoveryController}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	server, err := NewServer(Config{Authenticator: authenticator, Store: store, Clock: func() time.Time { return now }, Compatibility: execution.CompatibilityPolicy{
		ResultSchemaVersions: []string{execution.ResultSchemaVersion}, ReportSchemaVersions: []string{"1.4.0"}, RunnerVersions: []string{"0.24.0"}, MaxClockSkew: 30 * time.Second,
	}})
	if err != nil {
		t.Fatal(err)
	}
	controllerResponse := performJSON(t, server, http.MethodPost, "/v1/controller/discovery/lifecycle/reconcile", controllerToken, map[string]any{})
	assertAPIStatus(t, controllerResponse.Code, http.StatusNoContent, controllerResponse.Body.String())
	adminControllerResponse := performJSON(t, server, http.MethodPost, "/v1/controller/discovery/lifecycle/reconcile", adminToken, map[string]any{})
	assertAPIStatus(t, adminControllerResponse.Code, http.StatusForbidden, adminControllerResponse.Body.String())

	assetResponse := performJSON(t, server, http.MethodPut, "/v1/assets/payments", adminToken, map[string]any{
		"name": "Payments", "type": "repository", "platform": "GitHub",
		"owner": map[string]any{"directory_id": "user-002", "name": "Alex Morgan", "email": "alex@example.com", "team": "Payments"},
	})
	assertAPIStatus(t, assetResponse.Code, http.StatusOK, assetResponse.Body.String())
	identityResponse := performJSON(t, server, http.MethodPut, "/v1/assets/identity", adminToken, map[string]any{
		"name": "Identity", "type": "repository", "platform": "GitHub",
		"owner": map[string]any{"directory_id": "user-003", "name": "Jordan Lee", "email": "jordan@example.com", "team": "Identity"},
	})
	assertAPIStatus(t, identityResponse.Code, http.StatusOK, identityResponse.Body.String())
	catalogResponse := performGET(t, server, "/v1/asset-relationship-types", adminToken)
	assertAPIStatus(t, catalogResponse.Code, http.StatusOK, catalogResponse.Body.String())
	if !strings.Contains(catalogResponse.Body.String(), `"id":"calls"`) {
		t.Fatalf("relationship catalog missing calls: %s", catalogResponse.Body.String())
	}
	attributeSet := apiAttributeSet(now)
	attributeSet.Provenance.SourceID = "admin-001"
	attributeResponse := performJSON(t, server, http.MethodPost, "/v1/assets/payments/attribute-sets", adminToken, attributeSet)
	assertAPIStatus(t, attributeResponse.Code, http.StatusCreated, attributeResponse.Body.String())
	if !strings.Contains(attributeResponse.Body.String(), `"state":"REGISTERED"`) || !strings.Contains(attributeResponse.Body.String(), `"digest":"sha3-384:`) {
		t.Fatalf("unexpected attribute response: %s", attributeResponse.Body.String())
	}
	attributeRead := performGET(t, server, "/v1/assets/payments/attribute-sets/1", adminToken)
	assertAPIStatus(t, attributeRead.Code, http.StatusOK, attributeRead.Body.String())
	relationship := apiRelationship(now)
	relationship.Provenance.SourceID = "admin-001"
	relationship.TargetAssetID = "identity"
	relationshipResponse := performJSON(t, server, http.MethodPost, "/v1/asset-relationships", adminToken, relationship)
	assertAPIStatus(t, relationshipResponse.Code, http.StatusCreated, relationshipResponse.Body.String())
	if !strings.Contains(relationshipResponse.Body.String(), `"type_id":"calls"`) || !strings.Contains(relationshipResponse.Body.String(), `"state":"REGISTERED"`) {
		t.Fatalf("unexpected relationship response: %s", relationshipResponse.Body.String())
	}
	relationshipRead := performGET(t, server, "/v1/asset-relationships/"+relationship.ID+"/versions/1", adminToken)
	assertAPIStatus(t, relationshipRead.Code, http.StatusOK, relationshipRead.Body.String())
	profile := apiPolicyProfile(now)
	profile.ID = organizationID + ".crypto-baseline"
	profile.Issuer.ID = organizationID
	profileResponse := performJSON(t, server, http.MethodPost, "/v1/policy-profiles", adminToken, profile)
	assertAPIStatus(t, profileResponse.Code, http.StatusCreated, profileResponse.Body.String())
	if !strings.Contains(profileResponse.Body.String(), `"state":"REGISTERED"`) || !strings.Contains(profileResponse.Body.String(), `"digest":"sha3-384:`) || strings.Contains(profileResponse.Body.String(), `"state":"ACTIVE"`) {
		t.Fatalf("policy profile response has incorrect state or digest: %s", profileResponse.Body.String())
	}
	profileRead := performGET(t, server, "/v1/policy-profiles/"+profile.ID+"/versions/"+profile.Version, adminToken)
	assertAPIStatus(t, profileRead.Code, http.StatusOK, profileRead.Body.String())
	if !strings.Contains(profileRead.Body.String(), `"id":"`+profile.ID+`"`) {
		t.Fatalf("policy profile read did not return registered identity: %s", profileRead.Body.String())
	}
	evidencePayload := json.RawMessage(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"rsa","properties":{"key_bits":1024}}]}]}`)
	evidenceDigest, err := contentdigest.Compute(evidencePayload, contentdigest.DefaultAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	evidenceEnvelope := evidence.Envelope{SchemaVersion: evidence.SchemaVersion, ImportID: "import-001", AssetID: "payments", Format: evidence.FormatSARIF,
		Source:      evidence.Source{Name: "External Scanner", Version: "7.0.0", IntegrationID: "external-001"},
		Target:      evidence.Target{Kind: "repository", Identifier: "example/payments", Revision: "abc123"},
		CollectedAt: now, PayloadDigest: evidenceDigest, Payload: evidencePayload}
	evidenceResponse := performJSON(t, server, http.MethodPost, "/v1/evidence-imports", adminToken, evidenceEnvelope)
	assertAPIStatus(t, evidenceResponse.Code, http.StatusCreated, evidenceResponse.Body.String())
	if !strings.Contains(evidenceResponse.Body.String(), `"acquisition_type":"EXTERNAL_EVIDENCE_IMPORT"`) || !strings.Contains(evidenceResponse.Body.String(), `"trust":"CUSTOMER_ATTESTED"`) || !strings.Contains(evidenceResponse.Body.String(), `"readiness_status":"RED"`) {
		t.Fatalf("unexpected evidence import response: %s", evidenceResponse.Body.String())
	}
	evidenceRead := performGET(t, server, "/v1/evidence-imports/import-001", adminToken)
	assertAPIStatus(t, evidenceRead.Code, http.StatusOK, evidenceRead.Body.String())
	if evidenceRead.Body.String() != evidenceResponse.Body.String() {
		t.Fatalf("evidence read changed immutable record: create=%s read=%s", evidenceResponse.Body.String(), evidenceRead.Body.String())
	}

	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x51}, ed25519.SeedSize))
	keyResponse := performJSON(t, server, http.MethodPost, "/v1/runners/runner-001/keys", adminToken, map[string]any{
		"key_id": "key-001", "algorithm": execution.SignatureEd25519,
		"public_key_base64": base64.StdEncoding.EncodeToString(privateKey.Public().(ed25519.PublicKey)),
		"valid_from":        now.Add(-time.Hour), "valid_until": now.Add(time.Hour),
	})
	assertAPIStatus(t, keyResponse.Code, http.StatusCreated, keyResponse.Body.String())
	var mlSeed [mldsa65.SeedSize]byte
	for index := range mlSeed {
		mlSeed[index] = byte(index + 21)
	}
	mlPublic, _ := mldsa65.NewKeyFromSeed(&mlSeed)
	mlKeyResponse := performJSON(t, server, http.MethodPost, "/v1/runners/runner-001/keys", adminToken, map[string]any{
		"key_id": "ml-key-001", "algorithm": execution.SignatureMLDSA65,
		"public_key_base64": base64.StdEncoding.EncodeToString(mlPublic.Bytes()),
		"valid_from":        now.Add(-time.Hour), "valid_until": now.Add(time.Hour),
	})
	assertAPIStatus(t, mlKeyResponse.Code, http.StatusCreated, mlKeyResponse.Body.String())
	revokeResponse := performJSON(t, server, http.MethodPost, "/v1/runners/runner-001/keys/ml-key-001/revoke", adminToken, map[string]any{})
	assertAPIStatus(t, revokeResponse.Code, http.StatusOK, revokeResponse.Body.String())
	repeatedRevoke := performJSON(t, server, http.MethodPost, "/v1/runners/runner-001/keys/ml-key-001/revoke", adminToken, map[string]any{})
	assertAPIStatus(t, repeatedRevoke.Code, http.StatusOK, repeatedRevoke.Body.String())
	if revokeResponse.Body.String() != repeatedRevoke.Body.String() {
		t.Fatalf("idempotent API revocation changed response: first=%s second=%s", revokeResponse.Body.String(), repeatedRevoke.Body.String())
	}
	var activeMLSeed [mldsa65.SeedSize]byte
	for index := range activeMLSeed {
		activeMLSeed[index] = byte(index + 31)
	}
	activeMLPublic, activeMLPrivate := mldsa65.NewKeyFromSeed(&activeMLSeed)
	activeMLResponse := performJSON(t, server, http.MethodPost, "/v1/runners/runner-001/keys", adminToken, map[string]any{
		"key_id": "ml-key-002", "algorithm": execution.SignatureMLDSA65,
		"public_key_base64": base64.StdEncoding.EncodeToString(activeMLPublic.Bytes()),
		"valid_from":        now.Add(-time.Hour), "valid_until": now.Add(time.Hour),
	})
	assertAPIStatus(t, activeMLResponse.Code, http.StatusCreated, activeMLResponse.Body.String())

	jobResponse := performJSON(t, server, http.MethodPost, "/v1/scan-jobs", adminToken, map[string]any{
		"asset_id": "payments", "deadline": now.Add(15 * time.Minute), "execution_mode": "managed",
		"target":   map[string]any{"kind": "repository", "repository": map[string]any{"integration_id": "github-001", "repository_id": "example/payments", "ref": "refs/heads/main", "commit_sha": "0123456789abcdef0123456789abcdef01234567"}},
		"ruleset":  map[string]any{"name": "default", "version": "1.0.0", "digest": testDigest},
		"policy":   map[string]any{"name": "readiness", "version": "1.0.0", "digest": testDigest},
		"evidence": map[string]any{"mode": "metadata-only", "max_snippet_bytes": 0},
	})
	assertAPIStatus(t, jobResponse.Code, http.StatusCreated, jobResponse.Body.String())
	var job execution.ScanJob
	if err := json.Unmarshal(jobResponse.Body.Bytes(), &job); err != nil {
		t.Fatal(err)
	}

	signers := execution.HybridSignatureKeyRefs("ml-key-002", "key-001")
	leaseResponse := performJSON(t, server, http.MethodPost, "/v1/runner/leases", runnerToken,
		map[string]any{"runner_version": "0.24.0", "execution_mode": "managed", "signature_profile": execution.HybridSignatureProfile, "signers": signers, "ttl_seconds": 300})
	assertAPIStatus(t, leaseResponse.Code, http.StatusOK, leaseResponse.Body.String())
	var leased struct {
		Job   execution.ScanJob `json:"job"`
		Lease leaseView         `json:"lease"`
	}
	if err := json.Unmarshal(leaseResponse.Body.Bytes(), &leased); err != nil {
		t.Fatal(err)
	}
	if leased.Job.JobID != job.JobID || leased.Lease.RunnerID != "runner-001" || leased.Lease.OrganizationID != organizationID || leased.Lease.SignatureProfile != execution.HybridSignatureProfile || len(leased.Lease.Signers) != 2 {
		t.Fatalf("unexpected lease response: %+v", leased)
	}

	completedAt := now.Add(time.Minute)
	report := model.Report{SchemaVersion: "1.4.0", ToolVersion: "0.24.0", GeneratedAt: completedAt,
		Target: "example/payments@0123456789abcdef0123456789abcdef01234567",
		Asset: model.Asset{ID: "payments", Name: "Payments", Type: "repository", Platform: "GitHub", LastScanned: completedAt,
			Owner: &model.Owner{Name: "Alex Morgan", Email: "alex@example.com", Team: "Payments"}},
		Status: model.Gray, Summary: map[model.Status]int{model.Gray: 0}, Findings: []model.Finding{}, CBOM: []model.Component{}, Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1}}
	envelope := execution.ScanResultEnvelope{SchemaVersion: execution.ResultSchemaVersion, JobID: job.JobID, OrganizationID: organizationID,
		AssetID: "payments", Outcome: execution.OutcomeCompleted, Runner: execution.RunnerIdentity{ID: "runner-001", Version: "0.24.0", Mode: execution.ExecutionManaged},
		StartedAt: now.Add(time.Second), CompletedAt: completedAt,
		Target:  execution.TargetIdentity{Kind: "repository", RepositoryID: "example/payments", CommitSHA: "0123456789abcdef0123456789abcdef01234567"},
		Ruleset: job.Ruleset, Policy: job.Policy, Evidence: job.Evidence, Report: report}
	submission, err := execution.SignHybridResultSubmission(activeMLPrivate, privateKey, leased.Lease.ID, leased.Lease.Attempt,
		strings.Repeat("i", 32), "ml-key-002", "key-001", completedAt.Add(time.Second), envelope)
	if err != nil {
		t.Fatal(err)
	}
	acceptedAt := now.Add(2 * time.Minute)
	server.clock = func() time.Time { return acceptedAt }
	legacySubmission, err := execution.SignResultSubmission(privateKey, leased.Lease.ID, leased.Lease.Attempt,
		strings.Repeat("d", 32), "key-001", completedAt.Add(time.Second), envelope)
	if err != nil {
		t.Fatal(err)
	}
	downgradeResponse := performRawJSON(t, server, "/v1/runner/results", runnerToken, legacySubmission)
	assertAPIStatus(t, downgradeResponse.Code, http.StatusBadRequest, downgradeResponse.Body.String())

	resultResponse := performRawJSON(t, server, "/v1/runner/results/hybrid", runnerToken, submission)
	assertAPIStatus(t, resultResponse.Code, http.StatusOK, resultResponse.Body.String())
	if !strings.Contains(resultResponse.Body.String(), `"status":"ACCEPTED"`) || !strings.Contains(resultResponse.Body.String(), `"signature_profile":"ML-DSA-65+Ed25519-v1"`) || !strings.Contains(resultResponse.Body.String(), `"signers"`) || strings.Contains(resultResponse.Body.String(), `"Status"`) {
		t.Fatalf("unexpected acceptance response: %s", resultResponse.Body.String())
	}
	retryResponse := performRawJSON(t, server, "/v1/runner/results/hybrid", runnerToken, submission)
	assertAPIStatus(t, retryResponse.Code, http.StatusOK, retryResponse.Body.String())
	if !strings.Contains(retryResponse.Body.String(), `"status":"DUPLICATE"`) {
		t.Fatalf("exact retry did not return duplicate receipt: %s", retryResponse.Body.String())
	}

	server.clock = func() time.Time { return now.Add(3 * time.Minute) }
	lifecycleJobResponse := performJSON(t, server, http.MethodPost, "/v1/scan-jobs", adminToken, map[string]any{
		"asset_id": "payments", "deadline": now.Add(15 * time.Minute), "execution_mode": "managed",
		"target":   map[string]any{"kind": "repository", "repository": map[string]any{"integration_id": "github-001", "repository_id": "example/payments", "ref": "refs/heads/main", "commit_sha": "0123456789abcdef0123456789abcdef01234567"}},
		"ruleset":  map[string]any{"name": "default", "version": "1.0.0", "digest": testDigest},
		"policy":   map[string]any{"name": "readiness", "version": "1.0.0", "digest": testDigest},
		"evidence": map[string]any{"mode": "metadata-only", "max_snippet_bytes": 0},
	})
	assertAPIStatus(t, lifecycleJobResponse.Code, http.StatusCreated, lifecycleJobResponse.Body.String())
	var lifecycleJob execution.ScanJob
	if err := json.Unmarshal(lifecycleJobResponse.Body.Bytes(), &lifecycleJob); err != nil {
		t.Fatal(err)
	}
	lifecycleLeaseResponse := performJSON(t, server, http.MethodPost, "/v1/runner/leases", runnerToken,
		map[string]any{"runner_version": "0.24.0", "execution_mode": "managed", "signature_profile": execution.HybridSignatureProfile, "signers": signers, "ttl_seconds": 300})
	assertAPIStatus(t, lifecycleLeaseResponse.Code, http.StatusOK, lifecycleLeaseResponse.Body.String())
	var lifecycleLease struct {
		Job   execution.ScanJob `json:"job"`
		Lease leaseView         `json:"lease"`
	}
	if err := json.Unmarshal(lifecycleLeaseResponse.Body.Bytes(), &lifecycleLease); err != nil {
		t.Fatal(err)
	}
	server.clock = func() time.Time { return now.Add(4 * time.Minute) }
	heartbeatResponse := performJSON(t, server, http.MethodPost, "/v1/runner/leases/"+lifecycleLease.Lease.ID+"/heartbeat", runnerToken,
		map[string]any{"job_id": lifecycleJob.JobID, "lease_attempt": lifecycleLease.Lease.Attempt, "ttl_seconds": 300})
	assertAPIStatus(t, heartbeatResponse.Code, http.StatusOK, heartbeatResponse.Body.String())
	if !strings.Contains(heartbeatResponse.Body.String(), `"active":true`) || !strings.Contains(heartbeatResponse.Body.String(), `"job_state":"RUNNING"`) {
		t.Fatalf("unexpected heartbeat response: %s", heartbeatResponse.Body.String())
	}
	server.clock = func() time.Time { return now.Add(5 * time.Minute) }
	cancelResponse := performJSON(t, server, http.MethodPost, "/v1/scan-jobs/"+lifecycleJob.JobID+"/cancel", adminToken, map[string]any{})
	assertAPIStatus(t, cancelResponse.Code, http.StatusOK, cancelResponse.Body.String())
	heartbeatResponse = performJSON(t, server, http.MethodPost, "/v1/runner/leases/"+lifecycleLease.Lease.ID+"/heartbeat", runnerToken,
		map[string]any{"job_id": lifecycleJob.JobID, "lease_attempt": lifecycleLease.Lease.Attempt, "ttl_seconds": 300})
	assertAPIStatus(t, heartbeatResponse.Code, http.StatusOK, heartbeatResponse.Body.String())
	if !strings.Contains(heartbeatResponse.Body.String(), `"active":false`) || !strings.Contains(heartbeatResponse.Body.String(), `"cancel_requested":true`) || !strings.Contains(heartbeatResponse.Body.String(), `"job_state":"CANCELLED"`) {
		t.Fatalf("cancellation heartbeat did not close lifecycle: %s", heartbeatResponse.Body.String())
	}
}

func openAPIIntegrationDB(t *testing.T, ctx context.Context, dsn string) *sql.DB {
	t.Helper()
	database, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.PingContext(ctx); err != nil {
		database.Close()
		t.Fatal(err)
	}
	return database
}

func cleanupAPIOrganization(t *testing.T, database *sql.DB, organizationID string) {
	t.Helper()
	for _, statement := range []string{
		`DELETE FROM platform_component_heartbeats WHERE organization_id=$1`,
		`DELETE FROM result_receipts WHERE organization_id=$1`, `DELETE FROM scan_results WHERE organization_id=$1`,
		`DELETE FROM scan_job_failures WHERE organization_id=$1`,
		`DELETE FROM scan_leases WHERE organization_id=$1`, `DELETE FROM scan_jobs WHERE organization_id=$1`,
		`DELETE FROM evidence_imports WHERE organization_id=$1`,
		`DELETE FROM policy_profiles WHERE organization_id=$1`,
		`DELETE FROM runner_keys WHERE organization_id=$1`, `DELETE FROM asset_relationships WHERE organization_id=$1`,
		`DELETE FROM asset_attribute_sets WHERE organization_id=$1`, `DELETE FROM assets WHERE organization_id=$1`,
		`DELETE FROM audit_events WHERE organization_id=$1`, `DELETE FROM organizations WHERE id=$1`,
	} {
		if _, err := database.Exec(statement, organizationID); err != nil {
			t.Errorf("integration cleanup: %v", err)
		}
	}
}

func assertAPIStatus(t *testing.T, got, want int, body string) {
	t.Helper()
	if got != want {
		t.Fatalf("status=%d want=%d body=%s", got, want, body)
	}
}
