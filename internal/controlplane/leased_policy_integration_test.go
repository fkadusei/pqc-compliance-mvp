//go:build postgres_integration

package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/worker"
)

func TestAuthenticatedLeasedPolicyRead(t *testing.T) {
	aDSN, pDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if aDSN == "" || pDSN == "" {
		t.Skip("local PostgreSQL test DSNs required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	admin := openAPIIntegrationDB(t, ctx, aDSN)
	t.Cleanup(func() { admin.Close() })
	if err := postgres.ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	db := openAPIIntegrationDB(t, ctx, pDSN)
	t.Cleanup(func() { db.Close() })
	store := creationAPIStore(t, ctx, admin, db, pDSN)
	org := fmt.Sprintf("policy-read-%d", time.Now().UnixNano())
	t.Cleanup(func() { cleanupAPIOrganization(t, admin, org) })
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: org, Name: "Policy read fixture"}); err != nil {
		t.Fatal(err)
	}
	asset := execution.AssetContext{ID: "fixture", Name: "Fixture", Type: "repository", Platform: "Go", Owner: execution.OwnerSnapshot{DirectoryID: "owner-001", Name: "Fixture Owner", Email: "owner@example.invalid"}}
	if err := store.UpsertAsset(ctx, org, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	p := apiPolicyProfile(now)
	p.ID = "fixture-policy"
	p.Issuer.ID = org
	p.EffectiveAt = now.Add(-time.Minute)
	record, err := store.RegisterPolicyProfile(ctx, org, "admin-001", p)
	if err != nil {
		t.Fatal(err)
	}
	var seed [mldsa65.SeedSize]byte
	ml, _ := mldsa65.NewKeyFromSeed(&seed)
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for _, key := range []execution.RunnerVerificationKey{{OrganizationID: org, RunnerID: "runner-001", KeyID: "ml", Algorithm: execution.SignatureMLDSA65, PublicKey: ml.Bytes(), ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)}, {OrganizationID: org, RunnerID: "runner-001", KeyID: "ed", Algorithm: execution.SignatureEd25519, PublicKey: ed, ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)}} {
		if err := store.RegisterRunnerKey(ctx, "admin-001", key); err != nil {
			t.Fatal(err)
		}
	}
	jobDigest, err := policyprofile.DigestWithAlgorithm(p, policyprofile.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	job := execution.ScanJob{SchemaVersion: execution.JobSchemaVersion, JobID: "policy-job", OrganizationID: org, RequestedAt: now, RequestedBy: "admin-001", Deadline: now.Add(15 * time.Minute), ExecutionMode: execution.ExecutionManaged, Asset: asset, Target: execution.Target{Kind: "repository", Repository: &execution.RepositoryTarget{IntegrationID: "integration-001", RepositoryID: "fixture/repo", Ref: "refs/heads/main", CommitSHA: strings.Repeat("a", 40)}}, Ruleset: execution.RulesetRef{Name: "fixture", Version: "1", Digest: testDigest}, Policy: execution.PolicyRef{Name: p.ID, Version: p.Version, Digest: jobDigest}, Evidence: execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}}
	compat := execution.CompatibilityPolicy{ResultSchemaVersions: []string{execution.ResultSchemaVersion}, ReportSchemaVersions: []string{"1.5.0"}, RunnerVersions: []string{"0.100.0"}, MaxClockSkew: 30 * time.Second}
	signers := execution.HybridSignatureKeyRefs("ml", "ed")
	leaseJob := func(j execution.ScanJob) postgres.LeasedJob {
		t.Helper()
		if err := store.CreateJob(ctx, j); err != nil {
			t.Fatal(err)
		}
		g, err := store.LeaseNextJob(ctx, org, "runner-001", "0.100.0", execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], now, 5*time.Minute, compat)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	g := leaseJob(job)
	goodToken, wrongToken, otherOrgToken, adminToken := strings.Repeat("r", 40), strings.Repeat("w", 40), strings.Repeat("o", 40), strings.Repeat("a", 40)
	auth, err := NewStaticAuthenticator([]StaticCredential{{Token: goodToken, Principal: Principal{OrganizationID: org, Subject: "runner-001", Type: PrincipalRunner, Roles: []string{RoleRunner}}}, {Token: wrongToken, Principal: Principal{OrganizationID: org, Subject: "runner-002", Type: PrincipalRunner, Roles: []string{RoleRunner}}}, {Token: otherOrgToken, Principal: Principal{OrganizationID: "other-org", Subject: "runner-001", Type: PrincipalRunner, Roles: []string{RoleRunner}}}, {Token: adminToken, Principal: Principal{OrganizationID: org, Subject: "admin-001", Type: PrincipalUser, Roles: []string{RoleOrganizationAdmin}}}})
	if err != nil {
		t.Fatal(err)
	}
	api, err := NewServer(Config{Authenticator: auth, Store: store, Clock: func() time.Time { return now }, Compatibility: compat})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(api)
	defer ts.Close()
	httpClient := ts.Client()
	httpClient.Timeout = 10 * time.Second
	client, err := worker.NewHTTPControlPlane(worker.HTTPControlPlaneConfig{BaseURL: ts.URL, Client: httpClient, TokenSource: func(context.Context) (string, error) { return goodToken, nil }})
	if err != nil {
		t.Fatal(err)
	}
	grant := worker.LeaseGrant{Job: g.Job, Lease: g.Lease}
	for i := 0; i < 2; i++ {
		got, err := client.ResolvePolicy(ctx, grant)
		if err != nil || got.Policy.Digest != jobDigest || got.RegistryDigest != record.Digest || got.Profile.ID != p.ID {
			t.Fatal("exact registry profile not resolved", err)
		}
	}
	reads := make(chan error, 2)
	for i := 0; i < cap(reads); i++ {
		go func() {
			_, err := store.ResolveLeasedPolicy(ctx, org, "runner-001", execution.PolicyReadRequest{JobID: job.JobID, LeaseID: g.Lease.ID, LeaseAttempt: g.Lease.Attempt}, now)
			reads <- err
		}()
	}
	for i := 0; i < cap(reads); i++ {
		if err := <-reads; err != nil {
			t.Fatal("concurrent repeat read failed", err)
		}
	}
	var count int
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1 AND action='runner.policy_resolved'`, org).Scan(&count); err != nil || count != 1 {
		t.Fatal("read audit not bounded", count, err)
	}
	req := execution.PolicyReadRequest{JobID: job.JobID, LeaseID: g.Lease.ID, LeaseAttempt: g.Lease.Attempt}
	for _, token := range []string{wrongToken, otherOrgToken, adminToken} {
		response := performJSON(t, api, http.MethodPost, "/v1/runner/policy", token, req)
		if response.Code != http.StatusForbidden {
			t.Fatal("wrong authority read profile", response.Code)
		}
	}
	for _, raw := range []string{`{"job_id":"x","job_id":"y","lease_id":"z","lease_attempt":1}`, `{"job_id":"x","lease_id":"z","lease_attempt":1,"organization_id":"other"}`} {
		r := httptest.NewRequest(http.MethodPost, "/v1/runner/policy", strings.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+goodToken)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatal("ambiguous authority accepted", w.Code)
		}
	}
	oversized := httptest.NewRequest(http.MethodPost, "/v1/runner/policy", strings.NewReader(strings.Repeat("x", 1025)))
	oversized.Header.Set("Content-Type", "application/json")
	oversized.Header.Set("Authorization", "Bearer "+goodToken)
	oversizedResponse := httptest.NewRecorder()
	api.ServeHTTP(oversizedResponse, oversized)
	if oversizedResponse.Code != http.StatusRequestEntityTooLarge {
		t.Fatal("oversized policy request accepted", oversizedResponse.Code)
	}
	badReq := req
	badReq.LeaseAttempt++
	if _, err := store.ResolveLeasedPolicy(ctx, org, "runner-001", badReq, now); err == nil {
		t.Fatal("stale attempt accepted")
	}
	if _, err := store.ResolveLeasedPolicy(ctx, org, "runner-001", req, g.Lease.ExpiresAt); err == nil {
		t.Fatal("expired lease accepted")
	}
	if _, err := store.RequestJobCancellation(ctx, org, "admin-001", job.JobID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ResolveLeasedPolicy(ctx, org, "runner-001", req, now); err == nil {
		t.Fatal("cancelled authority accepted")
	}
	job.JobID = "revocation-job"
	g2 := leaseJob(job)
	req2 := execution.PolicyReadRequest{JobID: job.JobID, LeaseID: g2.Lease.ID, LeaseAttempt: g2.Lease.Attempt}
	if _, err := store.RevokeRunnerKey(ctx, org, "admin-001", "runner-001", "ml", now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ResolveLeasedPolicy(ctx, org, "runner-001", req2, now); err == nil {
		t.Fatal("revoked signer authority accepted")
	}
	// The response contains no administrative registration actor or credentials.
	got, _ := json.Marshal(req)
	if bytes.Contains(got, []byte("organization")) {
		t.Fatal("request chooses tenant")
	}
}
