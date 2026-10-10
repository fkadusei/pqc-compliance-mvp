//go:build postgres_integration

package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/actionproposal"
	"github.com/example/pqcscan/internal/assetgraph"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/dashboard"
	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/evidence"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/providerauth"
	_ "github.com/jackc/pgx/v5/stdlib"
)

const integrationDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestPostgresControlPlaneLifecycle(t *testing.T) {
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

	organizationID, err := randomID("integration-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupIntegrationOrganization(t, adminDB, organizationID) })
	job, envelope, inputTime := integrationFixture(organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "PostgreSQL Integration"}); err != nil {
		t.Fatal(err)
	}
	testDistributedIngressRateAuthority(t, store, organizationID, inputTime)
	if err := store.UpsertAsset(ctx, organizationID, "user-001", job.Asset); err != nil {
		t.Fatal(err)
	}
	identityAsset := execution.AssetContext{ID: "identity-service", Name: "Identity Service", Type: "repository", Platform: "Kubernetes",
		Owner: execution.OwnerSnapshot{DirectoryID: "user-003", Name: "Jordan Lee", Email: "jordan@example.com", Team: "Identity"}}
	if err := store.UpsertAsset(ctx, organizationID, "user-001", identityAsset); err != nil {
		t.Fatal(err)
	}
	observation := integrationObservation(organizationID, inputTime, "event-001", "delivery-001", strings.Repeat("a", 40))
	firstObservation, err := store.AcceptAssetObservation(ctx, organizationID, observation, inputTime.Add(time.Minute))
	if err != nil || firstObservation.Acceptance.Replay || firstObservation.Acceptance.Record.Lifecycle != discovery.LifecycleNew || firstObservation.Intent == nil || firstObservation.Intent.State != discovery.ScanIntentPending {
		t.Fatalf("first durable observation=%+v error=%v", firstObservation, err)
	}
	replayedObservation, err := store.AcceptAssetObservation(ctx, organizationID, observation, inputTime.Add(10*time.Minute))
	if err != nil || !replayedObservation.Acceptance.Replay || replayedObservation.Intent != nil || replayedObservation.Acceptance.Record != firstObservation.Acceptance.Record {
		t.Fatalf("durable observation replay=%+v error=%v", replayedObservation, err)
	}
	unchangedObservation := integrationObservation(organizationID, inputTime.Add(time.Minute), "event-002", "delivery-002", strings.Repeat("a", 40))
	unchangedDecision, err := store.AcceptAssetObservation(ctx, organizationID, unchangedObservation, inputTime.Add(2*time.Minute))
	if err != nil || unchangedDecision.Acceptance.Record.Lifecycle != discovery.LifecycleUnchanged || unchangedDecision.Intent != nil {
		t.Fatalf("unchanged durable observation=%+v error=%v", unchangedDecision, err)
	}
	changedObservation := integrationObservation(organizationID, inputTime.Add(2*time.Minute), "event-003", "delivery-003", strings.Repeat("b", 40))
	changedDecision, err := store.AcceptAssetObservation(ctx, organizationID, changedObservation, inputTime.Add(3*time.Minute))
	if err != nil || changedDecision.Acceptance.Record.Lifecycle != discovery.LifecycleChanged || changedDecision.Intent == nil || changedDecision.Intent.Reason != discovery.LifecycleChanged {
		t.Fatalf("changed durable observation=%+v error=%v", changedDecision, err)
	}
	conflictingReplay := changedObservation
	conflictingReplay.Source.DeliveryID = observation.Source.DeliveryID
	if _, err := store.AcceptAssetObservation(ctx, organizationID, conflictingReplay, inputTime.Add(4*time.Minute)); !errors.Is(err, discovery.ErrReplayConflict) {
		t.Fatalf("changed durable replay error=%v", err)
	}
	outOfOrder := integrationObservation(organizationID, inputTime.Add(90*time.Second), "event-004", "delivery-004", strings.Repeat("c", 40))
	if _, err := store.AcceptAssetObservation(ctx, organizationID, outOfOrder, inputTime.Add(4*time.Minute)); !errors.Is(err, discovery.ErrOutOfOrder) {
		t.Fatalf("out-of-order durable observation error=%v", err)
	}
	equalTimeConflict := integrationObservation(organizationID, changedObservation.ObservedAt, "event-005", "delivery-005", strings.Repeat("c", 40))
	if _, err := store.AcceptAssetObservation(ctx, organizationID, equalTimeConflict, inputTime.Add(4*time.Minute)); !errors.Is(err, discovery.ErrObservationConflict) {
		t.Fatalf("equal-time durable observation error=%v", err)
	}
	concurrentObservation := integrationObservation(organizationID, inputTime.Add(3*time.Minute), "event-006", "delivery-006", strings.Repeat("b", 40))
	testConcurrentObservationReplay(t, store, organizationID, concurrentObservation, inputTime.Add(4*time.Minute))
	assertDiscoveryPersistence(t, ctx, appDB, organizationID, job.Asset.ID, 4, 2)
	attributeSet := assetgraph.AttributeSet{SchemaVersion: assetgraph.SchemaVersion, AssetID: job.Asset.ID, Version: 1,
		Attributes: map[string]any{"organization.business_criticality": "high", "organization.data_classification": "restricted"},
		Provenance: assetgraph.Provenance{Kind: "manual", SourceID: "user-001", ObservedAt: inputTime, Confidence: "verified"}, ValidFrom: inputTime}
	attributeRecord, err := store.RegisterAssetAttributeSet(ctx, organizationID, "user-001", attributeSet)
	if err != nil || attributeRecord.State != assetgraph.StateRegistered || !strings.HasPrefix(attributeRecord.Digest, "sha3-384:") {
		t.Fatalf("register attribute set: record=%+v error=%v", attributeRecord, err)
	}
	attributeRetry, err := store.RegisterAssetAttributeSet(ctx, organizationID, "user-001", attributeSet)
	if err != nil || attributeRetry.Digest != attributeRecord.Digest || !attributeRetry.CreatedAt.Equal(attributeRecord.CreatedAt) {
		t.Fatalf("attribute retry was not idempotent: record=%+v error=%v", attributeRetry, err)
	}
	loadedAttributes, err := store.GetAssetAttributeSet(ctx, organizationID, job.Asset.ID, 1)
	if err != nil || loadedAttributes.Digest != attributeRecord.Digest {
		t.Fatalf("load attribute set: record=%+v error=%v", loadedAttributes, err)
	}
	changedAttributes := attributeSet
	changedAttributes.Attributes = map[string]any{"organization.business_criticality": "low"}
	if _, err := store.RegisterAssetAttributeSet(ctx, organizationID, "user-001", changedAttributes); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed immutable attribute set error=%v", err)
	}
	relationship := assetgraph.Relationship{SchemaVersion: assetgraph.SchemaVersion, ID: "payments-calls-identity", Version: 1,
		SourceAssetID: job.Asset.ID, TargetAssetID: identityAsset.ID, TypeID: "calls",
		Attributes: map[string]any{"organization.protocol": "HTTPS"},
		Provenance: assetgraph.Provenance{Kind: "manual", SourceID: "user-001", ObservedAt: inputTime, Confidence: "verified"}, ValidFrom: inputTime}
	relationshipRecord, err := store.RegisterAssetRelationship(ctx, organizationID, "user-001", relationship)
	if err != nil || relationshipRecord.State != assetgraph.StateRegistered || !strings.HasPrefix(relationshipRecord.Digest, "sha3-384:") {
		t.Fatalf("register relationship: record=%+v error=%v", relationshipRecord, err)
	}
	relationshipRetry, err := store.RegisterAssetRelationship(ctx, organizationID, "user-001", relationship)
	if err != nil || relationshipRetry.Digest != relationshipRecord.Digest || !relationshipRetry.CreatedAt.Equal(relationshipRecord.CreatedAt) {
		t.Fatalf("relationship retry was not idempotent: record=%+v error=%v", relationshipRetry, err)
	}
	loadedRelationship, err := store.GetAssetRelationship(ctx, organizationID, relationship.ID, 1)
	if err != nil || loadedRelationship.Digest != relationshipRecord.Digest || loadedRelationship.Relationship.TargetAssetID != identityAsset.ID {
		t.Fatalf("load relationship: record=%+v error=%v", loadedRelationship, err)
	}
	changedRelationship := relationship
	changedRelationship.TypeID = "depends-on"
	if _, err := store.RegisterAssetRelationship(ctx, organizationID, "user-001", changedRelationship); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed immutable relationship error=%v", err)
	}
	if _, err := store.GetAssetRelationship(ctx, "other-"+organizationID, relationship.ID, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant relationship read error=%v", err)
	}
	dashboardNow := time.Now().UTC().Add(time.Second)
	relationships, err := store.ListDashboardAssetRelationships(ctx, organizationID, job.Asset.ID, dashboard.PageQuery{Limit: dashboard.MaximumLimit}, dashboardNow)
	if err != nil || len(relationships.Items) != 1 || relationships.Items[0].Direction != "OUTBOUND" || relationships.Items[0].RelatedAssetID != identityAsset.ID || relationships.Items[0].Label == "" {
		t.Fatalf("dashboard relationships=%+v error=%v", relationships, err)
	}
	inverse, err := store.ListDashboardAssetRelationships(ctx, organizationID, identityAsset.ID, dashboard.PageQuery{Limit: dashboard.MaximumLimit}, dashboardNow)
	if err != nil || len(inverse.Items) != 1 || inverse.Items[0].Direction != "INBOUND" || inverse.Items[0].RelatedAssetID != job.Asset.ID {
		t.Fatalf("dashboard inverse relationships=%+v error=%v", inverse, err)
	}
	auditPage, err := store.ListDashboardAudit(ctx, organizationID, dashboard.PageQuery{Limit: dashboard.MaximumLimit}, dashboardNow)
	if err != nil || auditPage.Total < 1 || len(auditPage.Items) < 1 {
		t.Fatalf("dashboard audit=%+v error=%v", auditPage, err)
	}
	auditFirst, err := store.ListDashboardAudit(ctx, organizationID, dashboard.PageQuery{Limit: 1}, dashboardNow)
	if err != nil || len(auditFirst.Items) != 1 || auditFirst.NextCursor == "" || !auditFirst.Truncated {
		t.Fatalf("dashboard audit first page=%+v error=%v", auditFirst, err)
	}
	auditSecond, err := store.ListDashboardAudit(ctx, organizationID, dashboard.PageQuery{Limit: 1, Cursor: auditFirst.NextCursor}, dashboardNow.Add(time.Second))
	if err != nil || len(auditSecond.Items) != 1 || auditSecond.Items[0].Sequence >= auditFirst.Items[0].Sequence {
		t.Fatalf("dashboard audit second page=%+v error=%v", auditSecond, err)
	}
	profile := integrationPolicyProfile(organizationID, inputTime)
	profileRecord, err := store.RegisterPolicyProfile(ctx, organizationID, "user-001", profile)
	if err != nil {
		t.Fatal(err)
	}
	if profileRecord.State != policyprofile.StateRegistered || !strings.HasPrefix(profileRecord.Digest, "sha3-384:") || profileRecord.CreatedBy != "user-001" {
		t.Fatalf("unexpected policy profile record: %+v", profileRecord)
	}
	repeatedProfile, err := store.RegisterPolicyProfile(ctx, organizationID, "user-999", profile)
	if err != nil || repeatedProfile.Digest != profileRecord.Digest || repeatedProfile.CreatedBy != profileRecord.CreatedBy || !repeatedProfile.CreatedAt.Equal(profileRecord.CreatedAt) {
		t.Fatalf("exact policy profile retry was not idempotent: record=%+v error=%v", repeatedProfile, err)
	}
	loadedProfile, err := store.GetPolicyProfile(ctx, organizationID, profile.ID, profile.Version)
	if err != nil || loadedProfile.Digest != profileRecord.Digest || loadedProfile.Profile.ID != profile.ID {
		t.Fatalf("load policy profile: record=%+v error=%v", loadedProfile, err)
	}
	t.Run("registered action policy recheck", func(t *testing.T) {
		testActionReviewRegisteredPolicySource(t, ctx, store, organizationID, job.Asset.ID,
			job.Target.Repository.CommitSHA, profile, profileRecord.Digest, profileRecord.CreatedAt)
	})
	if _, err := store.GetPolicyProfile(ctx, "other-"+organizationID, profile.ID, profile.Version); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant policy profile read error=%v", err)
	}
	evidencePayload := json.RawMessage(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"rsa","properties":{"key_bits":1024}}]}]}`)
	evidencePayloadDigest, err := contentdigest.Compute(evidencePayload, contentdigest.DefaultAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := evidence.NewDefault()
	if err != nil {
		t.Fatal(err)
	}
	batch, err := gateway.Normalize(ctx, evidence.Envelope{SchemaVersion: evidence.SchemaVersion, ImportID: "import-001", AssetID: job.Asset.ID,
		Format: evidence.FormatSARIF, Source: evidence.Source{Name: "Integration Scanner", Version: "1.0.0", IntegrationID: "integration-001"},
		Target: evidence.Target{Kind: "repository", Identifier: "example/payments", Revision: "abc123"}, CollectedAt: inputTime,
		PayloadDigest: evidencePayloadDigest, Payload: evidencePayload})
	if err != nil {
		t.Fatal(err)
	}
	seedFinding := batch.Findings[0]
	batch.Findings = make([]model.Finding, 120)
	batch.CBOM = make([]model.Component, 120)
	for i := range batch.Findings {
		batch.Findings[i] = seedFinding
		batch.Findings[i].ID = fmt.Sprintf("import-finding-%03d", i)
		batch.CBOM[i] = model.Component{Name: fmt.Sprintf("component-%03d", i), Type: "library", Algorithms: []string{"RSA"}}
	}
	batch.NormalizationDigest, err = evidence.DigestBatch(batch)
	if err != nil {
		t.Fatal(err)
	}
	evidenceRecord, err := store.RegisterEvidenceImport(ctx, organizationID, "user-001", batch)
	if err != nil || evidenceRecord.State != evidence.StateRegistered || evidenceRecord.Batch.ReadinessStatus != model.Red || evidenceRecord.CreatedBy != "user-001" {
		t.Fatalf("register evidence import: record=%+v error=%v", evidenceRecord, err)
	}
	dashboardNow = time.Now().UTC().Add(time.Second)
	evidenceRetry, err := store.RegisterEvidenceImport(ctx, organizationID, "user-999", batch)
	if err != nil || evidenceRetry.CreatedBy != evidenceRecord.CreatedBy || !evidenceRetry.CreatedAt.Equal(evidenceRecord.CreatedAt) {
		t.Fatalf("evidence import retry was not idempotent: record=%+v error=%v", evidenceRetry, err)
	}
	loadedEvidence, err := store.GetEvidenceImport(ctx, organizationID, batch.ImportID)
	if err != nil || loadedEvidence.Batch.NormalizationDigest != batch.NormalizationDigest {
		t.Fatalf("load evidence import: record=%+v error=%v", loadedEvidence, err)
	}
	if _, err := store.GetEvidenceImport(ctx, "other-"+organizationID, batch.ImportID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant evidence read error=%v", err)
	}
	importDetail, err := store.GetDashboardAssetDetail(ctx, organizationID, job.Asset.ID, inputTime.Add(time.Minute))
	if err != nil || importDetail.LatestEvidence == nil || importDetail.LatestEvidence.SourceKind != "EXTERNAL_EVIDENCE_IMPORT" ||
		importDetail.LatestEvidence.Trust != "CUSTOMER_ATTESTED" || importDetail.LatestEvidence.Visibility != "PARTIAL" ||
		importDetail.LatestEvidence.OrganizationPolicy.State != dashboard.PolicyImportNotApplicable ||
		importDetail.LatestEvidence.NPMReconciliation.State != dashboard.NPMImportNotApplicable ||
		importDetail.LatestEvidence.PQCStatus != model.Red || importDetail.LatestEvidence.Coverage.State != "PARTIAL" ||
		importDetail.SchemaVersion != dashboard.AssetDetailSchemaVersion || importDetail.Owner.Authority != "GOVERNED_ASSET_RECORD" ||
		importDetail.Owner.DirectoryStatus != "NOT_DIRECTORY_VERIFIED" || importDetail.EnterpriseContext == nil ||
		len(importDetail.EnterpriseContext.Fields) != 2 || importDetail.LatestEvidence.Algorithms.Total != 1 ||
		len(importDetail.LatestEvidence.Algorithms.Items) != 1 || importDetail.LatestEvidence.Algorithms.Items[0].Algorithm != "RSA" ||
		importDetail.LatestEvidence.Algorithms.Items[0].PQC.Red != 120 || len(importDetail.LatestEvidence.Algorithms.Items[0].Parameters.KeySizesBits) != 1 ||
		importDetail.LatestEvidence.Algorithms.Items[0].Parameters.KeySizesBits[0] != 1024 || len(importDetail.LatestEvidence.Algorithms.Items[0].Parameters.EstimatedSecurityStrengthsBits) != 1 ||
		importDetail.LatestEvidence.Algorithms.Items[0].Parameters.EstimatedSecurityStrengthsBits[0] != 80 {
		t.Fatalf("import dashboard detail=%+v error=%v", importDetail, err)
	}
	if _, err := store.GetDashboardAssetDetail(ctx, "other-"+organizationID, job.Asset.ID, inputTime.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant dashboard detail error=%v", err)
	}
	importPortfolio, err := store.ListDashboardAssets(ctx, organizationID, dashboard.AssetQuery{Limit: 10, Filters: dashboard.AssetFilters{SourceKind: "EXTERNAL_EVIDENCE_IMPORT", PQCStatus: "RED"}}, dashboardNow)
	if err != nil || len(importPortfolio.Items) != 1 || importPortfolio.Items[0].LatestEvidence == nil || importPortfolio.Items[0].LatestEvidence.SourceKind != "EXTERNAL_EVIDENCE_IMPORT" || importPortfolio.Items[0].LatestEvidence.PQCStatus != model.Red {
		t.Fatalf("import portfolio=%+v error=%v", importPortfolio, err)
	}
	importSummary, err := store.GetDashboardPortfolioSummary(ctx, organizationID, dashboardNow)
	if err != nil || importSummary.TotalAssets != 2 || importSummary.Source.Imported != 1 || importSummary.Source.NoEvidence != 1 || importSummary.PQC.Red != 1 || importSummary.PQC.NoEvidence != 1 {
		t.Fatalf("import portfolio summary=%+v error=%v", importSummary, err)
	}
	importArtifacts, err := store.GetDashboardAssetArtifacts(ctx, organizationID, job.Asset.ID, inputTime.Add(time.Minute))
	if err != nil || importArtifacts.SourceKind != "EXTERNAL_EVIDENCE_IMPORT" || importArtifacts.FindingTotal != 120 || len(importArtifacts.Findings) != 100 || !importArtifacts.FindingsTruncated || importArtifacts.CBOMTotal != 120 || len(importArtifacts.CBOM) != 100 || !importArtifacts.CBOMTruncated || importArtifacts.Findings[0].RuleID != "rsa" {
		t.Fatalf("import dashboard artifacts=%+v error=%v", importArtifacts, err)
	}
	findingsOne, err := store.ListDashboardAssetFindings(ctx, organizationID, job.Asset.ID, dashboard.PageQuery{Limit: 50}, dashboardNow)
	if err != nil || findingsOne.Total != 120 || len(findingsOne.Items) != 50 || findingsOne.NextCursor == "" {
		t.Fatalf("first finding page=%+v error=%v", findingsOne, err)
	}
	findingsTwo, err := store.ListDashboardAssetFindings(ctx, organizationID, job.Asset.ID, dashboard.PageQuery{Limit: 50, Cursor: findingsOne.NextCursor}, dashboardNow.Add(time.Minute))
	if err != nil || len(findingsTwo.Items) != 50 || findingsTwo.NextCursor == "" || findingsTwo.Items[0].ID == findingsOne.Items[0].ID {
		t.Fatalf("second finding page=%+v error=%v", findingsTwo, err)
	}
	findingsThree, err := store.ListDashboardAssetFindings(ctx, organizationID, job.Asset.ID, dashboard.PageQuery{Limit: 50, Cursor: findingsTwo.NextCursor}, dashboardNow.Add(2*time.Minute))
	if err != nil || len(findingsThree.Items) != 20 || findingsThree.NextCursor != "" {
		t.Fatalf("third finding page=%+v error=%v", findingsThree, err)
	}
	cbomOne, err := store.ListDashboardAssetCBOM(ctx, organizationID, job.Asset.ID, dashboard.PageQuery{Limit: 75}, dashboardNow)
	if err != nil || cbomOne.Total != 120 || len(cbomOne.Items) != 75 || cbomOne.NextCursor == "" {
		t.Fatalf("first CBOM page=%+v error=%v", cbomOne, err)
	}
	if _, err := store.ListDashboardAssetCBOM(ctx, organizationID, job.Asset.ID, dashboard.PageQuery{Limit: 50, Cursor: findingsOne.NextCursor}, dashboardNow.Add(time.Minute)); !errors.Is(err, dashboard.ErrInvalidQuery) {
		t.Fatalf("cross-resource cursor error=%v", err)
	}
	changedBatch := batch
	changedBatch.Source.Version = "2.0.0"
	changedBatch.NormalizationDigest, err = evidence.DigestBatch(changedBatch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterEvidenceImport(ctx, organizationID, "user-001", changedBatch); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed immutable evidence import error=%v", err)
	}
	for i := 0; i < 101; i++ {
		older := batch
		older.ImportID = fmt.Sprintf("import-older-%03d", i)
		older.CollectedAt = inputTime.Add(-time.Duration(i+1) * time.Minute)
		older.Findings = []model.Finding{}
		older.CBOM = []model.Component{}
		older.Notices = nil
		older.NormalizationDigest, err = evidence.DigestBatch(older)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.RegisterEvidenceImport(ctx, organizationID, "user-001", older); err != nil {
			t.Fatalf("register older history fixture %d: %v", i, err)
		}
	}
	changedProfile := profile
	changedProfile.Description = "Changed content under an immutable identity."
	if _, err := store.RegisterPolicyProfile(ctx, organizationID, "user-001", changedProfile); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed immutable policy profile error=%v", err)
	}
	legacyProfile := profile
	legacyProfile.ID += ".legacy"
	legacyProfile.Version = "0.9.0"
	legacyDigest, err := policyprofile.DigestWithAlgorithm(legacyProfile, policyprofile.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	legacyBody, err := json.Marshal(legacyProfile)
	if err != nil {
		t.Fatal(err)
	}
	_, err = adminDB.ExecContext(ctx, `INSERT INTO policy_profiles(
		organization_id,id,version,schema_version,name,issuer_id,issuer_type,enforcement_mode,
		effective_at,expires_at,digest,state,profile_json,created_by
	) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		organizationID, legacyProfile.ID, legacyProfile.Version, legacyProfile.SchemaVersion, legacyProfile.Name,
		legacyProfile.Issuer.ID, legacyProfile.Issuer.Type, legacyProfile.Mode, legacyProfile.EffectiveAt, nullableTimePointer(legacyProfile.ExpiresAt),
		legacyDigest, policyprofile.StateRegistered, legacyBody, "legacy-import")
	if err != nil {
		t.Fatalf("seed legacy SHA-256 policy profile: %v", err)
	}
	legacyRetry, err := store.RegisterPolicyProfile(ctx, organizationID, "user-999", legacyProfile)
	if err != nil || legacyRetry.Digest != legacyDigest || legacyRetry.CreatedBy != "legacy-import" {
		t.Fatalf("legacy SHA-256 retry was not idempotent: record=%+v error=%v", legacyRetry, err)
	}
	legacyLoaded, err := store.GetPolicyProfile(ctx, organizationID, legacyProfile.ID, legacyProfile.Version)
	if err != nil || legacyLoaded.Digest != legacyDigest {
		t.Fatalf("legacy SHA-256 profile was not readable: record=%+v error=%v", legacyLoaded, err)
	}
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, ed25519.SeedSize))
	verificationKey := execution.RunnerVerificationKey{
		OrganizationID: organizationID,
		RunnerID:       envelope.Runner.ID,
		KeyID:          "integration-key-001",
		Algorithm:      execution.SignatureEd25519,
		PublicKey:      privateKey.Public().(ed25519.PublicKey),
		ValidFrom:      inputTime.Add(-time.Hour),
		ValidUntil:     inputTime.Add(time.Hour),
	}
	if err := store.RegisterRunnerKey(ctx, "user-001", verificationKey); err != nil {
		t.Fatal(err)
	}
	var mlSeedOne, mlSeedTwo [mldsa65.SeedSize]byte
	for index := range mlSeedOne {
		mlSeedOne[index], mlSeedTwo[index] = byte(index+1), byte(index+2)
	}
	mlPublicOne, _ := mldsa65.NewKeyFromSeed(&mlSeedOne)
	mlPublicTwo, mlPrivateTwo := mldsa65.NewKeyFromSeed(&mlSeedTwo)
	for _, key := range []execution.RunnerVerificationKey{
		{OrganizationID: organizationID, RunnerID: envelope.Runner.ID, KeyID: "integration-ml-key-001", Algorithm: execution.SignatureMLDSA65, PublicKey: mlPublicOne.Bytes(), ValidFrom: inputTime.Add(-time.Hour), ValidUntil: inputTime.Add(time.Hour)},
		{OrganizationID: organizationID, RunnerID: envelope.Runner.ID, KeyID: "integration-ml-key-002", Algorithm: execution.SignatureMLDSA65, PublicKey: mlPublicTwo.Bytes(), ValidFrom: inputTime.Add(-time.Hour), ValidUntil: inputTime.Add(2 * time.Hour)},
	} {
		if err := store.RegisterRunnerKey(ctx, "user-001", key); err != nil {
			t.Fatal(err)
		}
	}
	duplicateKey := execution.RunnerVerificationKey{OrganizationID: organizationID, RunnerID: envelope.Runner.ID, KeyID: "integration-ml-key-002", Algorithm: execution.SignatureMLDSA65, PublicKey: mlPublicOne.Bytes(), ValidFrom: inputTime.Add(-time.Hour), ValidUntil: inputTime.Add(time.Hour)}
	if err := store.RegisterRunnerKey(ctx, "user-001", duplicateKey); !errors.Is(err, ErrConflict) {
		t.Fatalf("immutable duplicate key ID error=%v", err)
	}
	if _, err := store.RevokeRunnerKey(ctx, "other-"+organizationID, "user-001", envelope.Runner.ID, "integration-ml-key-001", inputTime); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant revocation error=%v", err)
	}
	revokedAt, err := store.RevokeRunnerKey(ctx, organizationID, "user-001", envelope.Runner.ID, "integration-ml-key-001", inputTime)
	if err != nil || !revokedAt.Equal(inputTime) {
		t.Fatalf("revoke ML-DSA-65 key: time=%s error=%v", revokedAt, err)
	}
	repeatedAt, err := store.RevokeRunnerKey(ctx, organizationID, "user-001", envelope.Runner.ID, "integration-ml-key-001", inputTime.Add(time.Minute))
	if err != nil || !repeatedAt.Equal(inputTime) {
		t.Fatalf("idempotent revocation changed time: time=%s error=%v", repeatedAt, err)
	}
	assertRunnerKeyInventory(t, ctx, appDB, organizationID, envelope.Runner.ID)
	if err := store.CreateJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	assertDormantRuntimeJobWriteGuard(t, ctx, adminDB, appDB, organizationID, job.JobID)
	compatibility := execution.CompatibilityPolicy{
		ResultSchemaVersions: []string{execution.ResultSchemaVersion},
		ReportSchemaVersions: []string{"1.4.0"},
		RunnerVersions:       []string{envelope.Runner.Version},
		MaxClockSkew:         30 * time.Second,
	}
	signers := execution.HybridSignatureKeyRefs("integration-ml-key-002", verificationKey.KeyID)
	leased, err := store.LeaseNextJob(ctx, organizationID, envelope.Runner.ID, envelope.Runner.Version,
		execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], inputTime, 5*time.Minute, compatibility)
	if err != nil {
		t.Fatal(err)
	}
	if leased.Job.JobID != job.JobID || leased.Lease.Attempt != 1 || !leased.Lease.Active || leased.Lease.SignatureProfile != execution.HybridSignatureProfile || leased.Lease.Signers != signers {
		t.Fatalf("unexpected lease: %+v", leased)
	}
	var reportVersion, contextVersion, resultVersion sql.NullString
	if err := adminDB.QueryRowContext(ctx, `SELECT source_context_report_schema_version,
		source_context_schema_version,source_context_result_schema_version
		FROM scan_leases WHERE organization_id=$1 AND id=$2`, organizationID, leased.Lease.ID).
		Scan(&reportVersion, &contextVersion, &resultVersion); err != nil ||
		reportVersion.Valid || contextVersion.Valid || resultVersion.Valid {
		t.Fatalf("ordinary lease acquired a dormant source-context capability: %v", err)
	}
	if _, err := adminDB.ExecContext(ctx, `UPDATE scan_leases
		SET source_context_report_schema_version='1.7.0'
		WHERE organization_id=$1 AND id=$2`, organizationID, leased.Lease.ID); !hasSQLState(err, "23514") {
		t.Fatalf("dormant capability could be written directly: %v", err)
	}
	assertStagedReport17LeaseShape(t, ctx, adminDB, organizationID, leased.Lease.ID)
	assertRuntimeLeaseColumnPrivileges(t, ctx, appDB, organizationID, leased.Lease.ID)
	credentialRequest := providerauth.RepositoryCredentialRequest{SchemaVersion: providerauth.RepositoryCredentialRequestSchemaVersion,
		Provider: providerauth.ProviderGitHub, IntegrationID: job.Target.Repository.IntegrationID,
		RepositoryID: job.Target.Repository.RepositoryID, Permission: providerauth.PermissionReadRepositoryContents,
		Authority: providerauth.RepositoryAuthority{OrganizationID: organizationID, RunnerID: envelope.Runner.ID,
			JobID: job.JobID, LeaseID: leased.Lease.ID, LeaseAttempt: leased.Lease.Attempt,
			CommitSHA: job.Target.Repository.CommitSHA, AcquisitionGrant: leased.AcquisitionGrant}}
	wrongGrant := credentialRequest
	wrongGrant.Authority.AcquisitionGrant = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXphYmNkZWY"
	if _, err := store.AuthorizeRepositoryCredential(ctx, organizationID, "broker-001", wrongGrant, inputTime.Add(10*time.Second)); !errors.Is(err, ErrCredentialNotAuthorized) {
		t.Fatalf("wrong acquisition grant error=%v", err)
	}
	authorization, err := store.AuthorizeRepositoryCredential(ctx, organizationID, "broker-001", credentialRequest, inputTime.Add(11*time.Second))
	if err != nil || !authorization.AuthorizedUntil.Equal(leased.Lease.ExpiresAt) ||
		providerauth.ValidateAuthorization(authorization, inputTime.Add(11*time.Second)) != nil {
		t.Fatalf("lease-bound repository authorization=%+v error=%v", authorization, err)
	}
	tokenFingerprint, err := providerauth.CredentialFingerprint("ghs_postgres-lifecycle-canary")
	if err != nil {
		t.Fatal(err)
	}
	issuance := providerauth.RepositoryCredentialIssuance{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: authorization.CredentialID, TokenFingerprint: tokenFingerprint, ProviderExpiresAt: inputTime.Add(45 * time.Second)}
	if err := store.RecordRepositoryCredentialIssued(ctx, organizationID, "broker-001", issuance, inputTime.Add(12*time.Second)); err != nil {
		t.Fatalf("record repository credential issuance: %v", err)
	}
	var pendingAuthorizations []providerauth.RepositoryCredentialAuthorization
	for offset := 0; offset < maximumUnresolvedCredentialsPerAuthority-1; offset++ {
		pending, err := store.AuthorizeRepositoryCredential(ctx, organizationID, "broker-001", credentialRequest,
			inputTime.Add(time.Duration(13+offset)*time.Second))
		if err != nil {
			t.Fatalf("same-authority bounded authorization %d: %v", offset, err)
		}
		pendingAuthorizations = append(pendingAuthorizations, pending)
	}
	if _, err := store.AuthorizeRepositoryCredential(ctx, organizationID, "broker-001", credentialRequest, inputTime.Add(16*time.Second)); !errors.Is(err, ErrCredentialNotAuthorized) {
		t.Fatalf("same-authority unresolved credential ceiling error=%v", err)
	}
	for offset, pending := range pendingAuthorizations {
		if err := store.RecordRepositoryCredentialNotIssued(ctx, organizationID, "broker-001", providerauth.RepositoryCredentialNonIssuance{
			SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: pending.CredentialID,
		}, inputTime.Add(time.Duration(17+offset)*time.Second)); err != nil {
			t.Fatalf("close same-authority non-issuance %d: %v", offset, err)
		}
	}
	quarantineJob := job
	quarantineJob.JobID = "job-revocation-quarantine"
	quarantineJob.RequestedAt = job.RequestedAt.Add(time.Second)
	quarantineJob.Deadline = job.Deadline.Add(time.Second)
	if err := store.CreateJob(ctx, quarantineJob); err != nil {
		t.Fatal(err)
	}
	quarantineLease, err := store.LeaseNextJob(ctx, organizationID, envelope.Runner.ID, envelope.Runner.Version,
		execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], inputTime.Add(20*time.Second), 5*time.Minute, compatibility)
	if err != nil || quarantineLease.Job.JobID != quarantineJob.JobID {
		t.Fatalf("quarantine test lease=%+v error=%v", quarantineLease, err)
	}
	quarantineRequest := credentialRequest
	quarantineRequest.Authority.JobID = quarantineJob.JobID
	quarantineRequest.Authority.LeaseID = quarantineLease.Lease.ID
	quarantineRequest.Authority.LeaseAttempt = quarantineLease.Lease.Attempt
	quarantineRequest.Authority.AcquisitionGrant = quarantineLease.AcquisitionGrant
	if _, err := store.AuthorizeRepositoryCredential(ctx, organizationID, "broker-001", quarantineRequest, inputTime.Add(21*time.Second)); !errors.Is(err, ErrCredentialNotAuthorized) {
		t.Fatalf("uncertain prior credential did not quarantine new lease: %v", err)
	}
	expiryAuthorization, err := store.AuthorizeRepositoryCredential(ctx, organizationID, "broker-001", quarantineRequest, inputTime.Add(46*time.Second))
	if err != nil {
		t.Fatalf("provider expiry did not release quarantine: %v", err)
	}
	if err := store.RecordRepositoryCredentialNotIssued(ctx, organizationID, "broker-001", providerauth.RepositoryCredentialNonIssuance{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: expiryAuthorization.CredentialID,
	}, inputTime.Add(47*time.Second)); err != nil {
		t.Fatalf("close post-expiry non-issuance: %v", err)
	}
	wrongCleanup := providerauth.RepositoryCredentialCleanup{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: authorization.CredentialID, TokenFingerprint: "sha3-384:" + strings.Repeat("0", 96)}
	if err := store.AuthorizeRepositoryCredentialCleanup(ctx, organizationID, "broker-001", wrongCleanup, inputTime.Add(48*time.Second)); !errors.Is(err, ErrCredentialNotAuthorized) {
		t.Fatalf("substituted repository credential cleanup authorization error=%v", err)
	}
	if err := store.ConfirmRepositoryCredentialCleanup(ctx, organizationID, "broker-001", wrongCleanup, inputTime.Add(48*time.Second)); !errors.Is(err, ErrCredentialNotAuthorized) {
		t.Fatalf("substituted repository credential cleanup error=%v", err)
	}
	cleanup := providerauth.RepositoryCredentialCleanup{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: authorization.CredentialID, TokenFingerprint: tokenFingerprint}
	if err := store.AuthorizeRepositoryCredentialCleanup(ctx, organizationID, "broker-001", cleanup, inputTime.Add(49*time.Second)); err != nil {
		t.Fatalf("authorize repository credential cleanup: %v", err)
	}
	if err := store.ConfirmRepositoryCredentialCleanup(ctx, organizationID, "broker-001", cleanup, inputTime.Add(49*time.Second)); err != nil {
		t.Fatalf("confirm repository credential cleanup: %v", err)
	}
	if err := store.AuthorizeRepositoryCredentialCleanup(ctx, organizationID, "broker-001", cleanup, inputTime.Add(50*time.Second)); err != nil {
		t.Fatalf("idempotent repository credential cleanup authorization: %v", err)
	}
	if err := store.ConfirmRepositoryCredentialCleanup(ctx, organizationID, "broker-001", cleanup, inputTime.Add(50*time.Second)); err != nil {
		t.Fatalf("idempotent repository credential cleanup: %v", err)
	}
	secondAuthorization, err := store.AuthorizeRepositoryCredential(ctx, organizationID, "broker-001", quarantineRequest, inputTime.Add(51*time.Second))
	if err != nil || secondAuthorization.CredentialID == authorization.CredentialID {
		t.Fatalf("post-cleanup repository credential authorization=%+v error=%v", secondAuthorization, err)
	}
	if err := store.RecordRepositoryCredentialNotIssued(ctx, organizationID, "broker-001", providerauth.RepositoryCredentialNonIssuance{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion, CredentialID: secondAuthorization.CredentialID,
	}, inputTime.Add(52*time.Second)); err != nil {
		t.Fatalf("record repository credential non-issuance: %v", err)
	}
	if _, err := store.RequestJobCancellation(ctx, organizationID, "user-001", quarantineJob.JobID, inputTime.Add(53*time.Second)); err != nil {
		t.Fatalf("request quarantine test job cancellation: %v", err)
	}
	quarantineHeartbeat, err := store.RenewLease(ctx, organizationID, envelope.Runner.ID, quarantineJob.JobID,
		quarantineLease.Lease.ID, quarantineLease.Lease.Attempt, inputTime.Add(54*time.Second), 5*time.Minute)
	if err != nil || quarantineHeartbeat.Active || quarantineHeartbeat.JobState != execution.JobCancelled {
		t.Fatalf("close quarantine test lease heartbeat=%+v error=%v", quarantineHeartbeat, err)
	}
	var persistedGrant []byte
	var authorizationCount int
	if err := withTenantQuery(ctx, appDB, organizationID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT acquisition_grant_digest,credential_authorization_count FROM scan_leases
			WHERE organization_id=$1 AND id=$2`, organizationID, leased.Lease.ID).Scan(&persistedGrant, &authorizationCount)
	}); err != nil || len(persistedGrant) != 48 || authorizationCount != maximumUnresolvedCredentialsPerAuthority || bytes.Contains(persistedGrant, []byte(leased.AcquisitionGrant)) {
		t.Fatalf("persisted grant material length=%d count=%d error=%v", len(persistedGrant), authorizationCount, err)
	}
	var lifecycleEvents, fingerprintEvents, tokenCanaries int
	if err := withTenantQuery(ctx, appDB, organizationID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*),count(credential_fingerprint),
			count(*) FILTER (WHERE row_to_json(repository_credential_revocation_events)::text LIKE '%ghs_postgres%')
			FROM repository_credential_revocation_events WHERE organization_id=$1`, organizationID).
			Scan(&lifecycleEvents, &fingerprintEvents, &tokenCanaries)
	}); err != nil || lifecycleEvents != 13 || fingerprintEvents != 2 || tokenCanaries != 0 {
		t.Fatalf("credential lifecycle events=%d fingerprints=%d token_canaries=%d error=%v",
			lifecycleEvents, fingerprintEvents, tokenCanaries, err)
	}

	envelope.StartedAt = inputTime.Add(time.Second)
	envelope.CompletedAt = inputTime.Add(time.Minute)
	envelope.Report.GeneratedAt = envelope.CompletedAt
	envelope.Report.Asset.LastScanned = envelope.CompletedAt
	submission, err := execution.SignHybridResultSubmission(mlPrivateTwo, privateKey, leased.Lease.ID, leased.Lease.Attempt,
		strings.Repeat("a", 32), signers[0].KeyID, signers[1].KeyID, envelope.CompletedAt.Add(time.Second), envelope)
	if err != nil {
		t.Fatal(err)
	}
	legacySubmission, err := execution.SignResultSubmission(privateKey, leased.Lease.ID, leased.Lease.Attempt,
		strings.Repeat("b", 32), verificationKey.KeyID, envelope.CompletedAt.Add(time.Second), envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptResult(ctx, organizationID, legacySubmission, inputTime.Add(2*time.Minute), compatibility); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("legacy downgrade against hybrid lease error=%v", err)
	}
	assertJobPersistence(t, ctx, appDB, organizationID, job.JobID, execution.JobRunning, true, 0)

	tampered := submission
	tampered.Envelope.Report.Conclusion = "tampered without resigning"
	if _, err := store.AcceptHybridResult(ctx, organizationID, tampered, inputTime.Add(2*time.Minute), compatibility); err == nil {
		t.Fatal("tampered result unexpectedly accepted")
	}
	assertJobPersistence(t, ctx, appDB, organizationID, job.JobID, execution.JobRunning, true, 0)

	decision, err := store.AcceptHybridResult(ctx, organizationID, submission, inputTime.Add(2*time.Minute), compatibility)
	if err != nil {
		t.Fatal(err)
	}
	nativeDetail, err := store.GetDashboardAssetDetail(ctx, organizationID, job.Asset.ID, inputTime.Add(3*time.Minute))
	if err != nil || nativeDetail.LatestEvidence == nil || nativeDetail.LatestEvidence.SourceKind != "NATIVE_SIGNED_SCAN" ||
		nativeDetail.LatestEvidence.Trust != "LEASE_BOUND_HYBRID_SIGNED" || nativeDetail.LatestEvidence.SignatureProfile != execution.HybridSignatureProfile ||
		nativeDetail.LatestEvidence.PQCStatus != model.Gray || nativeDetail.LatestEvidence.Visibility != "COMPLETE" ||
		nativeDetail.LatestEvidence.OrganizationPolicy.State != dashboard.PolicyLegacyNotRecorded ||
		nativeDetail.LatestEvidence.Algorithms.Total != 0 || len(nativeDetail.LatestEvidence.Algorithms.Items) != 0 {
		t.Fatalf("native dashboard detail=%+v error=%v", nativeDetail, err)
	}
	nativeArtifacts, err := store.GetDashboardAssetArtifacts(ctx, organizationID, job.Asset.ID, inputTime.Add(3*time.Minute))
	if err != nil || nativeArtifacts.SourceKind != "NATIVE_SIGNED_SCAN" || nativeArtifacts.FindingTotal != 0 || nativeArtifacts.CBOMTotal != 0 {
		t.Fatalf("native dashboard artifacts=%+v error=%v", nativeArtifacts, err)
	}
	dashboardNow = time.Now().UTC().Add(time.Second)
	if _, err := store.ListDashboardAssetFindings(ctx, organizationID, job.Asset.ID, dashboard.PageQuery{Limit: 50, Cursor: findingsOne.NextCursor}, dashboardNow); !errors.Is(err, dashboard.ErrSnapshotStale) {
		t.Fatalf("superseded evidence cursor error=%v", err)
	}
	history, err := store.ListDashboardAssetHistory(ctx, organizationID, job.Asset.ID, dashboard.PageQuery{Limit: dashboard.MaximumLimit}, dashboardNow)
	if err != nil || len(history.Entries) < 2 || history.Entries[0].SourceKind != "NATIVE_SIGNED_SCAN" || history.Entries[0].OrganizationPolicy.State != dashboard.PolicyLegacyNotRecorded || history.Entries[1].SourceKind != "EXTERNAL_EVIDENCE_IMPORT" || history.Entries[1].OrganizationPolicy.State != dashboard.PolicyImportNotApplicable {
		t.Fatalf("dashboard history=%+v error=%v", history, err)
	}
	historyFirst, err := store.ListDashboardAssetHistory(ctx, organizationID, job.Asset.ID, dashboard.PageQuery{Limit: 1}, dashboardNow)
	if err != nil || len(historyFirst.Entries) != 1 || historyFirst.NextCursor == "" || !historyFirst.Truncated {
		t.Fatalf("dashboard history first page=%+v error=%v", historyFirst, err)
	}
	historySecond, err := store.ListDashboardAssetHistory(ctx, organizationID, job.Asset.ID, dashboard.PageQuery{Limit: 1, Cursor: historyFirst.NextCursor}, dashboardNow.Add(time.Second))
	if err != nil || len(historySecond.Entries) != 1 || historySecond.Entries[0].EvidenceID == historyFirst.Entries[0].EvidenceID {
		t.Fatalf("dashboard history second page=%+v error=%v", historySecond, err)
	}
	compared, err := store.CompareDashboardEvidence(ctx, organizationID, job.Asset.ID, dashboard.EvidenceRef{SourceKind: "EXTERNAL_EVIDENCE_IMPORT", EvidenceID: batch.ImportID}, dashboard.EvidenceRef{SourceKind: "NATIVE_SIGNED_SCAN", EvidenceID: job.JobID}, inputTime.Add(3*time.Minute))
	if err != nil || compared.AcquisitionEquivalent || compared.NonEquivalenceReason != "NON_EQUIVALENT_ACQUISITION" || compared.Baseline.OrganizationPolicy.State != dashboard.PolicyImportNotApplicable || compared.Current.OrganizationPolicy.State != dashboard.PolicyLegacyNotRecorded {
		t.Fatalf("dashboard comparison=%+v error=%v", compared, err)
	}
	olderCompared, err := store.CompareDashboardEvidence(ctx, organizationID, job.Asset.ID, dashboard.EvidenceRef{SourceKind: "EXTERNAL_EVIDENCE_IMPORT", EvidenceID: "import-older-100"}, dashboard.EvidenceRef{SourceKind: "NATIVE_SIGNED_SCAN", EvidenceID: job.JobID}, dashboardNow)
	if err != nil || olderCompared.Baseline.EvidenceID != "import-older-100" || olderCompared.AcquisitionEquivalent {
		t.Fatalf("older-than-first-page comparison=%+v error=%v", olderCompared, err)
	}
	if decision.Status != execution.AcceptanceNew || !decision.Receipt.AcceptedAt.Equal(inputTime.Add(2*time.Minute)) {
		t.Fatalf("unexpected acceptance: %+v", decision)
	}
	assertJobPersistence(t, ctx, appDB, organizationID, job.JobID, execution.JobCompleted, false, 1)
	testAcceptedHybridRevalidation(t, ctx, adminDB, store, organizationID, job.JobID, compatibility)
	assertAcceptedResultRuntimeWriteDenied(t, ctx, appDB, organizationID, job.JobID)

	retry, err := store.AcceptHybridResult(ctx, organizationID, submission, inputTime.Add(20*time.Minute), compatibility)
	if err != nil {
		t.Fatal(err)
	}
	if retry.Status != execution.AcceptanceDuplicate || retry.Receipt != decision.Receipt {
		t.Fatalf("exact retry did not return original receipt: %+v", retry)
	}
	expectedAudit := []string{"identity_provider.change_policy_initialized", "identity_provider.change_policy_initialized", "organization.provisioned", "asset.upserted", "asset.upserted", "asset_observation.accepted", "discovery_scan_intent.created", "asset_observation.accepted", "asset_observation.accepted", "discovery_scan_intent.created", "asset_observation.accepted", "asset_attribute_set.registered", "asset_relationship.registered", "policy_profile.registered", "evidence_import.registered"}
	for i := 0; i < 101; i++ {
		expectedAudit = append(expectedAudit, "evidence_import.registered")
	}
	expectedAudit = append(expectedAudit, "runner_key.registered", "runner_key.registered", "runner_key.registered", "runner_key.revoked", "scan_job.created", "scan_job.leased", "repository_credential.denied", "repository_credential.authorized", "repository_credential.issued", "repository_credential.authorized", "repository_credential.authorized", "repository_credential.authorized", "repository_credential.denied", "repository_credential.not_issued", "repository_credential.not_issued", "repository_credential.not_issued", "scan_job.created", "scan_job.leased", "repository_credential.denied", "repository_credential.authorized", "repository_credential.not_issued", "repository_credential.cleanup_authorized", "repository_credential.cleanup_confirmed", "repository_credential.cleanup_authorized", "repository_credential.authorized", "repository_credential.not_issued", "scan_job.cancellation_requested", "scan_job.cancellation_observed", "scan_result.accepted")
	assertAuditActions(t, ctx, appDB, organizationID, expectedAudit)
	assertTenantDefaultDeny(t, ctx, appDB, organizationID)

	queuedCancellation := job
	queuedCancellation.JobID = "job-cancel-queued"
	queuedCancellation.RequestedAt = job.RequestedAt.Add(2 * time.Second)
	if err := store.CreateJob(ctx, queuedCancellation); err != nil {
		t.Fatal(err)
	}
	cancelLifecycle, err := store.RequestJobCancellation(ctx, organizationID, "user-001", queuedCancellation.JobID, inputTime.Add(3*time.Minute))
	if err != nil || cancelLifecycle.State != execution.JobCancelled || cancelLifecycle.TerminalReason != "CANCELLED_BY_ADMIN" {
		t.Fatalf("queued cancellation lifecycle=%+v error=%v", cancelLifecycle, err)
	}

	runningCancellation := job
	runningCancellation.JobID = "job-cancel-running"
	runningCancellation.RequestedAt = job.RequestedAt.Add(3 * time.Second)
	if err := store.CreateJob(ctx, runningCancellation); err != nil {
		t.Fatal(err)
	}
	cancelLease, err := store.LeaseNextJob(ctx, organizationID, envelope.Runner.ID, envelope.Runner.Version,
		execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], inputTime.Add(3*time.Minute), 5*time.Minute, compatibility)
	if err != nil || cancelLease.Job.JobID != runningCancellation.JobID {
		t.Fatalf("running cancellation lease=%+v error=%v", cancelLease, err)
	}
	heartbeat, err := store.RenewLease(ctx, organizationID, envelope.Runner.ID, runningCancellation.JobID,
		cancelLease.Lease.ID, cancelLease.Lease.Attempt, inputTime.Add(4*time.Minute), 5*time.Minute)
	if err != nil || !heartbeat.Active || heartbeat.CancelRequested || !heartbeat.ExpiresAt.Equal(inputTime.Add(9*time.Minute)) {
		t.Fatalf("renewed heartbeat=%+v error=%v", heartbeat, err)
	}
	if _, err := store.RequestJobCancellation(ctx, organizationID, "user-001", runningCancellation.JobID, inputTime.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	cancelledCredentialRequest := credentialRequest
	cancelledCredentialRequest.Authority.JobID = runningCancellation.JobID
	cancelledCredentialRequest.Authority.LeaseID = cancelLease.Lease.ID
	cancelledCredentialRequest.Authority.LeaseAttempt = cancelLease.Lease.Attempt
	cancelledCredentialRequest.Authority.AcquisitionGrant = cancelLease.AcquisitionGrant
	if _, err := store.AuthorizeRepositoryCredential(ctx, organizationID, "broker-001", cancelledCredentialRequest, inputTime.Add(5*time.Minute)); !errors.Is(err, ErrCredentialNotAuthorized) {
		t.Fatalf("credential authorized after cancellation request: %v", err)
	}
	cancelledEnvelope := envelope
	cancelledEnvelope.JobID = runningCancellation.JobID
	cancelledEnvelope.StartedAt = inputTime.Add(3*time.Minute + time.Second)
	cancelledEnvelope.CompletedAt = inputTime.Add(4 * time.Minute)
	cancelledEnvelope.Report.GeneratedAt = cancelledEnvelope.CompletedAt
	cancelledEnvelope.Report.Asset.LastScanned = cancelledEnvelope.CompletedAt
	cancelledSubmission, err := execution.SignHybridResultSubmission(mlPrivateTwo, privateKey, cancelLease.Lease.ID,
		cancelLease.Lease.Attempt, strings.Repeat("c", 32), signers[0].KeyID, signers[1].KeyID,
		inputTime.Add(4*time.Minute+time.Second), cancelledEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptHybridResult(ctx, organizationID, cancelledSubmission, inputTime.Add(5*time.Minute+time.Second), compatibility); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("result accepted after cancellation request: %v", err)
	}
	heartbeat, err = store.RenewLease(ctx, organizationID, envelope.Runner.ID, runningCancellation.JobID,
		cancelLease.Lease.ID, cancelLease.Lease.Attempt, inputTime.Add(5*time.Minute), 5*time.Minute)
	if err != nil || heartbeat.Active || !heartbeat.CancelRequested || heartbeat.JobState != execution.JobCancelled {
		t.Fatalf("cancel heartbeat=%+v error=%v", heartbeat, err)
	}

	failureCancellation := job
	failureCancellation.JobID = "job-cancel-via-failure"
	failureCancellation.RequestedAt = job.RequestedAt.Add(3500 * time.Millisecond)
	if err := store.CreateJob(ctx, failureCancellation); err != nil {
		t.Fatal(err)
	}
	failureCancellationLease, err := store.LeaseNextJob(ctx, organizationID, envelope.Runner.ID, envelope.Runner.Version,
		execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], inputTime.Add(6*time.Minute), 5*time.Minute, compatibility)
	if err != nil || failureCancellationLease.Job.JobID != failureCancellation.JobID {
		t.Fatalf("failure cancellation lease=%+v error=%v", failureCancellationLease, err)
	}
	if _, err := store.RequestJobCancellation(ctx, organizationID, "user-001", failureCancellation.JobID, inputTime.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	cancelledFailureReport := execution.JobFailureReport{ReportID: "failure-report-cancelled", JobID: failureCancellation.JobID,
		LeaseID: failureCancellationLease.Lease.ID, LeaseAttempt: failureCancellationLease.Lease.Attempt,
		Stage: execution.FailureStageScan, Code: execution.FailureScan, Retryable: true}
	cancelledFailure, err := store.ReportJobFailure(ctx, organizationID, envelope.Runner.ID, cancelledFailureReport,
		inputTime.Add(7*time.Minute+time.Second), 3)
	if err != nil || cancelledFailure.Disposition != execution.FailureCancelled || cancelledFailure.JobState != execution.JobCancelled {
		t.Fatalf("failure cancellation decision=%+v error=%v", cancelledFailure, err)
	}
	cancelledFailureRetry, err := store.ReportJobFailure(ctx, organizationID, envelope.Runner.ID, cancelledFailureReport,
		inputTime.Add(8*time.Minute), 3)
	if err != nil || cancelledFailureRetry != cancelledFailure {
		t.Fatalf("cancelled failure retry=%+v error=%v want=%+v", cancelledFailureRetry, err, cancelledFailure)
	}

	failureJob := job
	failureJob.JobID = "job-dead-letter"
	failureJob.RequestedAt = job.RequestedAt.Add(4 * time.Second)
	if err := store.CreateJob(ctx, failureJob); err != nil {
		t.Fatal(err)
	}
	var finalFailure execution.JobFailureDecision
	for attempt := uint64(1); attempt <= 3; attempt++ {
		leaseTime := inputTime.Add(time.Duration(5+attempt*2) * time.Minute)
		failureLease, err := store.LeaseNextJob(ctx, organizationID, envelope.Runner.ID, envelope.Runner.Version,
			execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], leaseTime, 5*time.Minute, compatibility)
		if err != nil || failureLease.Job.JobID != failureJob.JobID || failureLease.Lease.Attempt != attempt {
			t.Fatalf("failure lease attempt=%d lease=%+v error=%v", attempt, failureLease, err)
		}
		report := execution.JobFailureReport{ReportID: "failure-report-" + string(rune('0'+attempt)), JobID: failureJob.JobID,
			LeaseID: failureLease.Lease.ID, LeaseAttempt: attempt, Stage: execution.FailureStageScan, Code: execution.FailureScan, Retryable: true}
		if attempt == 1 {
			report.Stage = execution.FailureStageResource
			report.Code = execution.FailureRuntimeExceeded
		}
		finalFailure, err = store.ReportJobFailure(ctx, organizationID, envelope.Runner.ID, report, leaseTime.Add(time.Minute), 3)
		if err != nil {
			t.Fatal(err)
		}
		if attempt < 3 && (finalFailure.Disposition != execution.FailureRetryQueued || finalFailure.JobState != execution.JobQueued) {
			t.Fatalf("retry disposition attempt=%d decision=%+v", attempt, finalFailure)
		}
		if attempt == 3 {
			if finalFailure.Disposition != execution.FailureDeadLettered || finalFailure.JobState != execution.JobDeadLettered {
				t.Fatalf("dead-letter decision=%+v", finalFailure)
			}
			retry, err := store.ReportJobFailure(ctx, organizationID, envelope.Runner.ID, report, leaseTime.Add(2*time.Minute), 3)
			if err != nil || retry != finalFailure {
				t.Fatalf("failure report retry=%+v error=%v want=%+v", retry, err, finalFailure)
			}
		}
	}
	assertLifecyclePersistence(t, ctx, appDB, organizationID, runningCancellation.JobID, execution.JobCancelled, 0, 0, 1)
	assertLifecyclePersistence(t, ctx, appDB, organizationID, failureCancellation.JobID, execution.JobCancelled, 0, 1, 0)
	assertLifecyclePersistence(t, ctx, appDB, organizationID, failureJob.JobID, execution.JobDeadLettered, 3, 3, 0)

	secondJob := job
	secondJob.JobID = "job-002"
	secondJob.RequestedAt = job.RequestedAt.Add(time.Second)
	secondJob.Deadline = job.Deadline.Add(time.Second)
	if err := store.CreateJob(ctx, secondJob); err != nil {
		t.Fatal(err)
	}
	testConcurrentLease(t, store, organizationID, envelope.Runner.ID, envelope.Runner.Version, signers, inputTime.Add(3*time.Minute), compatibility)
}

func assertLifecyclePersistence(t *testing.T, ctx context.Context, db *sql.DB, organizationID, jobID string, wantState execution.JobState, wantFailures, wantReports, wantRenewals int) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	var state execution.JobState
	var failureCount int
	if err := tx.QueryRowContext(ctx, `SELECT state,failure_count FROM scan_jobs WHERE organization_id=$1 AND id=$2`, organizationID, jobID).Scan(&state, &failureCount); err != nil {
		t.Fatal(err)
	}
	var reports, renewals int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM scan_job_failures WHERE organization_id=$1 AND job_id=$2`, organizationID, jobID).Scan(&reports); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(sum(renewal_count),0) FROM scan_leases WHERE organization_id=$1 AND job_id=$2`, organizationID, jobID).Scan(&renewals); err != nil {
		t.Fatal(err)
	}
	if state != wantState || failureCount != wantFailures || reports != wantReports || renewals != wantRenewals {
		t.Fatalf("lifecycle persistence state=%s failures=%d reports=%d renewals=%d", state, failureCount, reports, renewals)
	}
}

func assertRunnerKeyInventory(t *testing.T, ctx context.Context, db *sql.DB, organizationID, runnerID string) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT algorithm,octet_length(public_key),revoked_at IS NOT NULL
		FROM runner_keys WHERE organization_id=$1 AND runner_id=$2 ORDER BY key_id`, organizationID, runnerID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type keyState struct {
		algorithm string
		size      int
		revoked   bool
	}
	var states []keyState
	for rows.Next() {
		var state keyState
		if err := rows.Scan(&state.algorithm, &state.size, &state.revoked); err != nil {
			t.Fatal(err)
		}
		states = append(states, state)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []keyState{{execution.SignatureEd25519, ed25519.PublicKeySize, false}, {execution.SignatureMLDSA65, mldsa65.PublicKeySize, true}, {execution.SignatureMLDSA65, mldsa65.PublicKeySize, false}}
	if len(states) != len(want) {
		t.Fatalf("runner key inventory=%+v want=%+v", states, want)
	}
	for index := range want {
		if states[index] != want[index] {
			t.Fatalf("runner key inventory=%+v want=%+v", states, want)
		}
	}
}

func openIntegrationDB(t *testing.T, ctx context.Context, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(2)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		t.Fatalf("connect to PostgreSQL integration database: %v", err)
	}
	return db
}

type integrationPolicySelection func(context.Context, actionproposal.ReviewScope) (actionproposal.SelectedPolicy, error)

func (f integrationPolicySelection) ResolveSelectedPolicy(ctx context.Context, scope actionproposal.ReviewScope) (actionproposal.SelectedPolicy, error) {
	return f(ctx, scope)
}

func testActionReviewRegisteredPolicySource(t *testing.T, ctx context.Context, store *Store,
	organizationID, assetID, commit string, profile policyprofile.Profile, digest string, registeredAt time.Time) {
	t.Helper()
	reportDigest, err := contentdigest.Compute([]byte("synthetic-action-review-report"), contentdigest.DefaultAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	scope := actionproposal.ReviewScope{OrganizationID: organizationID, AssetID: assetID,
		SourceCommit: commit, ReportDigest: reportDigest,
		PolicyProfileID: profile.ID, PolicyProfileVersion: profile.Version, PolicyProfileDigest: digest}
	selectedAt := registeredAt.UTC()
	selection := integrationPolicySelection(func(_ context.Context, in actionproposal.ReviewScope) (actionproposal.SelectedPolicy, error) {
		return actionproposal.SelectedPolicy{OrganizationID: in.OrganizationID, AssetID: in.AssetID,
			ProfileID: in.PolicyProfileID, ProfileVersion: in.PolicyProfileVersion, ProfileDigest: in.PolicyProfileDigest,
			SelectedBy: "admin-001", SelectedAt: selectedAt, ValidUntil: selectedAt.Add(time.Hour)}, nil
	})
	resolver, err := actionproposal.NewRegistryPolicyResolver(store, selection)
	if err != nil {
		t.Fatal(err)
	}
	got, err := resolver.ResolveSelectedPolicy(ctx, scope)
	if err != nil || got.ProfileDigest != digest || got.OrganizationID != organizationID {
		t.Fatalf("tenant registry review recheck: %+v %v", got, err)
	}
	otherTenant := scope
	otherTenant.OrganizationID = "other-" + organizationID
	if _, err := resolver.ResolveSelectedPolicy(ctx, otherTenant); !errors.Is(err, actionproposal.ErrEvidenceUnavailable) {
		t.Fatalf("cross-tenant registry review recheck error=%v", err)
	}
	substitutedDigest := scope
	substitutedDigest.PolicyProfileDigest = "sha3-384:" + strings.Repeat("0", 96)
	if _, err := resolver.ResolveSelectedPolicy(ctx, substitutedDigest); !errors.Is(err, actionproposal.ErrEvidenceUnavailable) {
		t.Fatalf("substituted registry digest review recheck error=%v", err)
	}
}

func integrationFixture(organizationID string) (execution.ScanJob, execution.ScanResultEnvelope, time.Time) {
	now := time.Date(2026, time.August, 10, 14, 0, 0, 0, time.UTC)
	asset := execution.AssetContext{
		ID: "payments-api", Name: "Payments API", Type: "repository", Platform: "Kubernetes",
		Owner: execution.OwnerSnapshot{DirectoryID: "user-002", Name: "Alex Morgan", Email: "alex@example.com", Team: "Payments"},
	}
	job := execution.ScanJob{
		SchemaVersion: execution.JobSchemaVersion, JobID: "job-001", OrganizationID: organizationID,
		RequestedAt: now.Add(-time.Minute), RequestedBy: "user-001", Deadline: now.Add(15 * time.Minute),
		ExecutionMode: execution.ExecutionManaged, Asset: asset,
		Target: execution.Target{Kind: "repository", Repository: &execution.RepositoryTarget{
			IntegrationID: "github-app-001", RepositoryID: "example/payments-api", Ref: "refs/heads/main",
			CommitSHA: "0123456789abcdef0123456789abcdef01234567",
		}},
		Ruleset:  execution.RulesetRef{Name: "pqcscan-default", Version: "1.0.0", Digest: integrationDigest},
		Policy:   execution.PolicyRef{Name: "pqc-readiness", Version: "1.0.0", Digest: integrationDigest},
		Evidence: execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly},
	}
	report := model.Report{
		SchemaVersion: "1.4.0", ToolVersion: "0.23.0", GeneratedAt: now.Add(time.Minute),
		Target: "example/payments-api@0123456789abcdef0123456789abcdef01234567",
		Asset: model.Asset{ID: asset.ID, Name: asset.Name, Type: asset.Type, Platform: asset.Platform,
			LastScanned: now.Add(time.Minute), Owner: &model.Owner{Name: asset.Owner.Name, Email: asset.Owner.Email, Team: asset.Owner.Team}},
		Status: model.Gray, Summary: map[model.Status]int{model.Gray: 0}, Findings: []model.Finding{},
		CBOM: []model.Component{}, Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1},
	}
	envelope := execution.ScanResultEnvelope{
		SchemaVersion: execution.ResultSchemaVersion, JobID: job.JobID, OrganizationID: organizationID,
		AssetID: asset.ID, Outcome: execution.OutcomeCompleted,
		Runner:    execution.RunnerIdentity{ID: "runner-001", Version: "0.23.0", Mode: execution.ExecutionManaged},
		StartedAt: now.Add(time.Second), CompletedAt: now.Add(time.Minute),
		Target:  execution.TargetIdentity{Kind: "repository", RepositoryID: job.Target.Repository.RepositoryID, CommitSHA: job.Target.Repository.CommitSHA},
		Ruleset: job.Ruleset, Policy: job.Policy, Evidence: job.Evidence, Report: report,
	}
	return job, envelope, now
}

func integrationPolicyProfile(organizationID string, now time.Time) policyprofile.Profile {
	expires := now.AddDate(1, 0, 0)
	return policyprofile.Profile{
		SchemaVersion: policyprofile.SchemaVersion,
		ID:            organizationID + ".crypto-baseline",
		Version:       "2026.1",
		Name:          "Integration cryptographic baseline",
		Description:   "Validates immutable tenant-scoped policy profile storage.",
		Issuer:        policyprofile.Issuer{ID: organizationID, Name: "Integration Organization", Type: policyprofile.AuthorityOrganization},
		Mode:          policyprofile.ModeEnforced,
		Jurisdictions: []string{"US"},
		EffectiveAt:   now,
		ExpiresAt:     &expires,
		Source:        policyprofile.Source{Title: "Integration Standard", URI: "urn:pqcscan:integration:policy", PublishedAt: now.Add(-time.Hour)},
		Compatibility: policyprofile.Compatibility{EngineVersions: []string{"0.23.0"}, JobSchemaVersions: []string{execution.JobSchemaVersion, execution.PolicyJobSchemaVersion}, ReportSchemaVersions: []string{"1.4.0", "1.5.0"}, RulesetDigests: []string{integrationDigest}},
		Rules: []policyprofile.Rule{{
			ID: "rsa-minimum", Title: "RSA minimum strength", Reference: "INTEGRATION-1",
			Selector:    policyprofile.Selector{CryptoRules: []string{"rsa"}, Operations: []model.CryptoOperation{model.OperationSigning}},
			Requirement: policyprofile.Requirement{Kind: policyprofile.RequirementMinimumKeyBits, Minimum: 3072}, Violation: model.ComplianceDisallowed,
		}},
	}
}

func assertAcceptedResultRuntimeWriteDenied(t *testing.T, ctx context.Context, db *sql.DB, organizationID, jobID string) {
	t.Helper()
	for _, table := range []string{"public.scan_results", "public.result_receipts"} {
		var user string
		var canSelect, canInsert, canUpdate, canDelete, canTruncate, canReferences, canTrigger, canColumnUpdate, canColumnReferences bool
		err := db.QueryRowContext(ctx, `SELECT current_user,
			has_table_privilege(current_user,$1::text,'SELECT'),
			has_table_privilege(current_user,$1::text,'INSERT'),
			has_table_privilege(current_user,$1::text,'UPDATE'),
			has_table_privilege(current_user,$1::text,'DELETE'),
			has_table_privilege(current_user,$1::text,'TRUNCATE'),
			has_table_privilege(current_user,$1::text,'REFERENCES'),
			has_table_privilege(current_user,$1::text,'TRIGGER'),
			has_any_column_privilege(current_user,$1::text,'UPDATE'),
			has_any_column_privilege(current_user,$1::text,'REFERENCES')`, table).Scan(
			&user, &canSelect, &canInsert, &canUpdate, &canDelete, &canTruncate, &canReferences, &canTrigger, &canColumnUpdate, &canColumnReferences)
		if err != nil || user != "pqcscan_app" || !canSelect || canInsert || canUpdate || canDelete || canTruncate || canReferences || canTrigger || canColumnUpdate || canColumnReferences {
			t.Fatalf("runtime result grants for %s: user=%q select=%t insert=%t update=%t delete=%t truncate=%t references=%t trigger=%t column_update=%t column_references=%t error=%v",
				table, user, canSelect, canInsert, canUpdate, canDelete, canTruncate, canReferences, canTrigger, canColumnUpdate, canColumnReferences, err)
		}
	}
	for _, mutation := range []struct {
		name  string
		query string
	}{
		{"scan_results_update", `UPDATE scan_results SET envelope_digest=envelope_digest WHERE organization_id=$1 AND job_id=$2`},
		{"scan_results_delete", `DELETE FROM scan_results WHERE organization_id=$1 AND job_id=$2`},
		{"result_receipts_update", `UPDATE result_receipts SET submission_digest=submission_digest WHERE organization_id=$1 AND job_id=$2`},
		{"result_receipts_delete", `DELETE FROM result_receipts WHERE organization_id=$1 AND job_id=$2`},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, mutation.query, organizationID, jobID); !hasSQLState(err, "42501") {
				t.Fatalf("runtime result mutation must fail by privilege, got %v", err)
			}
		})
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"scan_results", "result_receipts"} {
		var count int
		query := `SELECT count(*) FROM ` + table + ` WHERE organization_id=$1 AND job_id=$2`
		if err := tx.QueryRowContext(ctx, query, organizationID, jobID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("accepted %s identity changed after denied writes: count=%d error=%v", table, count, err)
		}
	}
}

func assertJobPersistence(t *testing.T, ctx context.Context, db *sql.DB, organizationID, jobID string, wantState execution.JobState, wantLeaseActive bool, wantResults int) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	var state execution.JobState
	if err := tx.QueryRowContext(ctx, `SELECT state FROM scan_jobs WHERE organization_id=$1 AND id=$2`, organizationID, jobID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	var active bool
	if err := tx.QueryRowContext(ctx, `SELECT active FROM scan_leases WHERE organization_id=$1 AND job_id=$2 ORDER BY attempt DESC LIMIT 1`, organizationID, jobID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	var resultCount int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM scan_results WHERE organization_id=$1 AND job_id=$2`, organizationID, jobID).Scan(&resultCount); err != nil {
		t.Fatal(err)
	}
	if state != wantState || active != wantLeaseActive || resultCount != wantResults {
		t.Fatalf("persistence mismatch: state=%s active=%v results=%d", state, active, resultCount)
	}
	if wantResults == 1 {
		var retainsSignatures, boundProfile bool
		if err := tx.QueryRowContext(ctx, `SELECT submission_json ? 'signatures',
			signature_profile = 'ML-DSA-65+Ed25519-v1' AND key_id IS NULL
				AND ml_dsa_key_id IS NOT NULL AND ed25519_key_id IS NOT NULL
			FROM scan_results WHERE organization_id=$1 AND job_id=$2`, organizationID, jobID).Scan(&retainsSignatures, &boundProfile); err != nil {
			t.Fatal(err)
		}
		if !retainsSignatures || !boundProfile {
			t.Fatal("stored hybrid submission does not retain both signatures and signer bindings")
		}
	}
}

func assertTenantDefaultDeny(t *testing.T, ctx context.Context, db *sql.DB, organizationID string) {
	t.Helper()
	var count int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM scan_jobs WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d rows without a tenant transaction", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM policy_profiles WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d policy profiles without a tenant transaction", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM asset_attribute_sets WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d attribute sets without a tenant transaction", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM asset_relationships WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d relationships without a tenant transaction", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM asset_observations WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d observations without a tenant transaction", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM discovery_scan_intents WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d scan intents without a tenant transaction", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM discovery_lifecycle_configs WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d lifecycle configs without a tenant transaction", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM discovery_lifecycle_events WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d lifecycle events without a tenant transaction", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM discovery_dispatch_configs WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d dispatch configs without a tenant transaction", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM discovery_scan_dispatches WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d dispatch outcomes without a tenant transaction", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM scan_job_failures WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d failure reports without a tenant transaction", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM repository_credential_revocation_events WHERE organization_id=$1`, organizationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("RLS exposed %d repository credential lifecycle events without a tenant transaction", count)
	}
}

func assertAuditActions(t *testing.T, ctx context.Context, db *sql.DB, organizationID string, want []string) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT action FROM audit_events WHERE organization_id=$1 ORDER BY sequence`, organizationID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var action string
		if err := rows.Scan(&action); err != nil {
			t.Fatal(err)
		}
		got = append(got, action)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("audit actions=%v want=%v", got, want)
	}
}

func withTenantQuery(ctx context.Context, db *sql.DB, organizationID string, query func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		return err
	}
	return query(tx)
}

func testConcurrentLease(t *testing.T, store *Store, organizationID, runnerID, runnerVersion string, signers [2]execution.SignatureKeyRef, now time.Time, compatibility execution.CompatibilityPolicy) {
	t.Helper()
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := store.LeaseNextJob(t.Context(), organizationID, runnerID, runnerVersion,
				execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], now, 5*time.Minute, compatibility)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	var leased, empty int
	for err := range results {
		switch {
		case err == nil:
			leased++
		case errors.Is(err, ErrNoJobAvailable):
			empty++
		default:
			t.Fatalf("unexpected concurrent lease error: %v", err)
		}
	}
	if leased != 1 || empty != 1 {
		t.Fatalf("expected one lease and one empty queue, got leased=%d empty=%d", leased, empty)
	}
}

func testConcurrentObservationReplay(t *testing.T, store *Store, organizationID string, observation discovery.Observation, acceptedAt time.Time) {
	t.Helper()
	results := make(chan discovery.DurableAcceptance, 2)
	errorsFound := make(chan error, 2)
	var group sync.WaitGroup
	for range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			result, err := store.AcceptAssetObservation(t.Context(), organizationID, observation, acceptedAt)
			if err != nil {
				errorsFound <- err
				return
			}
			results <- result
		}()
	}
	group.Wait()
	close(results)
	close(errorsFound)
	for err := range errorsFound {
		t.Fatal(err)
	}
	accepted, replayed := 0, 0
	for result := range results {
		if result.Acceptance.Replay {
			replayed++
		} else if result.Acceptance.Record.Lifecycle == discovery.LifecycleUnchanged && result.Intent == nil {
			accepted++
		}
	}
	if accepted != 1 || replayed != 1 {
		t.Fatalf("concurrent observation accepted=%d replayed=%d", accepted, replayed)
	}
}

func testDistributedIngressRateAuthority(t *testing.T, store *Store, organizationID string, now time.Time) {
	t.Helper()
	identity := discovery.SourceIdentity{OrganizationID: organizationID, IntegrationID: "github-rate-a"}
	const limit = 5
	results := make(chan discovery.RateDecision, 20)
	errorsFound := make(chan error, 20)
	var group sync.WaitGroup
	for range 20 {
		group.Add(1)
		go func() {
			defer group.Done()
			decision, err := store.Allow(t.Context(), identity, now, limit, time.Minute)
			if err != nil {
				errorsFound <- err
				return
			}
			results <- decision
		}()
	}
	group.Wait()
	close(results)
	close(errorsFound)
	for err := range errorsFound {
		t.Fatal(err)
	}
	allowed := 0
	for decision := range results {
		if decision.Allowed {
			allowed++
		} else if decision.RetryAfter <= 0 || decision.RetryAfter > time.Minute {
			t.Fatalf("invalid retry duration: %s", decision.RetryAfter)
		}
	}
	if allowed != limit {
		t.Fatalf("distributed rate admissions=%d want=%d", allowed, limit)
	}
	if decision, err := store.Allow(t.Context(), identity, now, limit, 2*time.Minute); err == nil || decision.Allowed {
		t.Fatalf("active-window configuration change decision=%+v error=%v", decision, err)
	}
	changed, err := store.Allow(t.Context(), identity, now.Add(time.Minute), limit, 2*time.Minute)
	if err != nil || !changed.Allowed {
		t.Fatalf("expired-window configuration change decision=%+v error=%v", changed, err)
	}
	other, err := store.Allow(t.Context(), discovery.SourceIdentity{OrganizationID: organizationID, IntegrationID: "github-rate-b"}, now, 1, time.Minute)
	if err != nil || !other.Allowed {
		t.Fatalf("integration isolation decision=%+v error=%v", other, err)
	}
	if decision, err := store.Allow(t.Context(), identity, now.Add(-time.Minute), limit, time.Minute); err == nil || decision.Allowed {
		t.Fatalf("backward clock decision=%+v error=%v", decision, err)
	}
}

func integrationObservation(organizationID string, observedAt time.Time, eventID, deliveryID, commit string) discovery.Observation {
	return discovery.Observation{SchemaVersion: discovery.ObservationSchemaVersion, ObservationID: eventID,
		OrganizationID: organizationID, AssetID: "payments-api",
		Source:     discovery.ObservationSource{Kind: "repository-webhook", IntegrationID: "github-app-001", DeliveryID: deliveryID},
		Target:     discovery.RepositoryTarget{Kind: "repository", RepositoryID: "example/payments-api", Ref: "refs/heads/main", CommitSHA: commit},
		ObservedAt: observedAt}
}

func assertDiscoveryPersistence(t *testing.T, ctx context.Context, db *sql.DB, organizationID, assetID string, wantObservations, wantIntents int) {
	t.Helper()
	if err := withTenantQuery(ctx, db, organizationID, func(tx *sql.Tx) error {
		var observations, intents int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM asset_observations WHERE organization_id=$1 AND asset_id=$2`, organizationID, assetID).Scan(&observations); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM discovery_scan_intents WHERE organization_id=$1 AND asset_id=$2 AND state='PENDING'`, organizationID, assetID).Scan(&intents); err != nil {
			return err
		}
		if observations != wantObservations || intents != wantIntents {
			return fmt.Errorf("discovery persistence observations=%d intents=%d", observations, intents)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func cleanupIntegrationOrganization(t *testing.T, db *sql.DB, organizationID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Logf("integration cleanup begin: %v", err)
		return
	}
	defer tx.Rollback()
	for _, statement := range []string{
		`DELETE FROM web_session_token_custody WHERE organization_id=$1`,
		`DELETE FROM web_authentication_intents WHERE organization_id=$1`,
		`DELETE FROM web_directory_provider_test_attempts WHERE organization_id=$1`,
		`DELETE FROM web_provider_test_attempts WHERE organization_id=$1`,
		`DELETE FROM platform_component_heartbeats WHERE organization_id=$1`,
		`DELETE FROM web_provider_browser_intents WHERE organization_id=$1`,
		`DELETE FROM web_identity_provider_transitions WHERE organization_id=$1`,
		`DELETE FROM web_identity_provider_bindings WHERE organization_id=$1`,
		`DELETE FROM web_identity_provider_policy_evidence WHERE organization_id=$1`,
		`DELETE FROM web_identity_provider_tests WHERE organization_id=$1`,
		`DELETE FROM web_provider_change_approvals WHERE organization_id=$1`,
		`DELETE FROM web_provider_change_policies WHERE organization_id=$1`,
		`DELETE FROM web_identity_provider_receipts WHERE organization_id=$1`,
		`DELETE FROM web_identity_provider_candidates WHERE organization_id=$1`,
		`DELETE FROM web_production_local_user_forms WHERE organization_id=$1`,
		`DELETE FROM web_production_local_user_invitation_receipts WHERE organization_id=$1`,
		`DELETE FROM web_production_local_user_activation_receipts WHERE organization_id=$1`,
		`DELETE FROM web_production_local_user_invitations WHERE organization_id=$1`,
		`DELETE FROM web_production_identity_activations WHERE organization_id=$1`,
		`DELETE FROM web_identity_proof_revocations WHERE organization_id=$1`,
		`DELETE FROM web_identity_proof_receipts WHERE organization_id=$1`,
		`DELETE FROM web_identity_proof_sets WHERE organization_id=$1`,
		`DELETE FROM web_staged_identity_configurations WHERE organization_id=$1`,
		`DELETE FROM web_production_bootstrap_authorities WHERE organization_id=$1`,
		`DELETE FROM web_administrator_group_receipts WHERE organization_id=$1`,
		`DELETE FROM web_administrator_group_memberships WHERE organization_id=$1`,
		`DELETE FROM web_administrator_groups WHERE organization_id=$1`,
		`DELETE FROM web_production_recovery_forms WHERE organization_id=$1`,
		`DELETE FROM recovery_issuance_events WHERE organization_id=$1`,
		`DELETE FROM recovery_issuances WHERE organization_id=$1`,
		`DELETE FROM web_production_recovery_authorities WHERE organization_id=$1`,
		`DELETE FROM web_production_local_recovery_receipts WHERE organization_id=$1`,
		`DELETE FROM web_production_local_credential_receipts WHERE organization_id=$1`,
		`DELETE FROM web_production_local_lifecycle_receipts WHERE organization_id=$1`,
		`DELETE FROM web_production_local_login_sources WHERE organization_id=$1`,
		`DELETE FROM web_production_local_principals WHERE organization_id=$1`,
		`DELETE FROM web_production_local_accounts WHERE organization_id=$1`,
		`DELETE FROM web_local_login_sources WHERE organization_id=$1`,
		`DELETE FROM web_local_administrator_mutations WHERE organization_id=$1`,
		`DELETE FROM web_local_principals WHERE organization_id=$1`,
		`DELETE FROM web_local_accounts WHERE organization_id=$1`,
		`DELETE FROM discovery_ingress_rate_windows WHERE organization_id=$1`,
		`DELETE FROM webhook_secret_governance_events WHERE organization_id=$1`,
		`DELETE FROM result_receipts WHERE organization_id=$1`,
		`DELETE FROM scan_results WHERE organization_id=$1`,
		`DELETE FROM scan_job_failures WHERE organization_id=$1`,
		`DELETE FROM scan_leases WHERE organization_id=$1`,
		`DELETE FROM discovery_collector_run_recoveries WHERE organization_id=$1`,
		`DELETE FROM discovery_collector_run_outcomes WHERE organization_id=$1`,
		`DELETE FROM discovery_collector_run_authorities WHERE organization_id=$1`,
		`DELETE FROM discovery_lifecycle_events WHERE organization_id=$1`,
		`DELETE FROM discovery_dispatch_attempts WHERE organization_id=$1`,
		`DELETE FROM discovery_scan_dispatches WHERE organization_id=$1`,
		`DELETE FROM scan_jobs WHERE organization_id=$1`,
		`DELETE FROM discovery_scan_intents WHERE organization_id=$1`,
		`DELETE FROM asset_observations WHERE organization_id=$1`,
		`DELETE FROM evidence_imports WHERE organization_id=$1`,
		`DELETE FROM discovery_lifecycle_configs WHERE organization_id=$1`,
		`DELETE FROM discovery_dispatch_configs WHERE organization_id=$1`,
		`DELETE FROM policy_profiles WHERE organization_id=$1`,
		`DELETE FROM runner_keys WHERE organization_id=$1`,
		`DELETE FROM asset_relationships WHERE organization_id=$1`,
		`DELETE FROM asset_attribute_sets WHERE organization_id=$1`,
		`DELETE FROM assets WHERE organization_id=$1`,
		`DELETE FROM audit_events WHERE organization_id=$1`,
		`DELETE FROM organizations WHERE id=$1`,
	} {
		if _, err := tx.ExecContext(ctx, statement, organizationID); err != nil {
			t.Logf("integration cleanup: %v", err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		t.Logf("integration cleanup commit: %v", err)
	}
}
