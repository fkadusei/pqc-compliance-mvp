package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/administration"
	"github.com/example/pqcscan/internal/assetgraph"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/dashboard"
	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/dispatch"
	"github.com/example/pqcscan/internal/evidence"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/platformhealth"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/providerauth"
	"github.com/example/pqcscan/internal/storage/postgres"
)

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type fakeStore struct {
	asset                       execution.AssetContext
	upsertOrganization          string
	upsertActor                 string
	upsertAsset                 execution.AssetContext
	getAssetOrg                 string
	dashboardOrg                string
	dashboardQuery              dashboard.AssetQuery
	dashboardPage               dashboard.AssetPage
	dashboardErr                error
	dashboardSummary            dashboard.PortfolioSummary
	dashboardSummaryErr         error
	dashboardDetailOrg          string
	dashboardDetailAsset        string
	dashboardDetail             dashboard.AssetDetail
	dashboardDetailErr          error
	dashboardArtifacts          dashboard.AssetArtifacts
	dashboardArtifactsErr       error
	dashboardFindings           dashboard.FindingPage
	dashboardFindingsErr        error
	dashboardFindingsQuery      dashboard.PageQuery
	dashboardCBOM               dashboard.ComponentPage
	dashboardCBOMErr            error
	dashboardCBOMQuery          dashboard.PageQuery
	dashboardHistory            dashboard.AssetHistory
	dashboardHistoryErr         error
	dashboardHistoryQuery       dashboard.PageQuery
	dashboardComparison         dashboard.EvidenceComparison
	dashboardComparisonErr      error
	dashboardRelationships      dashboard.RelationshipPage
	dashboardRelationshipsErr   error
	dashboardAudit              dashboard.AuditPage
	dashboardAuditErr           error
	administrationOrg           string
	administrationStatus        administration.StatusSnapshot
	administrationErr           error
	platformFreshness           platformhealth.Snapshot
	platformFreshnessErr        error
	platformHeartbeatOrg        string
	platformHeartbeatComponent  platformhealth.Component
	platformHeartbeatActor      string
	platformHeartbeatAt         time.Time
	platformHeartbeatCalls      int
	platformHeartbeatErr        error
	attributeOrg                string
	attributeActor              string
	registeredAttribute         assetgraph.AttributeSet
	attributeRecord             assetgraph.AttributeSetRecord
	attributeErr                error
	getAttributeOrg             string
	getAttributeAsset           string
	getAttributeVersion         int64
	relationshipOrg             string
	relationshipActor           string
	registeredRelation          assetgraph.Relationship
	relationshipRecord          assetgraph.RelationshipRecord
	relationshipErr             error
	getRelationshipOrg          string
	getRelationshipID           string
	getRelationVersion          int64
	profileOrganization         string
	profileActor                string
	registeredProfile           policyprofile.Profile
	profileRecord               policyprofile.Record
	profileErr                  error
	getProfileOrg               string
	getProfileID                string
	getProfileVersion           string
	evidenceOrg                 string
	evidenceActor               string
	registeredEvidence          evidence.Batch
	evidenceRecord              evidence.Record
	evidenceErr                 error
	getEvidenceOrg              string
	getEvidenceID               string
	dispatchConfigOrg           string
	dispatchConfigActor         string
	dispatchConfig              dispatch.Config
	dispatchConfigRecord        dispatch.ConfigRecord
	dispatchConfigErr           error
	dispatchOrg                 string
	dispatchAt                  time.Time
	dispatchOutcome             dispatch.Outcome
	dispatchErr                 error
	lifecycleConfigOrg          string
	lifecycleConfigActor        string
	lifecycleConfig             discovery.LifecycleConfig
	lifecycleConfigRecord       discovery.LifecycleConfigRecord
	lifecycleConfigErr          error
	lifecycleOrg                string
	lifecycleAt                 time.Time
	lifecycleRecord             discovery.LifecycleEventRecord
	lifecycleErr                error
	retirementOrg               string
	retirementActor             string
	retirementRequest           discovery.RetirementRequest
	retirementAt                time.Time
	retirementRecord            discovery.LifecycleEventRecord
	retirementErr               error
	collectorLeaseOrg           string
	collectorLeaseActor         string
	collectorAuthority          discovery.CollectorAuthority
	collectorLeaseErr           error
	collectorOutcomeOrg         string
	collectorOutcomeActor       string
	collectorOutcome            discovery.CollectorRunOutcome
	collectorOutcomeErr         error
	collectorObservationOrg     string
	collectorObservationActor   string
	collectorObservationRun     string
	collectorObservation        discovery.Observation
	collectorAcceptance         discovery.DurableAcceptance
	collectorObservationErr     error
	collectorTelemetryOrg       string
	collectorTelemetry          discovery.CollectorTelemetry
	collectorTelemetryErr       error
	collectorInspectionOrg      string
	collectorInspectionRun      string
	collectorInspection         discovery.CollectorRunInspection
	collectorInspectionErr      error
	collectorRecoveryOrg        string
	collectorRecoveryActor      string
	collectorRecoveryRun        string
	collectorRecoveryRequest    discovery.CollectorRecoveryRequest
	collectorRecoveryRecord     discovery.CollectorRecoveryRecord
	collectorRecoveryErr        error
	webhookActivationOrg        string
	webhookActivationActor      string
	webhookActivationRequest    discovery.WebhookSecretActivationRequest
	webhookActivationRecord     discovery.WebhookSecretGovernanceRecord
	webhookActivationErr        error
	webhookRevocationOrg        string
	webhookRevocationActor      string
	webhookRevocationRequest    discovery.WebhookSecretRevocationRequest
	webhookRevocationRecord     discovery.WebhookSecretGovernanceRecord
	webhookRevocationErr        error
	webhookStatusOrg            string
	webhookStatusIntegration    string
	webhookStatus               discovery.WebhookSecretGovernanceStatus
	webhookStatusErr            error
	createdJob                  execution.ScanJob
	cancelOrganization          string
	cancelActor                 string
	cancelJobID                 string
	cancelResult                postgres.JobLifecycle
	cancelErr                   error
	registeredActor             string
	registeredKey               execution.RunnerVerificationKey
	registerCalls               int
	registerErr                 error
	revokedOrganization         string
	revokedActor                string
	revokedRunner               string
	revokedKey                  string
	revokedAt                   time.Time
	revokeResult                time.Time
	revokeErr                   error
	leaseOrg                    string
	leaseRunner                 string
	leaseVersion                string
	leaseMode                   execution.ExecutionMode
	leaseProfile                string
	leaseSigners                []execution.SignatureKeyRef
	leaseTTL                    time.Duration
	leaseResult                 postgres.LeasedJob
	leaseErr                    error
	credentialOrganization      string
	credentialBroker            string
	credentialRequest           providerauth.RepositoryCredentialRequest
	credentialAuthorization     providerauth.RepositoryCredentialAuthorization
	credentialErr               error
	credentialIssuance          providerauth.RepositoryCredentialIssuance
	credentialNonIssuance       providerauth.RepositoryCredentialNonIssuance
	credentialCleanup           providerauth.RepositoryCredentialCleanup
	credentialCleanupAuthorized providerauth.RepositoryCredentialCleanup
	credentialLifecycleErr      error
	collectorCredentialOrg      string
	collectorCredentialBroker   string
	collectorCredentialRequest  discovery.CollectorCredentialAuthorization
	collectorCredentialGrant    discovery.CollectorCredentialAuthorizationGrant
	collectorCredentialErr      error
	collectorCredentialIssuance discovery.CollectorCredentialIssuance
	collectorCredentialNoIssue  discovery.CollectorCredentialNonIssuance
	collectorCredentialCleanup  discovery.CollectorCredentialCleanup
	collectorCleanupAuthorized  discovery.CollectorCredentialCleanup
	collectorLifecycleErr       error
	heartbeatOrganization       string
	heartbeatRunner             string
	heartbeatJobID              string
	heartbeatLeaseID            string
	heartbeatAttempt            uint64
	heartbeatTTL                time.Duration
	heartbeatResult             execution.LeaseHeartbeat
	heartbeatErr                error
	failureOrganization         string
	failureRunner               string
	failureReport               execution.JobFailureReport
	failureMaxAttempts          uint64
	failureDecision             execution.JobFailureDecision
	failureErr                  error
	acceptedOrg                 string
	acceptedSubmission          execution.ResultSubmission
	acceptedHybridOrg           string
	acceptedHybrid              execution.HybridResultSubmission
	acceptDecision              execution.AcceptanceDecision
	acceptErr                   error
}

func (f *fakeStore) UpsertAsset(_ context.Context, organizationID, actorID string, asset execution.AssetContext) error {
	f.upsertOrganization, f.upsertActor, f.upsertAsset = organizationID, actorID, asset
	return nil
}
func (f *fakeStore) GetAsset(_ context.Context, organizationID, _ string) (execution.AssetContext, error) {
	f.getAssetOrg = organizationID
	if f.asset.ID == "" {
		return execution.AssetContext{}, postgres.ErrNotFound
	}
	return f.asset, nil
}
func (f *fakeStore) ListDashboardAssets(_ context.Context, organizationID string, query dashboard.AssetQuery, _ time.Time) (dashboard.AssetPage, error) {
	f.dashboardOrg, f.dashboardQuery = organizationID, query
	return f.dashboardPage, f.dashboardErr
}
func (f *fakeStore) GetDashboardPortfolioSummary(_ context.Context, _ string, _ time.Time) (dashboard.PortfolioSummary, error) {
	return f.dashboardSummary, f.dashboardSummaryErr
}
func (f *fakeStore) GetDashboardAssetDetail(_ context.Context, organizationID, assetID string, _ time.Time) (dashboard.AssetDetail, error) {
	f.dashboardDetailOrg, f.dashboardDetailAsset = organizationID, assetID
	return f.dashboardDetail, f.dashboardDetailErr
}
func (f *fakeStore) GetDashboardAssetArtifacts(_ context.Context, _, _ string, _ time.Time) (dashboard.AssetArtifacts, error) {
	return f.dashboardArtifacts, f.dashboardArtifactsErr
}
func (f *fakeStore) ListDashboardAssetFindings(_ context.Context, _, _ string, query dashboard.PageQuery, _ time.Time) (dashboard.FindingPage, error) {
	f.dashboardFindingsQuery = query
	return f.dashboardFindings, f.dashboardFindingsErr
}
func (f *fakeStore) ListDashboardAssetCBOM(_ context.Context, _, _ string, query dashboard.PageQuery, _ time.Time) (dashboard.ComponentPage, error) {
	f.dashboardCBOMQuery = query
	return f.dashboardCBOM, f.dashboardCBOMErr
}
func (f *fakeStore) ListDashboardAssetHistory(_ context.Context, _, _ string, query dashboard.PageQuery, _ time.Time) (dashboard.AssetHistory, error) {
	f.dashboardHistoryQuery = query
	return f.dashboardHistory, f.dashboardHistoryErr
}
func (f *fakeStore) CompareDashboardEvidence(_ context.Context, _, _ string, _ dashboard.EvidenceRef, _ dashboard.EvidenceRef, _ time.Time) (dashboard.EvidenceComparison, error) {
	return f.dashboardComparison, f.dashboardComparisonErr
}
func (f *fakeStore) ListDashboardAssetRelationships(_ context.Context, _, _ string, _ dashboard.PageQuery, _ time.Time) (dashboard.RelationshipPage, error) {
	return f.dashboardRelationships, f.dashboardRelationshipsErr
}
func (f *fakeStore) ListDashboardAudit(_ context.Context, _ string, _ dashboard.PageQuery, _ time.Time) (dashboard.AuditPage, error) {
	return f.dashboardAudit, f.dashboardAuditErr
}
func (f *fakeStore) GetOrganizationAdministrationStatus(_ context.Context, organizationID string, _ time.Time) (administration.StatusSnapshot, error) {
	f.administrationOrg = organizationID
	return f.administrationStatus.DefensiveCopy(), f.administrationErr
}
func (f *fakeStore) RegisterAssetAttributeSet(_ context.Context, organizationID, actorID string, set assetgraph.AttributeSet) (assetgraph.AttributeSetRecord, error) {
	f.attributeOrg, f.attributeActor, f.registeredAttribute = organizationID, actorID, set
	if f.attributeRecord.AttributeSet.AssetID == "" {
		digest, _ := assetgraph.DigestAttributeSet(set)
		f.attributeRecord = assetgraph.AttributeSetRecord{AttributeSet: set, Digest: digest, State: assetgraph.StateRegistered, CreatedAt: time.Date(2026, 8, 10, 16, 0, 0, 0, time.UTC), CreatedBy: actorID}
	}
	return f.attributeRecord, f.attributeErr
}
func (f *fakeStore) GetAssetAttributeSet(_ context.Context, organizationID, assetID string, version int64) (assetgraph.AttributeSetRecord, error) {
	f.getAttributeOrg, f.getAttributeAsset, f.getAttributeVersion = organizationID, assetID, version
	if f.attributeRecord.AttributeSet.AssetID == "" {
		return assetgraph.AttributeSetRecord{}, postgres.ErrNotFound
	}
	return f.attributeRecord, f.attributeErr
}
func (f *fakeStore) RegisterAssetRelationship(_ context.Context, organizationID, actorID string, relationship assetgraph.Relationship) (assetgraph.RelationshipRecord, error) {
	f.relationshipOrg, f.relationshipActor, f.registeredRelation = organizationID, actorID, relationship
	if f.relationshipRecord.Relationship.ID == "" {
		digest, _ := assetgraph.DigestRelationship(relationship)
		f.relationshipRecord = assetgraph.RelationshipRecord{Relationship: relationship, Digest: digest, State: assetgraph.StateRegistered, CreatedAt: time.Date(2026, 8, 10, 16, 0, 0, 0, time.UTC), CreatedBy: actorID}
	}
	return f.relationshipRecord, f.relationshipErr
}
func (f *fakeStore) GetAssetRelationship(_ context.Context, organizationID, relationshipID string, version int64) (assetgraph.RelationshipRecord, error) {
	f.getRelationshipOrg, f.getRelationshipID, f.getRelationVersion = organizationID, relationshipID, version
	if f.relationshipRecord.Relationship.ID == "" {
		return assetgraph.RelationshipRecord{}, postgres.ErrNotFound
	}
	return f.relationshipRecord, f.relationshipErr
}
func (f *fakeStore) RegisterPolicyProfile(_ context.Context, organizationID, actorID string, profile policyprofile.Profile) (policyprofile.Record, error) {
	f.profileOrganization, f.profileActor, f.registeredProfile = organizationID, actorID, profile
	if f.profileRecord.Profile.ID == "" {
		f.profileRecord = policyprofile.Record{Profile: profile, Digest: testDigest, State: policyprofile.StateRegistered, CreatedAt: time.Date(2026, 8, 10, 16, 0, 0, 0, time.UTC), CreatedBy: actorID}
	}
	return f.profileRecord, f.profileErr
}
func (f *fakeStore) GetPolicyProfile(_ context.Context, organizationID, profileID, version string) (policyprofile.Record, error) {
	f.getProfileOrg, f.getProfileID, f.getProfileVersion = organizationID, profileID, version
	if f.profileRecord.Profile.ID == "" {
		return policyprofile.Record{}, postgres.ErrNotFound
	}
	return f.profileRecord, f.profileErr
}
func (f *fakeStore) RegisterEvidenceImport(_ context.Context, organizationID, actorID string, batch evidence.Batch) (evidence.Record, error) {
	f.evidenceOrg, f.evidenceActor, f.registeredEvidence = organizationID, actorID, batch
	if f.evidenceRecord.Batch.ImportID == "" {
		f.evidenceRecord = evidence.Record{Batch: batch, State: evidence.StateRegistered, CreatedAt: time.Date(2026, 8, 10, 16, 0, 0, 0, time.UTC), CreatedBy: actorID}
	}
	return f.evidenceRecord, f.evidenceErr
}
func (f *fakeStore) GetEvidenceImport(_ context.Context, organizationID, importID string) (evidence.Record, error) {
	f.getEvidenceOrg, f.getEvidenceID = organizationID, importID
	if f.evidenceRecord.Batch.ImportID == "" {
		return evidence.Record{}, postgres.ErrNotFound
	}
	return f.evidenceRecord, f.evidenceErr
}
func (f *fakeStore) RegisterDiscoveryDispatchConfig(_ context.Context, organizationID, actorID string, config dispatch.Config) (dispatch.ConfigRecord, error) {
	f.dispatchConfigOrg, f.dispatchConfigActor, f.dispatchConfig = organizationID, actorID, config
	if f.dispatchConfigRecord.Config.AssetID == "" {
		digest, _ := dispatch.DigestConfig(config)
		f.dispatchConfigRecord = dispatch.ConfigRecord{Config: config, Digest: digest, CreatedAt: time.Date(2026, 8, 10, 16, 0, 0, 0, time.UTC), CreatedBy: actorID}
	}
	return f.dispatchConfigRecord, f.dispatchConfigErr
}
func (f *fakeStore) DispatchNextScanIntent(_ context.Context, organizationID string, at time.Time) (dispatch.Outcome, error) {
	f.dispatchOrg, f.dispatchAt = organizationID, at
	return f.dispatchOutcome, f.dispatchErr
}
func (f *fakeStore) RegisterDiscoveryLifecycleConfig(_ context.Context, organizationID, actorID string, config discovery.LifecycleConfig) (discovery.LifecycleConfigRecord, error) {
	f.lifecycleConfigOrg, f.lifecycleConfigActor, f.lifecycleConfig = organizationID, actorID, config
	if f.lifecycleConfigRecord.Config.AssetID == "" {
		digest, _ := discovery.DigestLifecycleConfig(config)
		f.lifecycleConfigRecord = discovery.LifecycleConfigRecord{Config: config, Digest: digest,
			CreatedAt: time.Date(2026, 8, 10, 16, 0, 0, 0, time.UTC), CreatedBy: actorID}
	}
	return f.lifecycleConfigRecord, f.lifecycleConfigErr
}
func (f *fakeStore) ReconcileNextDiscoveryLifecycle(_ context.Context, organizationID string, at time.Time) (discovery.LifecycleEventRecord, error) {
	f.lifecycleOrg, f.lifecycleAt = organizationID, at
	return f.lifecycleRecord, f.lifecycleErr
}
func (f *fakeStore) RetireDiscoveryAsset(_ context.Context, organizationID, actorID string, request discovery.RetirementRequest, at time.Time) (discovery.LifecycleEventRecord, error) {
	f.retirementOrg, f.retirementActor, f.retirementRequest, f.retirementAt = organizationID, actorID, request, at
	return f.retirementRecord, f.retirementErr
}
func (f *fakeStore) LeaseNextCollectorRun(_ context.Context, organizationID, collectorID string, _ time.Time) (discovery.CollectorAuthority, error) {
	f.collectorLeaseOrg, f.collectorLeaseActor = organizationID, collectorID
	return f.collectorAuthority, f.collectorLeaseErr
}
func (f *fakeStore) CompleteCollectorRun(_ context.Context, organizationID, collectorID string, outcome discovery.CollectorRunOutcome, _ time.Time) error {
	f.collectorOutcomeOrg, f.collectorOutcomeActor, f.collectorOutcome = organizationID, collectorID, outcome
	return f.collectorOutcomeErr
}
func (f *fakeStore) AcceptCollectorObservation(_ context.Context, organizationID, collectorID, runID string,
	observation discovery.Observation, _ time.Time) (discovery.DurableAcceptance, error) {
	f.collectorObservationOrg, f.collectorObservationActor, f.collectorObservationRun = organizationID, collectorID, runID
	f.collectorObservation = observation
	return f.collectorAcceptance, f.collectorObservationErr
}

func (f *fakeStore) GetCollectorTelemetry(_ context.Context, organizationID string, _ time.Time) (discovery.CollectorTelemetry, error) {
	f.collectorTelemetryOrg = organizationID
	return f.collectorTelemetry, f.collectorTelemetryErr
}

func (f *fakeStore) GetCollectorRunInspection(_ context.Context, organizationID, runID string, _ time.Time) (discovery.CollectorRunInspection, error) {
	f.collectorInspectionOrg, f.collectorInspectionRun = organizationID, runID
	return f.collectorInspection, f.collectorInspectionErr
}

func (f *fakeStore) RequestCollectorRunRecovery(_ context.Context, organizationID, actorID, runID string,
	request discovery.CollectorRecoveryRequest, _ time.Time) (discovery.CollectorRecoveryRecord, error) {
	f.collectorRecoveryOrg, f.collectorRecoveryActor, f.collectorRecoveryRun, f.collectorRecoveryRequest =
		organizationID, actorID, runID, request
	return f.collectorRecoveryRecord, f.collectorRecoveryErr
}
func (f *fakeStore) RegisterWebhookSecretActivation(_ context.Context, organizationID, actorID string,
	request discovery.WebhookSecretActivationRequest, _ time.Time) (discovery.WebhookSecretGovernanceRecord, error) {
	f.webhookActivationOrg, f.webhookActivationActor, f.webhookActivationRequest = organizationID, actorID, request
	return f.webhookActivationRecord, f.webhookActivationErr
}
func (f *fakeStore) RevokeWebhookSecret(_ context.Context, organizationID, actorID string,
	request discovery.WebhookSecretRevocationRequest, _ time.Time) (discovery.WebhookSecretGovernanceRecord, error) {
	f.webhookRevocationOrg, f.webhookRevocationActor, f.webhookRevocationRequest = organizationID, actorID, request
	return f.webhookRevocationRecord, f.webhookRevocationErr
}
func (f *fakeStore) GetWebhookSecretGovernanceStatus(_ context.Context, organizationID, integrationID string,
	_ time.Time) (discovery.WebhookSecretGovernanceStatus, error) {
	f.webhookStatusOrg, f.webhookStatusIntegration = organizationID, integrationID
	return f.webhookStatus, f.webhookStatusErr
}
func (f *fakeStore) CreateJob(_ context.Context, job execution.ScanJob) error {
	f.createdJob = job
	return nil
}
func (f *fakeStore) RequestJobCancellation(_ context.Context, organizationID, actorID, jobID string, _ time.Time) (postgres.JobLifecycle, error) {
	f.cancelOrganization, f.cancelActor, f.cancelJobID = organizationID, actorID, jobID
	return f.cancelResult, f.cancelErr
}
func (f *fakeStore) RegisterRunnerKey(_ context.Context, actorID string, key execution.RunnerVerificationKey) error {
	f.registerCalls++
	f.registeredActor, f.registeredKey = actorID, key
	return f.registerErr
}
func (f *fakeStore) RevokeRunnerKey(_ context.Context, organizationID, actorID, runnerID, keyID string, revokedAt time.Time) (time.Time, error) {
	f.revokedOrganization, f.revokedActor, f.revokedRunner, f.revokedKey, f.revokedAt = organizationID, actorID, runnerID, keyID, revokedAt
	if f.revokeResult.IsZero() {
		f.revokeResult = revokedAt
	}
	return f.revokeResult, f.revokeErr
}
func (f *fakeStore) LeaseNextJob(_ context.Context, organizationID, runnerID, runnerVersion string, mode execution.ExecutionMode, profile string, signers []execution.SignatureKeyRef, _ time.Time, ttl time.Duration, _ execution.CompatibilityPolicy) (postgres.LeasedJob, error) {
	f.leaseOrg, f.leaseRunner, f.leaseVersion, f.leaseMode, f.leaseTTL = organizationID, runnerID, runnerVersion, mode, ttl
	f.leaseProfile, f.leaseSigners = profile, append([]execution.SignatureKeyRef(nil), signers...)
	return f.leaseResult, f.leaseErr
}
func (f *fakeStore) AuthorizeRepositoryCredential(_ context.Context, organizationID, brokerID string, request providerauth.RepositoryCredentialRequest, _ time.Time) (providerauth.RepositoryCredentialAuthorization, error) {
	f.credentialOrganization, f.credentialBroker, f.credentialRequest = organizationID, brokerID, request
	return f.credentialAuthorization, f.credentialErr
}
func (f *fakeStore) RecordRepositoryCredentialIssued(_ context.Context, organizationID, brokerID string, value providerauth.RepositoryCredentialIssuance, _ time.Time) error {
	f.credentialOrganization, f.credentialBroker, f.credentialIssuance = organizationID, brokerID, value
	return f.credentialLifecycleErr
}
func (f *fakeStore) RecordRepositoryCredentialNotIssued(_ context.Context, organizationID, brokerID string, value providerauth.RepositoryCredentialNonIssuance, _ time.Time) error {
	f.credentialOrganization, f.credentialBroker, f.credentialNonIssuance = organizationID, brokerID, value
	return f.credentialLifecycleErr
}
func (f *fakeStore) ConfirmRepositoryCredentialCleanup(_ context.Context, organizationID, brokerID string, value providerauth.RepositoryCredentialCleanup, _ time.Time) error {
	f.credentialOrganization, f.credentialBroker, f.credentialCleanup = organizationID, brokerID, value
	return f.credentialLifecycleErr
}
func (f *fakeStore) AuthorizeRepositoryCredentialCleanup(_ context.Context, organizationID, brokerID string, value providerauth.RepositoryCredentialCleanup, _ time.Time) error {
	f.credentialOrganization, f.credentialBroker, f.credentialCleanupAuthorized = organizationID, brokerID, value
	return f.credentialLifecycleErr
}
func (f *fakeStore) AuthorizeCollectorCredential(_ context.Context, organizationID, brokerID string, request discovery.CollectorCredentialAuthorization, _ time.Time) (discovery.CollectorCredentialAuthorizationGrant, error) {
	f.collectorCredentialOrg, f.collectorCredentialBroker, f.collectorCredentialRequest = organizationID, brokerID, request
	return f.collectorCredentialGrant, f.collectorCredentialErr
}
func (f *fakeStore) RecordCollectorCredentialIssued(_ context.Context, organizationID, brokerID string, value discovery.CollectorCredentialIssuance, _ time.Time) error {
	f.collectorCredentialOrg, f.collectorCredentialBroker, f.collectorCredentialIssuance = organizationID, brokerID, value
	return f.collectorLifecycleErr
}
func (f *fakeStore) RecordCollectorCredentialNotIssued(_ context.Context, organizationID, brokerID string, value discovery.CollectorCredentialNonIssuance, _ time.Time) error {
	f.collectorCredentialOrg, f.collectorCredentialBroker, f.collectorCredentialNoIssue = organizationID, brokerID, value
	return f.collectorLifecycleErr
}
func (f *fakeStore) AuthorizeCollectorCredentialCleanup(_ context.Context, organizationID, brokerID string, value discovery.CollectorCredentialCleanup, _ time.Time) error {
	f.collectorCredentialOrg, f.collectorCredentialBroker, f.collectorCleanupAuthorized = organizationID, brokerID, value
	return f.collectorLifecycleErr
}
func (f *fakeStore) ConfirmCollectorCredentialCleanup(_ context.Context, organizationID, brokerID string, value discovery.CollectorCredentialCleanup, _ time.Time) error {
	f.collectorCredentialOrg, f.collectorCredentialBroker, f.collectorCredentialCleanup = organizationID, brokerID, value
	return f.collectorLifecycleErr
}
func (f *fakeStore) RenewLease(_ context.Context, organizationID, runnerID, jobID, leaseID string, attempt uint64, _ time.Time, ttl time.Duration) (execution.LeaseHeartbeat, error) {
	f.heartbeatOrganization, f.heartbeatRunner, f.heartbeatJobID, f.heartbeatLeaseID = organizationID, runnerID, jobID, leaseID
	f.heartbeatAttempt, f.heartbeatTTL = attempt, ttl
	return f.heartbeatResult, f.heartbeatErr
}
func (f *fakeStore) ReportJobFailure(_ context.Context, organizationID, runnerID string, report execution.JobFailureReport, _ time.Time, maxAttempts uint64) (execution.JobFailureDecision, error) {
	f.failureOrganization, f.failureRunner, f.failureReport, f.failureMaxAttempts = organizationID, runnerID, report, maxAttempts
	return f.failureDecision, f.failureErr
}
func (f *fakeStore) AcceptResult(_ context.Context, organizationID string, submission execution.ResultSubmission, _ time.Time, _ execution.CompatibilityPolicy) (execution.AcceptanceDecision, error) {
	f.acceptedOrg, f.acceptedSubmission = organizationID, submission
	return f.acceptDecision, f.acceptErr
}
func (f *fakeStore) AcceptHybridResult(_ context.Context, organizationID string, submission execution.HybridResultSubmission, _ time.Time, _ execution.CompatibilityPolicy) (execution.AcceptanceDecision, error) {
	f.acceptedHybridOrg, f.acceptedHybrid = organizationID, submission
	return f.acceptDecision, f.acceptErr
}
func (f *fakeStore) RecordPlatformComponentHeartbeat(_ context.Context, organizationID string, component platformhealth.Component, componentID string, observedAt time.Time) error {
	f.platformHeartbeatOrg, f.platformHeartbeatComponent, f.platformHeartbeatActor, f.platformHeartbeatAt = organizationID, component, componentID, observedAt
	f.platformHeartbeatCalls++
	return f.platformHeartbeatErr
}
func (f *fakeStore) GetPlatformComponentFreshness(_ context.Context, _ time.Time, _ time.Duration) (platformhealth.Snapshot, error) {
	return f.platformFreshness, f.platformFreshnessErr
}

type testAPI struct {
	server          *Server
	store           *fakeStore
	adminToken      string
	runnerToken     string
	brokerToken     string
	controllerToken string
	collectorToken  string
	platformToken   string
	now             time.Time
}

func newTestAPI(t *testing.T) testAPI {
	t.Helper()
	adminToken := strings.Repeat("a", 32)
	runnerToken := strings.Repeat("r", 32)
	brokerToken := strings.Repeat("b", 32)
	controllerToken := strings.Repeat("c", 32)
	collectorToken := strings.Repeat("d", 32)
	platformToken := strings.Repeat("p", 32)
	authenticator, err := NewStaticAuthenticator([]StaticCredential{
		{Token: adminToken, Principal: Principal{OrganizationID: "org-001", Subject: "user-001", Type: PrincipalUser, Roles: []string{RoleOrganizationAdmin}}},
		{Token: runnerToken, Principal: Principal{OrganizationID: "org-001", Subject: "runner-001", Type: PrincipalRunner, Roles: []string{RoleRunner}}},
		{Token: brokerToken, Principal: Principal{OrganizationID: "org-001", Subject: "broker-001", Type: PrincipalCredentialBroker, Roles: []string{RoleCredentialBroker}}},
		{Token: controllerToken, Principal: Principal{OrganizationID: "org-001", Subject: "controller-001", Type: PrincipalDiscoveryController, Roles: []string{RoleDiscoveryController}}},
		{Token: collectorToken, Principal: Principal{OrganizationID: "org-001", Subject: "collector-001", Type: PrincipalRepositoryCollector, Roles: []string{RoleRepositoryCollector}}},
		{Token: platformToken, Principal: Principal{Subject: "platform-web-001", Type: PrincipalPlatformHealthReader, Roles: []string{RolePlatformHealthReader}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.August, 10, 16, 0, 0, 0, time.UTC)
	store := &fakeStore{asset: testAsset()}
	server, err := NewServer(Config{Authenticator: authenticator, Store: store, Clock: func() time.Time { return now }, Compatibility: execution.CompatibilityPolicy{
		ResultSchemaVersions: []string{execution.ResultSchemaVersion}, ReportSchemaVersions: []string{"1.4.0"}, RunnerVersions: []string{"0.24.0"}, MaxClockSkew: 30 * time.Second,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return testAPI{server: server, store: store, adminToken: adminToken, runnerToken: runnerToken, brokerToken: brokerToken,
		controllerToken: controllerToken, collectorToken: collectorToken, platformToken: platformToken, now: now}
}

func TestControlPlaneConstructionRejectsPrematureReport17Compatibility(t *testing.T) {
	api := newTestAPI(t)
	for name, reports := range map[string][]string{
		"report 1.7": {"1.7.0"},
		"unknown":    {"9.0.0"},
		"duplicate":  {"1.5.0", "1.5.0"},
	} {
		t.Run(name, func(t *testing.T) {
			compatibility := execution.CompatibilityPolicy{
				ResultSchemaVersions: []string{execution.PolicyResultSchemaVersion},
				ReportSchemaVersions: reports,
				RunnerVersions:       []string{"0.100.0"},
				MaxClockSkew:         30 * time.Second,
			}
			if _, err := NewServer(Config{Authenticator: api.server.authenticator, Store: api.store, Compatibility: compatibility}); err == nil {
				t.Fatal("control plane constructed with unsupported receiver compatibility")
			}
		})
	}
}

func TestAuthenticationAndAuthorizationBoundaries(t *testing.T) {
	api := newTestAPI(t)
	body := `{"name":"Payments","type":"repository","platform":"GitHub","owner":{"directory_id":"user-002","name":"Alex","email":"alex@example.com"}}`
	tests := []struct {
		name   string
		token  string
		status int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"invalid", strings.Repeat("x", 32), http.StatusUnauthorized},
		{"runner cannot administer", api.runnerToken, http.StatusForbidden},
		{"admin", api.adminToken, http.StatusOK},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPut, "/v1/assets/payments", strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			response := httptest.NewRecorder()
			api.server.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if response.Header().Get("X-Request-ID") == "" || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("security/request headers missing")
			}
		})
	}
	if api.store.upsertOrganization != "org-001" || api.store.upsertActor != "user-001" || api.store.upsertAsset.ID != "payments" {
		t.Fatalf("asset was not tenant-bound: org=%q asset=%+v", api.store.upsertOrganization, api.store.upsertAsset)
	}
}

func TestDashboardAssetListIsTenantBoundAndStrict(t *testing.T) {
	api := newTestAPI(t)
	api.store.dashboardPage = dashboard.AssetPage{SchemaVersion: dashboard.AssetPageSchemaVersion, SnapshotAt: api.now,
		Items: []dashboard.AssetSummary{{ID: "payments", Name: "Payments", Type: "repository", Platform: "GitHub",
			Owner: dashboard.OwnerSummary{Name: "Alex", Team: "Security"}, UpdatedAt: api.now}}}
	response := performGET(t, api.server, "/v1/dashboard/assets?limit=25&type=repository&platform=GitHub&owner_team=Security&source_kind=NATIVE_SIGNED_SCAN&pqc_status=RED&classical_status=YELLOW&standards_status=GRAY", api.adminToken)
	if response.Code != http.StatusOK || api.store.dashboardOrg != "org-001" || api.store.dashboardQuery.Limit != 25 ||
		api.store.dashboardQuery.Filters.Platform != "github" || api.store.dashboardQuery.Filters.OwnerTeam != "security" ||
		api.store.dashboardQuery.Filters.SourceKind != "NATIVE_SIGNED_SCAN" || !strings.Contains(response.Body.String(), `"schema_version":"1.1.0"`) || strings.Contains(response.Body.String(), "email") {
		t.Fatalf("status=%d body=%s org=%q query=%+v", response.Code, response.Body.String(), api.store.dashboardOrg, api.store.dashboardQuery)
	}
	for _, path := range []string{
		"/v1/dashboard/assets?limit=0", "/v1/dashboard/assets?limit=01", "/v1/dashboard/assets?limit=101",
		"/v1/dashboard/assets?sort=name", "/v1/dashboard/assets?limit=10&limit=20", "/v1/dashboard/assets?type=database",
		"/v1/dashboard/assets?source_kind=native", "/v1/dashboard/assets?pqc_status=PASS", "/v1/dashboard/assets?platform=",
	} {
		response = performGET(t, api.server, path, api.adminToken)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"code":"invalid_query"`) {
			t.Fatalf("path=%s status=%d body=%s", path, response.Code, response.Body.String())
		}
	}
	response = performGET(t, api.server, "/v1/dashboard/assets", api.runnerToken)
	if response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
		t.Fatalf("runner dashboard status=%d body=%s", response.Code, response.Body.String())
	}
	api.store.dashboardErr = dashboard.ErrSnapshotStale
	response = performGET(t, api.server, "/v1/dashboard/assets", api.adminToken)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"code":"stale_snapshot"`) {
		t.Fatalf("stale status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOrganizationAdministrationStatusIsTenantBoundReadOnlyAndRoleRestricted(t *testing.T) {
	api := newTestAPI(t)
	status, err := administration.BuildOrganizationStatusSnapshot("org-001", api.now, administration.OrganizationStatusFacts{
		IntegrationsConfigured: true, SchedulesConfigured: true, PoliciesConfigured: true, AuditAvailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	api.store.administrationStatus = status
	response := performGET(t, api.server, "/v1/administration/status", api.adminToken)
	if response.Code != http.StatusOK || api.store.administrationOrg != "org-001" ||
		!strings.Contains(response.Body.String(), `"reason_code":"GOVERNED_CONFIGURATION_PRESENT"`) ||
		strings.Contains(response.Body.String(), "secret-canary") {
		t.Fatalf("status=%d body=%s org=%q", response.Code, response.Body.String(), api.store.administrationOrg)
	}
	if denied := performGET(t, api.server, "/v1/administration/status", api.runnerToken); denied.Code != http.StatusForbidden {
		t.Fatalf("runner status=%d", denied.Code)
	}
	if invalid := performGET(t, api.server, "/v1/administration/status?organization_id=other", api.adminToken); invalid.Code != http.StatusBadRequest {
		t.Fatalf("browser-selected tenant status=%d", invalid.Code)
	}
}

func TestPlatformFreshnessIsSeparatelyAuthenticatedTenantFreeAndRecordsOnlySuccessfulWorkloadContact(t *testing.T) {
	api := newTestAPI(t)
	snapshot, err := platformhealth.BuildSnapshot(api.now, 10*time.Minute, api.now.Add(-time.Minute), api.now.Add(-2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	api.store.platformFreshness = snapshot
	response := performGET(t, api.server, "/v1/platform/component-freshness", api.platformToken)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"worker":{"state":"FRESH"`) ||
		strings.Contains(response.Body.String(), "org-001") || strings.Contains(response.Body.String(), "runner-001") ||
		strings.Contains(response.Body.String(), "count") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	for name, token := range map[string]string{"organization admin": api.adminToken, "runner": api.runnerToken, "collector": api.collectorToken} {
		t.Run(name, func(t *testing.T) {
			if denied := performGET(t, api.server, "/v1/platform/component-freshness", token); denied.Code != http.StatusForbidden {
				t.Fatalf("status=%d body=%s", denied.Code, denied.Body.String())
			}
		})
	}
	request := httptest.NewRequest(http.MethodGet, "/v1/platform/component-freshness?tenant=org-001", nil)
	request.Header.Set("Authorization", "Bearer "+api.platformToken)
	invalid := httptest.NewRecorder()
	api.server.ServeHTTP(invalid, request)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("browser-selected tenant query accepted: %d", invalid.Code)
	}
	unknownBodyRequest := httptest.NewRequest(http.MethodGet, "/v1/platform/component-freshness", strings.NewReader("secret-canary"))
	unknownBodyRequest.ContentLength = -1
	unknownBodyRequest.Header.Set("Authorization", "Bearer "+api.platformToken)
	unknownBody := httptest.NewRecorder()
	api.server.ServeHTTP(unknownBody, unknownBodyRequest)
	if unknownBody.Code != http.StatusBadRequest || strings.Contains(unknownBody.Body.String(), "secret-canary") {
		t.Fatalf("unknown-length body accepted or leaked: status=%d body=%s", unknownBody.Code, unknownBody.Body.String())
	}

	badLease := performJSON(t, api.server, http.MethodPost, "/v1/runner/leases", api.runnerToken, map[string]any{"ttl_seconds": 1})
	if badLease.Code != http.StatusBadRequest || api.store.platformHeartbeatCalls != 0 {
		t.Fatalf("failed operation recorded freshness: status=%d calls=%d", badLease.Code, api.store.platformHeartbeatCalls)
	}
	api.store.leaseErr = postgres.ErrNoJobAvailable
	validLease := performJSON(t, api.server, http.MethodPost, "/v1/runner/leases", api.runnerToken, map[string]any{
		"runner_version": "0.24.0", "execution_mode": "managed", "signature_profile": execution.HybridSignatureProfile,
		"signers": []execution.SignatureKeyRef{{KeyID: "ml-001", Algorithm: execution.SignatureMLDSA65}, {KeyID: "ed-001", Algorithm: execution.SignatureEd25519}}, "ttl_seconds": 300,
	})
	if validLease.Code != http.StatusNoContent || api.store.platformHeartbeatCalls != 1 || api.store.platformHeartbeatOrg != "org-001" ||
		api.store.platformHeartbeatActor != "runner-001" || api.store.platformHeartbeatComponent != platformhealth.ComponentWorker {
		t.Fatalf("worker contact status=%d heartbeat=%+v", validLease.Code, api.store)
	}
	if repeated := performJSON(t, api.server, http.MethodPost, "/v1/runner/leases", api.runnerToken, map[string]any{
		"runner_version": "0.24.0", "execution_mode": "managed", "signature_profile": execution.HybridSignatureProfile,
		"signers": []execution.SignatureKeyRef{{KeyID: "ml-001", Algorithm: execution.SignatureMLDSA65}, {KeyID: "ed-001", Algorithm: execution.SignatureEd25519}}, "ttl_seconds": 300,
	}); repeated.Code != http.StatusNoContent || api.store.platformHeartbeatCalls != 1 {
		t.Fatalf("unbounded repeated heartbeat writes: status=%d calls=%d", repeated.Code, api.store.platformHeartbeatCalls)
	}
	api.store.collectorLeaseErr = discovery.ErrNoCollectorRunAvailable
	api.store.platformHeartbeatErr = errors.New("password=secret-canary")
	collector := performJSON(t, api.server, http.MethodPost, "/v1/collector/runs/lease", api.collectorToken, map[string]any{})
	if collector.Code != http.StatusNoContent || api.store.platformHeartbeatCalls != 2 ||
		api.store.platformHeartbeatComponent != platformhealth.ComponentCollector || api.store.platformHeartbeatActor != "collector-001" {
		t.Fatalf("collector contact status=%d heartbeat=%+v", collector.Code, api.store)
	}
}

func TestDashboardAssetDetailPreservesAuthoritativePostureAndProvenance(t *testing.T) {
	api := newTestAPI(t)
	api.store.dashboardDetail = dashboard.AssetDetail{SchemaVersion: dashboard.AssetDetailSchemaVersion, SnapshotAt: api.now,
		ID: "payments", Name: "Payments", Type: "repository", Platform: "GitHub", UpdatedAt: api.now,
		Owner: dashboard.OwnerDetail{Name: "Alex", Email: "alex@example.com", Team: "Security", Authority: "GOVERNED_ASSET_RECORD", DirectoryStatus: "NOT_DIRECTORY_VERIFIED"},
		EnterpriseContext: &dashboard.EnterpriseContext{Version: 1, ProvenanceKind: "import", Confidence: "verified", ObservedAt: api.now, ValidFrom: api.now,
			Fields: []dashboard.EnterpriseContextField{{ID: "business_criticality", Value: "high"}}},
		LatestEvidence: &dashboard.EvidenceSummary{SourceKind: "EXTERNAL_EVIDENCE_IMPORT", EvidenceID: "import-001",
			ObservedAt: api.now, Trust: "CUSTOMER_ATTESTED", Visibility: "PARTIAL", SourceName: "Vendor",
			PQCStatus: model.Red, ClassicalStatus: model.Yellow, StandardsStatus: model.Gray,
			Coverage: dashboard.CoverageSummary{State: "PARTIAL", FilesDiscovered: 2, FilesScanned: 1},
			Algorithms: dashboard.AlgorithmInventory{Total: 1, Items: []dashboard.AlgorithmSummary{{Algorithm: "RSA", Categories: []string{"asymmetric"}, Uses: []string{"signing"}, EvidenceBases: []string{"OBSERVED_FINDING"}, DetectionCount: 2, PQC: dashboard.AlgorithmPostureCounts{Red: 2},
				Parameters: dashboard.AlgorithmParameters{KeySizesBits: []int{2048}, EstimatedSecurityStrengthsBits: []int{112}, Curves: []string{}, CipherModes: []string{}, Paddings: []string{"PSS"}, Digests: []string{"SHA-256"}, ProtocolVersions: []string{}, KeyEstablishmentGroups: []string{}, SignatureAlgorithms: []string{}, ParameterSets: []string{}, PBKDF2Iterations: []int{}, AuthenticationTagBits: []int{}, Operations: []dashboard.AlgorithmOperation{{Operation: model.OperationSigning, Confidence: "HIGH"}}}}}}}}
	response := performGET(t, api.server, "/v1/dashboard/assets/payments", api.adminToken)
	if response.Code != http.StatusOK || api.store.dashboardDetailOrg != "org-001" || api.store.dashboardDetailAsset != "payments" ||
		!strings.Contains(response.Body.String(), `"source_kind":"EXTERNAL_EVIDENCE_IMPORT"`) ||
		!strings.Contains(response.Body.String(), `"visibility":"PARTIAL"`) ||
		!strings.Contains(response.Body.String(), `"pqc_status":"RED"`) ||
		!strings.Contains(response.Body.String(), `"algorithm":"RSA"`) ||
		!strings.Contains(response.Body.String(), `"business_criticality"`) {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	api.store.dashboardDetailErr = postgres.ErrNotFound
	response = performGET(t, api.server, "/v1/dashboard/assets/missing", api.adminToken)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), `"code":"not_found"`) {
		t.Fatalf("missing status=%d body=%s", response.Code, response.Body.String())
	}
	response = performGET(t, api.server, "/v1/dashboard/assets/payments", api.runnerToken)
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner detail status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestDashboardArtifactsAreSanitizedAndBounded(t *testing.T) {
	api := newTestAPI(t)
	api.store.dashboardArtifacts = dashboard.AssetArtifacts{SchemaVersion: dashboard.SchemaVersion, SnapshotAt: api.now, AssetID: "payments", SourceKind: "NATIVE_SIGNED_SCAN", EvidenceID: "job-001", FindingTotal: 1, Findings: []dashboard.FindingSummary{{ID: "finding-1", RuleID: "rsa", Algorithm: "RSA", Status: model.Red, Confidence: "high"}}, CBOM: []dashboard.ComponentSummary{}}
	response := performGET(t, api.server, "/v1/dashboard/assets/payments/artifacts", api.adminToken)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"finding_total":1`) || strings.Contains(response.Body.String(), `"evidence":`) || strings.Contains(response.Body.String(), "remediation") || strings.Contains(response.Body.String(), "location") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	response = performGET(t, api.server, "/v1/dashboard/assets/payments/artifacts?limit=1", api.adminToken)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("legacy artifacts accepted pagination: status=%d", response.Code)
	}
}

func TestDashboardSummaryFindingsAndCBOMUseStrictReadQueries(t *testing.T) {
	api := newTestAPI(t)
	api.store.dashboardSummary = dashboard.PortfolioSummary{SchemaVersion: dashboard.SchemaVersion, SnapshotAt: api.now, TotalAssets: 2,
		Source: dashboard.SourceCounts{Native: 1, NoEvidence: 1}, PQC: dashboard.CountByStatus{Red: 1, NoEvidence: 1}}
	api.store.dashboardFindings = dashboard.FindingPage{SchemaVersion: dashboard.SchemaVersion, AssetID: "payments", Total: 120,
		Items: []dashboard.FindingSummary{{ID: "finding-1", RuleID: "rsa", Algorithm: "RSA", Status: model.Red, Confidence: "high"}}, NextCursor: "opaque"}
	api.store.dashboardCBOM = dashboard.ComponentPage{SchemaVersion: dashboard.SchemaVersion, AssetID: "payments", Total: 1,
		Items: []dashboard.ComponentSummary{{Name: "OpenSSL", Type: "library", Algorithms: []string{"RSA"}}}}

	for _, path := range []string{"/v1/dashboard/portfolio-summary", "/v1/dashboard/assets/payments/findings?limit=25", "/v1/dashboard/assets/payments/cbom?limit=10"} {
		response := performGET(t, api.server, path, api.adminToken)
		if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "location") || strings.Contains(response.Body.String(), "remediation") {
			t.Fatalf("path=%s status=%d body=%s", path, response.Code, response.Body.String())
		}
	}
	if api.store.dashboardFindingsQuery.Limit != 25 || api.store.dashboardCBOMQuery.Limit != 10 {
		t.Fatalf("finding query=%+v cbom query=%+v", api.store.dashboardFindingsQuery, api.store.dashboardCBOMQuery)
	}
	for _, path := range []string{"/v1/dashboard/portfolio-summary?asset=x", "/v1/dashboard/assets/payments/findings?limit=101", "/v1/dashboard/assets/payments/cbom?cursor=", "/v1/dashboard/assets/payments/findings?kind=raw"} {
		response := performGET(t, api.server, path, api.adminToken)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("path=%s status=%d body=%s", path, response.Code, response.Body.String())
		}
	}
	response := performGET(t, api.server, "/v1/dashboard/portfolio-summary", api.runnerToken)
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner summary status=%d", response.Code)
	}
}

func TestDashboardHistoryComparisonRejectsAmbiguousQueries(t *testing.T) {
	api := newTestAPI(t)
	api.store.dashboardHistory = dashboard.AssetHistory{SchemaVersion: dashboard.SchemaVersion, AssetID: "payments", Entries: []dashboard.EvidenceHistoryEntry{}}
	response := performGET(t, api.server, "/v1/dashboard/assets/payments/history", api.adminToken)
	if response.Code != http.StatusOK || api.store.dashboardHistoryQuery.Limit != dashboard.DefaultLimit {
		t.Fatalf("history status=%d", response.Code)
	}
	response = performGET(t, api.server, "/v1/dashboard/assets/payments/history?limit=100", api.adminToken)
	if response.Code != http.StatusOK || api.store.dashboardHistoryQuery.Limit != 100 {
		t.Fatalf("history page status=%d query=%+v", response.Code, api.store.dashboardHistoryQuery)
	}
	for _, path := range []string{"/v1/dashboard/assets/payments/history/compare", "/v1/dashboard/assets/payments/history/compare?baseline_kind=NATIVE_SIGNED_SCAN&baseline_id=a&current_kind=NATIVE_SIGNED_SCAN", "/v1/dashboard/assets/payments/history/compare?baseline_kind=bad&baseline_id=a&current_kind=NATIVE_SIGNED_SCAN&current_id=b"} {
		response = performGET(t, api.server, path, api.adminToken)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("path=%s status=%d body=%s", path, response.Code, response.Body.String())
		}
	}
}

func TestDashboardRelationshipsAndAuditRemainBounded(t *testing.T) {
	api := newTestAPI(t)
	api.store.dashboardRelationships = dashboard.RelationshipPage{SchemaVersion: dashboard.SchemaVersion, AssetID: "payments", Items: []dashboard.RelationshipSummary{{ID: "rel-1", Direction: "OUTBOUND", TypeID: "calls", Label: "calls", RelatedAssetID: "identity"}}}
	api.store.dashboardAudit = dashboard.AuditPage{SchemaVersion: dashboard.SchemaVersion, Items: []dashboard.AuditSummary{{Sequence: 1, Action: "asset.upserted", ObjectType: "asset", ObjectID: "payments"}}}
	for _, path := range []string{"/v1/dashboard/assets/payments/relationships", "/v1/dashboard/audit"} {
		r := performGET(t, api.server, path, api.adminToken)
		if r.Code != http.StatusOK || strings.Contains(r.Body.String(), "details") || strings.Contains(r.Body.String(), "actor_id") {
			t.Fatalf("path=%s status=%d body=%s", path, r.Code, r.Body.String())
		}
	}
	r := performGET(t, api.server, "/v1/dashboard/audit?details=true", api.adminToken)
	if r.Code != http.StatusBadRequest {
		t.Fatalf("audit query status=%d", r.Code)
	}
}

func TestAssetRelationshipCatalogIsVisibleAndAuthenticated(t *testing.T) {
	api := newTestAPI(t)
	response := performGET(t, api.server, "/v1/asset-relationship-types", api.adminToken)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var catalog assetgraph.TypeCatalog
	if err := json.Unmarshal(response.Body.Bytes(), &catalog); err != nil {
		t.Fatal(err)
	}
	if catalog.SchemaVersion != assetgraph.SchemaVersion || len(catalog.Types) != 30 {
		t.Fatalf("unexpected relationship catalog: %+v", catalog)
	}
	if !strings.Contains(response.Body.String(), `"id":"consumes-api-from"`) || !strings.Contains(response.Body.String(), `"inverse_label"`) {
		t.Fatalf("catalog omitted readable relationship semantics: %s", response.Body.String())
	}
	response = performGET(t, api.server, "/v1/asset-relationship-types", api.runnerToken)
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner read administrative catalog: status=%d", response.Code)
	}
}

func TestAssetAttributesAndRelationshipsAreStrictTenantBoundRecords(t *testing.T) {
	api := newTestAPI(t)
	set := apiAttributeSet(api.now)
	response := performJSON(t, api.server, http.MethodPost, "/v1/assets/payments/attribute-sets", api.adminToken, set)
	if response.Code != http.StatusCreated {
		t.Fatalf("attribute status=%d body=%s", response.Code, response.Body.String())
	}
	if api.store.attributeOrg != "org-001" || api.store.attributeActor != "user-001" || api.store.registeredAttribute.AssetID != "payments" {
		t.Fatalf("attribute set was not tenant and actor bound: %+v", api.store)
	}
	response = performGET(t, api.server, "/v1/assets/payments/attribute-sets/1", api.adminToken)
	if response.Code != http.StatusOK || api.store.getAttributeOrg != "org-001" || api.store.getAttributeAsset != "payments" || api.store.getAttributeVersion != 1 {
		t.Fatalf("attribute read was not exact and tenant bound: status=%d store=%+v", response.Code, api.store)
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/assets/identity/attribute-sets", api.adminToken, set)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("attribute path/body mismatch accepted: status=%d", response.Code)
	}

	relationship := apiRelationship(api.now)
	response = performJSON(t, api.server, http.MethodPost, "/v1/asset-relationships", api.adminToken, relationship)
	if response.Code != http.StatusCreated {
		t.Fatalf("relationship status=%d body=%s", response.Code, response.Body.String())
	}
	if api.store.relationshipOrg != "org-001" || api.store.relationshipActor != "user-001" || api.store.registeredRelation.ID != relationship.ID {
		t.Fatalf("relationship was not tenant and actor bound: %+v", api.store)
	}
	response = performGET(t, api.server, "/v1/asset-relationships/payments-calls-identity/versions/1", api.adminToken)
	if response.Code != http.StatusOK || api.store.getRelationshipOrg != "org-001" || api.store.getRelationshipID != relationship.ID || api.store.getRelationVersion != 1 {
		t.Fatalf("relationship read was not exact and tenant bound: status=%d store=%+v", response.Code, api.store)
	}

	raw, err := json.Marshal(relationship)
	if err != nil {
		t.Fatal(err)
	}
	var invalid map[string]any
	if err := json.Unmarshal(raw, &invalid); err != nil {
		t.Fatal(err)
	}
	invalid["type_id"] = "invented-at-runtime"
	response = performJSON(t, api.server, http.MethodPost, "/v1/asset-relationships", api.adminToken, invalid)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown relationship type accepted: status=%d body=%s", response.Code, response.Body.String())
	}
	invalid["type_id"] = "calls"
	invalid["script"] = "traverse(all_assets)"
	response = performJSON(t, api.server, http.MethodPost, "/v1/asset-relationships", api.adminToken, invalid)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown executable field accepted: status=%d body=%s", response.Code, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/asset-relationships", api.runnerToken, relationship)
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner registered relationship: status=%d", response.Code)
	}
}

func TestPolicyProfileRegistrationAndReadAreTenantBoundAndNotActivated(t *testing.T) {
	api := newTestAPI(t)
	profile := apiPolicyProfile(api.now)
	response := performJSON(t, api.server, http.MethodPost, "/v1/policy-profiles", api.adminToken, profile)
	if response.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if api.store.profileOrganization != "org-001" || api.store.profileActor != "user-001" || api.store.registeredProfile.ID != profile.ID {
		t.Fatalf("policy profile was not tenant and actor bound: %+v", api.store)
	}
	if !strings.Contains(response.Body.String(), `"state":"REGISTERED"`) || strings.Contains(response.Body.String(), `"state":"ACTIVE"`) {
		t.Fatalf("registration incorrectly implied activation: %s", response.Body.String())
	}

	response = performGET(t, api.server, "/v1/policy-profiles/"+profile.ID+"/versions/"+profile.Version, api.adminToken)
	if response.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", response.Code, response.Body.String())
	}
	if api.store.getProfileOrg != "org-001" || api.store.getProfileID != profile.ID || api.store.getProfileVersion != profile.Version {
		t.Fatalf("policy profile read was not tenant bound: %+v", api.store)
	}

	response = performJSON(t, api.server, http.MethodPost, "/v1/policy-profiles", api.runnerToken, profile)
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner registered policy profile: status=%d", response.Code)
	}

	var raw map[string]any
	body, _ := json.Marshal(profile)
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	raw["script"] = "execute(target)"
	response = performJSON(t, api.server, http.MethodPost, "/v1/policy-profiles", api.adminToken, raw)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("executable field was accepted: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestEvidenceImportIsAuthenticatedSourceLabelledAndFailClosed(t *testing.T) {
	api := newTestAPI(t)
	payload := json.RawMessage(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Example Vendor"}},"results":[{"ruleId":"rsa","properties":{"key_bits":1024}}]}]}`)
	digest, err := contentdigest.Compute(payload, contentdigest.DefaultAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	envelope := evidence.Envelope{SchemaVersion: evidence.SchemaVersion, ImportID: "import-001", AssetID: "payments", Format: evidence.FormatSARIF,
		Source:      evidence.Source{Name: "Example Vendor", Version: "4.2.0", IntegrationID: "vendor-connector-001"},
		Target:      evidence.Target{Kind: "repository", Identifier: "example/payments", Revision: "abc123"},
		CollectedAt: api.now, PayloadDigest: digest, Payload: payload}
	response := performJSON(t, api.server, http.MethodPost, "/v1/evidence-imports", api.adminToken, envelope)
	if response.Code != http.StatusCreated {
		t.Fatalf("register evidence status=%d body=%s", response.Code, response.Body.String())
	}
	if api.store.evidenceOrg != "org-001" || api.store.evidenceActor != "user-001" || api.store.registeredEvidence.AssetID != "payments" {
		t.Fatalf("evidence tenant or actor binding failed: %+v", api.store.registeredEvidence)
	}
	batch := api.store.registeredEvidence
	if batch.AcquisitionType != evidence.AcquisitionExternalImport || batch.Trust != evidence.TrustCustomerAttested || batch.Visibility != evidence.VisibilityPartial || batch.ReadinessStatus != model.Red {
		t.Fatalf("evidence provenance or deterministic posture is wrong: %+v", batch)
	}

	response = performGET(t, api.server, "/v1/evidence-imports/import-001", api.adminToken)
	if response.Code != http.StatusOK || api.store.getEvidenceOrg != "org-001" || api.store.getEvidenceID != "import-001" {
		t.Fatalf("get evidence failed: status=%d body=%s", response.Code, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/evidence-imports", api.runnerToken, envelope)
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner registered external evidence: status=%d", response.Code)
	}

	future := envelope
	future.ImportID = "import-future"
	future.CollectedAt = api.now.Add(6 * time.Minute)
	response = performJSON(t, api.server, http.MethodPost, "/v1/evidence-imports", api.adminToken, future)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("future evidence accepted: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestGovernedDiscoveryDispatchAPIDerivesTenantAndActor(t *testing.T) {
	api := newTestAPI(t)
	config := dispatch.Config{SchemaVersion: dispatch.ConfigSchemaVersion, AssetID: "payments", Version: 1, Enabled: true,
		Repository: dispatch.RepositoryAuthority{IntegrationID: "github-001", RepositoryID: "example/payments", Ref: "refs/heads/main"},
		Policy:     dispatch.PolicySelection{ProfileID: "org-001.crypto-baseline", ProfileVersion: "2026.1"},
		Ruleset:    execution.RulesetRef{Name: "default", Version: "1.0.0", Digest: testDigest},
		Evidence:   execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}, ExecutionMode: execution.ExecutionManaged,
		EngineVersion: "0.24.0", ReportSchemaVersion: "1.4.0", DeadlineSeconds: 900}
	response := performJSON(t, api.server, http.MethodPost, "/v1/assets/payments/discovery-dispatch-configs", api.adminToken, config)
	if response.Code != http.StatusCreated || api.store.dispatchConfigOrg != "org-001" || api.store.dispatchConfigActor != "user-001" || api.store.dispatchConfig != config {
		t.Fatalf("config status=%d store=%+v body=%s", response.Code, api.store.dispatchConfig, response.Body.String())
	}
	wrongPath := config
	wrongPath.AssetID = "identity"
	response = performJSON(t, api.server, http.MethodPost, "/v1/assets/payments/discovery-dispatch-configs", api.adminToken, wrongPath)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("path substitution status=%d body=%s", response.Code, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/assets/payments/discovery-dispatch-configs", api.runnerToken, config)
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner config status=%d body=%s", response.Code, response.Body.String())
	}

	api.store.dispatchOutcome = dispatch.Outcome{SchemaVersion: dispatch.OutcomeSchemaVersion, OrganizationID: "org-001",
		ObservationDigest: "sha3-384:" + strings.Repeat("a", 96), AssetID: "payments", State: dispatch.OutcomeJobCreated,
		JobID: "discovery-001", DispatchKey: "sha3-384:" + strings.Repeat("b", 96), ConfigVersion: 1,
		ConfigDigest: "sha3-384:" + strings.Repeat("c", 96), CreatedAt: api.now}
	response = performJSON(t, api.server, http.MethodPost, "/v1/discovery/dispatch", api.adminToken, map[string]any{})
	if response.Code != http.StatusOK || api.store.dispatchOrg != "org-001" || !api.store.dispatchAt.Equal(api.now) {
		t.Fatalf("dispatch status=%d org=%q at=%s body=%s", response.Code, api.store.dispatchOrg, api.store.dispatchAt, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/discovery/dispatch", api.runnerToken, map[string]any{})
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner dispatch status=%d body=%s", response.Code, response.Body.String())
	}
	api.store.dispatchErr = postgres.ErrNoScanIntentAvailable
	response = performJSON(t, api.server, http.MethodPost, "/v1/discovery/dispatch", api.adminToken, map[string]any{})
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "no_pending_intent") {
		t.Fatalf("empty dispatch status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestDiscoveryLifecycleAPIDerivesTenantActorAndServerTime(t *testing.T) {
	api := newTestAPI(t)
	config := discovery.LifecycleConfig{SchemaVersion: discovery.LifecycleConfigSchemaVersion, AssetID: "payments", Version: 1,
		SourceKind: "repository-webhook", IntegrationID: "github-001", ScopeID: "payments-main",
		CadenceSeconds: 3600, StaleAfterSeconds: 7200, MissingAfterSeconds: 21600}
	response := performJSON(t, api.server, http.MethodPost, "/v1/assets/payments/discovery-lifecycle-configs", api.adminToken, config)
	if response.Code != http.StatusCreated || api.store.lifecycleConfigOrg != "org-001" ||
		api.store.lifecycleConfigActor != "user-001" || api.store.lifecycleConfig != config {
		t.Fatalf("lifecycle config status=%d store=%+v body=%s", response.Code, api.store.lifecycleConfig, response.Body.String())
	}
	wrongPath := config
	wrongPath.AssetID = "identity"
	response = performJSON(t, api.server, http.MethodPost, "/v1/assets/payments/discovery-lifecycle-configs", api.adminToken, wrongPath)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("lifecycle path substitution status=%d body=%s", response.Code, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/assets/payments/discovery-lifecycle-configs", api.runnerToken, config)
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner lifecycle config status=%d body=%s", response.Code, response.Body.String())
	}

	api.store.lifecycleRecord = discovery.LifecycleEventRecord{Event: discovery.LifecycleEvent{SchemaVersion: discovery.LifecycleEventSchemaVersion,
		OrganizationID: "org-001", AssetID: "payments", ConfigVersion: 1, State: discovery.VisibilityStale,
		Reason: discovery.ReasonFreshnessExpired, BasisAt: api.now.Add(-3 * time.Hour), EffectiveAt: api.now.Add(-time.Hour)},
		Digest: "sha3-384:" + strings.Repeat("a", 96), RecordedAt: api.now, RecordedBy: discovery.LifecycleSystemActorID}
	response = performJSON(t, api.server, http.MethodPost, "/v1/discovery/lifecycle/reconcile", api.adminToken, map[string]any{})
	if response.Code != http.StatusOK || api.store.lifecycleOrg != "org-001" || !api.store.lifecycleAt.Equal(api.now) {
		t.Fatalf("lifecycle reconcile status=%d org=%q at=%s body=%s", response.Code, api.store.lifecycleOrg, api.store.lifecycleAt, response.Body.String())
	}
	api.store.lifecycleErr = postgres.ErrNoLifecycleTransitionAvailable
	response = performJSON(t, api.server, http.MethodPost, "/v1/discovery/lifecycle/reconcile", api.adminToken, map[string]any{})
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "no_lifecycle_transition") {
		t.Fatalf("no transition status=%d body=%s", response.Code, response.Body.String())
	}

	retirement := discovery.RetirementRequest{SchemaVersion: discovery.RetirementSchemaVersion, RequestID: "retire-001",
		AssetID: "payments", ReasonCode: discovery.RetirementDecommissioned, EffectiveAt: api.now}
	api.store.retirementRecord = discovery.LifecycleEventRecord{Event: discovery.LifecycleEvent{SchemaVersion: discovery.LifecycleEventSchemaVersion,
		OrganizationID: "org-001", AssetID: "payments", ConfigVersion: 1, State: discovery.VisibilityRetired,
		Reason: discovery.ReasonAdministratorRetired, BasisAt: api.now, EffectiveAt: api.now,
		RequestID: retirement.RequestID, RetirementCode: retirement.ReasonCode},
		Digest: "sha3-384:" + strings.Repeat("b", 96), RecordedAt: api.now, RecordedBy: "user-001"}
	response = performJSON(t, api.server, http.MethodPost, "/v1/assets/payments/discovery-retirements", api.adminToken, retirement)
	if response.Code != http.StatusCreated || api.store.retirementOrg != "org-001" || api.store.retirementActor != "user-001" ||
		api.store.retirementRequest != retirement || !api.store.retirementAt.Equal(api.now) {
		t.Fatalf("retirement status=%d request=%+v body=%s", response.Code, api.store.retirementRequest, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/assets/payments/discovery-retirements", api.runnerToken, retirement)
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner retirement status=%d body=%s", response.Code, response.Body.String())
	}
	retirement.AssetID = "identity"
	response = performJSON(t, api.server, http.MethodPost, "/v1/assets/payments/discovery-retirements", api.adminToken, retirement)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("retirement path substitution status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestDiscoveryControllerRouteHasNarrowWorkloadAuthority(t *testing.T) {
	api := newTestAPI(t)
	api.store.lifecycleRecord = discovery.LifecycleEventRecord{Event: discovery.LifecycleEvent{SchemaVersion: discovery.LifecycleEventSchemaVersion,
		OrganizationID: "org-001", AssetID: "payments", ConfigVersion: 1, State: discovery.VisibilityStale,
		Reason: discovery.ReasonFreshnessExpired, BasisAt: api.now.Add(-3 * time.Hour), EffectiveAt: api.now.Add(-time.Hour)},
		Digest: "sha3-384:" + strings.Repeat("a", 96), RecordedAt: api.now, RecordedBy: discovery.LifecycleSystemActorID}
	response := performJSON(t, api.server, http.MethodPost, "/v1/controller/discovery/lifecycle/reconcile", api.controllerToken, map[string]any{})
	if response.Code != http.StatusOK || api.store.lifecycleOrg != "org-001" || !api.store.lifecycleAt.Equal(api.now) {
		t.Fatalf("controller status=%d org=%q body=%s", response.Code, api.store.lifecycleOrg, response.Body.String())
	}
	for _, token := range []string{api.adminToken, api.runnerToken, api.brokerToken} {
		response = performJSON(t, api.server, http.MethodPost, "/v1/controller/discovery/lifecycle/reconcile", token, map[string]any{})
		if response.Code != http.StatusForbidden {
			t.Fatalf("role confusion status=%d body=%s", response.Code, response.Body.String())
		}
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/assets/payments/discovery-retirements", api.controllerToken,
		discovery.RetirementRequest{SchemaVersion: discovery.RetirementSchemaVersion, RequestID: "retire-001", AssetID: "payments", ReasonCode: discovery.RetirementDecommissioned, EffectiveAt: api.now})
	if response.Code != http.StatusForbidden {
		t.Fatalf("controller retirement status=%d body=%s", response.Code, response.Body.String())
	}
	api.store.lifecycleErr = postgres.ErrNoLifecycleTransitionAvailable
	response = performJSON(t, api.server, http.MethodPost, "/v1/controller/discovery/lifecycle/reconcile", api.controllerToken, map[string]any{})
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("empty status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRepositoryCollectorRoutesUseNarrowAuthenticatedAuthority(t *testing.T) {
	api := newTestAPI(t)
	authority := discovery.CollectorAuthority{SchemaVersion: discovery.CollectorAuthoritySchemaVersion,
		OrganizationID: "org-001", CollectorID: "collector-001", IntegrationID: "github-001", ScopeID: "payments-main",
		RunID: "run-0123456789abcdef0123456789abcdef", AssetID: "payments", RepositoryID: "example/payments",
		Ref: "refs/heads/main", AuthorizedAt: api.now, ExpiresAt: api.now.Add(5 * time.Minute)}
	api.store.collectorAuthority = authority
	response := performJSON(t, api.server, http.MethodPost, "/v1/collector/runs/lease", api.collectorToken, map[string]any{})
	if response.Code != http.StatusOK || api.store.collectorLeaseOrg != "org-001" || api.store.collectorLeaseActor != "collector-001" ||
		!strings.Contains(response.Body.String(), authority.RunID) {
		t.Fatalf("collector lease status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	for _, token := range []string{api.adminToken, api.runnerToken, api.brokerToken, api.controllerToken} {
		response = performJSON(t, api.server, http.MethodPost, "/v1/collector/runs/lease", token, map[string]any{})
		if response.Code != http.StatusForbidden {
			t.Fatalf("collector role confusion status=%d", response.Code)
		}
	}
	api.store.collectorLeaseErr = discovery.ErrNoCollectorRunAvailable
	response = performJSON(t, api.server, http.MethodPost, "/v1/collector/runs/lease", api.collectorToken, map[string]any{})
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("empty collector queue status=%d body=%s", response.Code, response.Body.String())
	}
	coverage := discovery.CollectorCoverage{ScopeID: authority.ScopeID, State: discovery.CoverageComplete, ExpectedTargets: 1, ObservedTargets: 1}
	response = performJSON(t, api.server, http.MethodPost, "/v1/collector/runs/"+authority.RunID+"/outcomes", api.collectorToken,
		map[string]any{"schema_version": discovery.CollectorRunOutcomeSchemaVersion, "coverage": coverage})
	if response.Code != http.StatusNoContent || api.store.collectorOutcomeOrg != "org-001" ||
		api.store.collectorOutcomeActor != "collector-001" || api.store.collectorOutcome.RunID != authority.RunID ||
		!api.store.collectorOutcome.CompletedAt.Equal(api.now) {
		t.Fatalf("collector outcome status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	observation := discovery.Observation{SchemaVersion: discovery.ObservationSchemaVersion, ObservationID: authority.RunID,
		OrganizationID: authority.OrganizationID, AssetID: authority.AssetID,
		Source: discovery.ObservationSource{Kind: discovery.SourceRepositoryCollector, IntegrationID: authority.IntegrationID, DeliveryID: authority.RunID},
		Target: discovery.RepositoryTarget{Kind: "repository", RepositoryID: authority.RepositoryID, Ref: authority.Ref,
			CommitSHA: "0123456789abcdef0123456789abcdef01234567"}, ObservedAt: api.now}
	api.store.collectorAcceptance = discovery.DurableAcceptance{Acceptance: discovery.Acceptance{Record: discovery.Record{Observation: observation}}}
	response = performJSON(t, api.server, http.MethodPost, "/v1/collector/runs/"+authority.RunID+"/observations", api.collectorToken, observation)
	if response.Code != http.StatusOK || api.store.collectorObservationOrg != "org-001" ||
		api.store.collectorObservationActor != "collector-001" || api.store.collectorObservationRun != authority.RunID {
		t.Fatalf("collector observation status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	observation.OrganizationID = "org-evil"
	response = performJSON(t, api.server, http.MethodPost, "/v1/collector/runs/"+authority.RunID+"/observations", api.collectorToken, observation)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("collector observation tenant substitution status=%d body=%s", response.Code, response.Body.String())
	}
	api.store.collectorOutcomeErr = postgres.ErrNotFound
	response = performJSON(t, api.server, http.MethodPost, "/v1/collector/runs/other/outcomes", api.collectorToken,
		map[string]any{"schema_version": discovery.CollectorRunOutcomeSchemaVersion, "coverage": coverage})
	if response.Code != http.StatusNotFound {
		t.Fatalf("invalid run substitution status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestCollectorOperationsRequireAdministratorAndRemainClosed(t *testing.T) {
	api := newTestAPI(t)
	runID := "run-0123456789abcdef0123456789abcdef"
	api.store.collectorTelemetry = discovery.CollectorTelemetry{SchemaVersion: discovery.CollectorOperationsSchemaVersion,
		WindowStart: api.now.Add(-discovery.CollectorTelemetryWindow), WindowEnd: api.now,
		AuthorizedRuns: 3, CompletedRuns: 1, FailedRuns: 1, ExpiredRuns: 1, RecoveryRequests: 1,
		FailureCodeCounts: map[string]int64{"PROVIDER_UNAVAILABLE": 1}}
	response := performGET(t, api.server, "/v1/discovery/collector-telemetry", api.adminToken)
	if response.Code != http.StatusOK || api.store.collectorTelemetryOrg != "org-001" ||
		strings.Contains(response.Body.String(), "asset") || strings.Contains(response.Body.String(), "repository") {
		t.Fatalf("telemetry status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	for _, token := range []string{api.runnerToken, api.brokerToken, api.collectorToken, api.controllerToken} {
		if got := performGET(t, api.server, "/v1/discovery/collector-telemetry", token); got.Code != http.StatusForbidden {
			t.Fatalf("telemetry role confusion status=%d", got.Code)
		}
	}
	completedAt := api.now.Add(-time.Minute)
	api.store.collectorInspection = discovery.CollectorRunInspection{SchemaVersion: discovery.CollectorOperationsSchemaVersion,
		RunID: runID, State: discovery.CollectorRunFailed, AuthorizedAt: api.now.Add(-2 * time.Minute),
		ExpiresAt: api.now.Add(3 * time.Minute), CompletedAt: &completedAt, FailureCode: "PROVIDER_UNAVAILABLE", RetryEligible: true}
	response = performGET(t, api.server, "/v1/discovery/collector-runs/"+runID, api.adminToken)
	if response.Code != http.StatusOK || api.store.collectorInspectionRun != runID ||
		strings.Contains(response.Body.String(), "example/") || strings.Contains(response.Body.String(), "token") {
		t.Fatalf("inspection status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	recovery := discovery.CollectorRecoveryRequest{SchemaVersion: discovery.CollectorOperationsSchemaVersion,
		RequestID: "recovery-001", ReasonCode: discovery.CollectorRecoveryTransient}
	api.store.collectorRecoveryRecord = discovery.CollectorRecoveryRecord{SchemaVersion: discovery.CollectorOperationsSchemaVersion,
		RequestID: recovery.RequestID, SourceRunID: runID, ReplacementRunID: "run-abcdef0123456789abcdef0123456789",
		ReasonCode: recovery.ReasonCode, State: "DISPATCHED", RequestedAt: api.now}
	response = performJSON(t, api.server, http.MethodPost, "/v1/discovery/collector-runs/"+runID+"/recoveries", api.adminToken, recovery)
	if response.Code != http.StatusCreated || api.store.collectorRecoveryOrg != "org-001" ||
		api.store.collectorRecoveryActor != "user-001" || api.store.collectorRecoveryRun != runID {
		t.Fatalf("recovery status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	recovery.ReasonCode = "provider said token=secret"
	response = performJSON(t, api.server, http.MethodPost, "/v1/discovery/collector-runs/"+runID+"/recoveries", api.adminToken, recovery)
	if response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), "provider said") {
		t.Fatalf("open recovery reason status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestWebhookSecretGovernanceRequiresAdministratorAndBindsPath(t *testing.T) {
	api := newTestAPI(t)
	activation := discovery.WebhookSecretActivationRequest{SchemaVersion: discovery.WebhookSecretGovernanceSchemaVersion,
		RequestID: "activate-001", IntegrationID: "github-main", ExpectedCurrentVersion: 1, Reference: "vaultkvv2://github-main/v8",
		SecretVersion: "v8", ValidUntil: api.now.Add(30 * 24 * time.Hour), PreviousOverlapSeconds: 3600}
	active := discovery.WebhookSecretReference{Reference: activation.Reference, Version: activation.SecretVersion,
		NotBefore: api.now, NotAfter: activation.ValidUntil}
	activeEvent := discovery.WebhookSecretGovernanceEvent{SchemaVersion: discovery.WebhookSecretGovernanceSchemaVersion,
		OrganizationID: "org-001", IntegrationID: activation.IntegrationID, GovernanceVersion: 2,
		RequestID: activation.RequestID, State: discovery.WebhookSecretActive, Active: &active, EffectiveAt: api.now}
	activeDigest, err := discovery.DigestWebhookSecretGovernanceEvent(activeEvent)
	if err != nil {
		t.Fatal(err)
	}
	api.store.webhookActivationRecord = discovery.WebhookSecretGovernanceRecord{Event: activeEvent,
		Digest: activeDigest, RecordedAt: api.now, RecordedBy: "user-001"}
	path := "/v1/discovery/integrations/github-main/webhook-secret-activations"
	response := performJSON(t, api.server, http.MethodPost, path, api.adminToken, activation)
	if response.Code != http.StatusCreated || api.store.webhookActivationOrg != "org-001" ||
		api.store.webhookActivationActor != "user-001" || api.store.webhookActivationRequest != activation ||
		strings.Contains(response.Body.String(), "secret_base64") {
		t.Fatalf("activation status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	for _, token := range []string{api.runnerToken, api.brokerToken, api.collectorToken, api.controllerToken} {
		if got := performJSON(t, api.server, http.MethodPost, path, token, activation); got.Code != http.StatusForbidden {
			t.Fatalf("activation role confusion status=%d", got.Code)
		}
	}
	activation.IntegrationID = "github-other"
	response = performJSON(t, api.server, http.MethodPost, path, api.adminToken, activation)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("activation path substitution status=%d body=%s", response.Code, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, path, api.adminToken, map[string]any{
		"schema_version": discovery.WebhookSecretGovernanceSchemaVersion, "request_id": "activate-canary",
		"integration_id": "github-main", "expected_current_version": 1, "reference": "vaultkvv2://github-main/v9",
		"secret_version": "v9", "valid_until": api.now.Add(30 * 24 * time.Hour), "previous_overlap_seconds": 3600,
		"secret_base64": "SECRET-CANARY",
	})
	if response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), "SECRET-CANARY") ||
		strings.Contains(response.Body.String(), "secret_base64") {
		t.Fatalf("secret-bearing activation status=%d body=%s", response.Code, response.Body.String())
	}

	revocation := discovery.WebhookSecretRevocationRequest{SchemaVersion: discovery.WebhookSecretGovernanceSchemaVersion,
		RequestID: "revoke-001", IntegrationID: "github-main", ExpectedCurrentVersion: 2, ReasonCode: discovery.WebhookSecretCompromised}
	revokedEvent := discovery.WebhookSecretGovernanceEvent{SchemaVersion: discovery.WebhookSecretGovernanceSchemaVersion,
		OrganizationID: "org-001", IntegrationID: revocation.IntegrationID, GovernanceVersion: 3,
		RequestID: revocation.RequestID, State: discovery.WebhookSecretRevoked,
		RevocationReason: revocation.ReasonCode, EffectiveAt: api.now}
	revokedDigest, err := discovery.DigestWebhookSecretGovernanceEvent(revokedEvent)
	if err != nil {
		t.Fatal(err)
	}
	api.store.webhookRevocationRecord = discovery.WebhookSecretGovernanceRecord{Event: revokedEvent,
		Digest: revokedDigest, RecordedAt: api.now, RecordedBy: "user-001"}
	response = performJSON(t, api.server, http.MethodPost,
		"/v1/discovery/integrations/github-main/webhook-secret-revocations", api.adminToken, revocation)
	if response.Code != http.StatusCreated || api.store.webhookRevocationOrg != "org-001" ||
		api.store.webhookRevocationRequest != revocation {
		t.Fatalf("revocation status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}

	activeNotAfter := api.now.Add(30 * 24 * time.Hour)
	api.store.webhookStatus = discovery.WebhookSecretGovernanceStatus{SchemaVersion: discovery.WebhookSecretGovernanceSchemaVersion,
		IntegrationID: "github-main", State: discovery.WebhookSecretActive, GovernanceVersion: 2,
		ActiveSecretVersion: "v8", ActiveNotAfter: &activeNotAfter, RuntimeAvailable: true, LastChangedAt: api.now,
		WindowStart: api.now.Add(-discovery.WebhookSecretTelemetryWindow), WindowEnd: api.now, ActivationEvents: 2}
	response = performGET(t, api.server, "/v1/discovery/integrations/github-main/webhook-secret-governance", api.adminToken)
	if response.Code != http.StatusOK || api.store.webhookStatusOrg != "org-001" ||
		api.store.webhookStatusIntegration != "github-main" || strings.Contains(response.Body.String(), "vaultkvv2://") {
		t.Fatalf("status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	if got := performGET(t, api.server, "/v1/discovery/integrations/github-main/webhook-secret-governance",
		api.collectorToken); got.Code != http.StatusForbidden {
		t.Fatalf("status role confusion=%d", got.Code)
	}
}

func TestCredentialBrokerCollectorAuthorizationIsExactAndTenantBound(t *testing.T) {
	api := newTestAPI(t)
	authority := discovery.CollectorAuthority{SchemaVersion: discovery.CollectorAuthoritySchemaVersion,
		OrganizationID: "org-001", CollectorID: "collector-001", IntegrationID: "github-001", ScopeID: "payments-main",
		RunID: "run-0123456789abcdef0123456789abcdef", AssetID: "payments", RepositoryID: "example/payments",
		Ref: "refs/heads/main", AuthorizedAt: api.now, ExpiresAt: api.now.Add(5 * time.Minute)}
	request := discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority}
	credentialID := "credential-" + strings.Repeat("b", 96)
	api.store.collectorCredentialGrant = discovery.CollectorCredentialAuthorizationGrant{
		SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion, CredentialID: credentialID,
		AuthorizedUntil: authority.ExpiresAt, QuarantineUntil: api.now.Add(65 * time.Minute)}
	response := performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/collector-authorizations", api.brokerToken, request)
	if response.Code != http.StatusOK || api.store.collectorCredentialOrg != "org-001" ||
		api.store.collectorCredentialBroker != "broker-001" || api.store.collectorCredentialRequest != request {
		t.Fatalf("collector credential status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	fingerprint, err := providerauth.CredentialFingerprint("ghs_collector-controlplane-canary")
	if err != nil {
		t.Fatal(err)
	}
	issuance := discovery.CollectorCredentialIssuance{SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion,
		CredentialID: credentialID, CollectorID: authority.CollectorID, TokenFingerprint: fingerprint,
		ProviderExpiresAt: api.now.Add(time.Hour)}
	response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/collector-issuances", api.brokerToken, issuance)
	if response.Code != http.StatusNoContent || api.store.collectorCredentialIssuance != issuance {
		t.Fatalf("collector issuance status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	cleanup := discovery.CollectorCredentialCleanup{SchemaVersion: discovery.CollectorCredentialLifecycleSchemaVersion,
		CredentialID: credentialID, CollectorID: authority.CollectorID, TokenFingerprint: fingerprint}
	response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/collector-cleanup-authorizations", api.brokerToken, cleanup)
	if response.Code != http.StatusNoContent || api.store.collectorCleanupAuthorized != cleanup {
		t.Fatalf("collector cleanup authorization status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/collector-cleanups", api.brokerToken, cleanup)
	if response.Code != http.StatusNoContent || api.store.collectorCredentialCleanup != cleanup {
		t.Fatalf("collector cleanup status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	for _, token := range []string{api.adminToken, api.runnerToken, api.collectorToken, api.controllerToken} {
		response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/collector-authorizations", token, request)
		if response.Code != http.StatusForbidden {
			t.Fatalf("collector credential role confusion status=%d", response.Code)
		}
	}
	request.Authority.OrganizationID = "org-evil"
	response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/collector-authorizations", api.brokerToken, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("collector credential tenant substitution status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestCreateJobUsesAuthenticatedTenantActorAndGovernedAsset(t *testing.T) {
	api := newTestAPI(t)
	requestBody := map[string]any{
		"asset_id": "payments", "deadline": api.now.Add(15 * time.Minute), "execution_mode": "managed",
		"target":   map[string]any{"kind": "repository", "repository": map[string]any{"integration_id": "github-001", "repository_id": "example/payments", "ref": "refs/heads/main", "commit_sha": "0123456789abcdef0123456789abcdef01234567"}},
		"ruleset":  map[string]any{"name": "default", "version": "1.0.0", "digest": testDigest},
		"policy":   map[string]any{"name": "readiness", "version": "1.0.0", "digest": testDigest},
		"evidence": map[string]any{"mode": "metadata-only", "max_snippet_bytes": 0},
	}
	response := performJSON(t, api.server, http.MethodPost, "/v1/scan-jobs", api.adminToken, requestBody)
	if response.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	job := api.store.createdJob
	if api.store.getAssetOrg != "org-001" || job.OrganizationID != "org-001" || job.RequestedBy != "user-001" || job.Asset != testAsset() || !strings.HasPrefix(job.JobID, "job-") || !job.RequestedAt.Equal(api.now) {
		t.Fatalf("job authority fields were not server-authored: %+v", job)
	}

	requestBody["organization_id"] = "org-evil"
	response = performJSON(t, api.server, http.MethodPost, "/v1/scan-jobs", api.adminToken, requestBody)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("untrusted organization_id accepted: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminCreateJobRejectsAmbiguousSourceContextIntentBeforeStore(t *testing.T) {
	api := newTestAPI(t)
	valid, err := json.Marshal(map[string]any{
		"asset_id": "payments", "deadline": api.now.Add(15 * time.Minute), "execution_mode": "managed",
		"target": map[string]any{"kind": "repository", "repository": map[string]any{
			"integration_id": "github-001", "repository_id": "example/payments", "ref": "refs/heads/main",
			"commit_sha": "0123456789abcdef0123456789abcdef01234567"}},
		"ruleset":  map[string]any{"name": "default", "version": "1.0.0", "digest": testDigest},
		"policy":   map[string]any{"name": "readiness", "version": "1.0.0", "digest": testDigest},
		"evidence": map[string]any{"mode": "metadata-only", "max_snippet_bytes": 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	duplicateRoot := bytes.Replace(valid, []byte(`"asset_id":"payments"`),
		[]byte(`"asset_id":"payments","asset_id":"payments"`), 1)
	duplicateNested := bytes.Replace(valid, []byte(`"commit_sha":"0123456789abcdef0123456789abcdef01234567"`),
		[]byte(`"commit_sha":"0123456789abcdef0123456789abcdef01234567","commit_sha":"0123456789abcdef0123456789abcdef01234567"`), 1)
	if bytes.Equal(duplicateRoot, valid) || bytes.Equal(duplicateNested, valid) {
		t.Fatal("job fixture did not contain the selected keys")
	}
	for name, raw := range map[string][]byte{
		"duplicate root":   duplicateRoot,
		"duplicate nested": duplicateNested,
		"over byte budget": append(append([]byte(nil), valid...), bytes.Repeat([]byte(" "), 32<<10)...),
		"invalid UTF-8":    []byte{'{', '"', 0xff, '"', ':', '1', '}'},
		"capability field": bytes.Replace(valid, []byte(`"asset_id":"payments"`),
			[]byte(`"asset_id":"payments","source_context_capability":null`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/v1/scan-jobs", bytes.NewReader(raw))
			request.Header.Set("Authorization", "Bearer "+api.adminToken)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			api.server.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || api.store.getAssetOrg != "" || api.store.createdJob.JobID != "" {
				t.Fatalf("unsafe job body reached governed store: status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestRunnerLeaseIdentityComesFromAuthentication(t *testing.T) {
	api := newTestAPI(t)
	signers := execution.HybridSignatureKeyRefs("ml-key-001", "key-001")
	api.store.leaseResult = postgres.LeasedJob{Job: execution.ScanJob{JobID: "job-001"}, AcquisitionGrant: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY", Lease: execution.ResultLease{
		ID: "lease-001", Attempt: 1, JobID: "job-001", OrganizationID: "org-001", RunnerID: "runner-001",
		SignatureProfile: execution.HybridSignatureProfile, Signers: signers,
		AcquiredAt: api.now, ExpiresAt: api.now.Add(5 * time.Minute), Active: true,
	}}
	response := performJSON(t, api.server, http.MethodPost, "/v1/runner/leases", api.runnerToken,
		map[string]any{"runner_version": "0.24.0", "execution_mode": "managed", "signature_profile": execution.HybridSignatureProfile, "signers": signers, "ttl_seconds": 300})
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if api.store.leaseOrg != "org-001" || api.store.leaseRunner != "runner-001" || api.store.leaseVersion != "0.24.0" || api.store.leaseMode != execution.ExecutionManaged || api.store.leaseProfile != execution.HybridSignatureProfile || len(api.store.leaseSigners) != 2 || api.store.leaseTTL != 5*time.Minute {
		t.Fatalf("lease not bound to authenticated runner: %+v", api.store)
	}
	if strings.Contains(response.Body.String(), `"Job"`) || !strings.Contains(response.Body.String(), `"organization_id":"org-001"`) || !strings.Contains(response.Body.String(), `"signature_profile":"ML-DSA-65+Ed25519-v1"`) || !strings.Contains(response.Body.String(), `"acquisition_grant":"MDEy`) {
		t.Fatalf("unstable lease response schema: %s", response.Body.String())
	}
	api.store.leaseErr = postgres.ErrNoJobAvailable
	response = performJSON(t, api.server, http.MethodPost, "/v1/runner/leases", api.runnerToken,
		map[string]any{"runner_version": "0.24.0", "execution_mode": "managed", "signature_profile": execution.HybridSignatureProfile, "signers": signers, "ttl_seconds": 300})
	if response.Code != http.StatusNoContent {
		t.Fatalf("empty queue status=%d", response.Code)
	}
}

func TestSourceContextLeaseRequestIsClosedBeforeStore(t *testing.T) {
	api := newTestAPI(t)
	signers := execution.HybridSignatureKeyRefs("ml-key-001", "key-001")
	for _, value := range []any{"1.0.0", "", nil} {
		response := performJSON(t, api.server, http.MethodPost, "/v1/runner/leases", api.runnerToken,
			map[string]any{"runner_version": "0.24.0", "execution_mode": "managed",
				"signature_profile": execution.HybridSignatureProfile, "signers": signers,
				"ttl_seconds": 300, "source_context_schema_version": value})
		if response.Code != http.StatusBadRequest || api.store.leaseOrg != "" {
			t.Fatalf("source-context capability reached lease store: status=%d body=%s", response.Code, response.Body.String())
		}
	}
}

func TestRunnerLeaseRequestRejectsAmbiguousJSONBeforeStore(t *testing.T) {
	api := newTestAPI(t)
	signers := execution.HybridSignatureKeyRefs("ml-key-001", "key-001")
	body, err := json.Marshal(map[string]any{"runner_version": "0.24.0",
		"execution_mode": "managed", "signature_profile": execution.HybridSignatureProfile,
		"signers": signers, "ttl_seconds": 300})
	if err != nil {
		t.Fatal(err)
	}
	duplicate := bytes.Replace(body, []byte(`"runner_version":"0.24.0"`),
		[]byte(`"runner_version":"0.24.0","runner_version":"0.24.0"`), 1)
	if bytes.Equal(duplicate, body) {
		t.Fatal("lease fixture did not contain runner version")
	}
	for name, raw := range map[string][]byte{
		"duplicate key":    duplicate,
		"over byte budget": append(append([]byte(nil), body...), bytes.Repeat([]byte(" "), 16<<10)...),
		"invalid UTF-8":    []byte{'{', '"', 0xff, '"', ':', '1', '}'},
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/v1/runner/leases", bytes.NewReader(raw))
			request.Header.Set("Authorization", "Bearer "+api.runnerToken)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			api.server.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || api.store.leaseOrg != "" {
				t.Fatalf("ambiguous lease JSON reached store: status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestLeaseViewDoesNotAdvertiseDormantCapability(t *testing.T) {
	legacy, err := json.Marshal(leaseView{ID: "lease-001"})
	if err != nil || strings.Contains(string(legacy), "source_context_capability") {
		t.Fatal("ordinary lease advertised dormant report-1.7 capability")
	}
	capability := &execution.SourceContextCapability{ReportSchemaVersion: "1.7.0",
		SourceContextSchemaVersion: "1.0.0", ResultSchemaVersion: execution.PolicyResultSchemaVersion}
	future, err := json.Marshal(leaseView{ID: "lease-001", SourceContextCapability: capability})
	if err != nil || !strings.Contains(string(future), `"source_context_capability":{"report_schema_version":"1.7.0"`) {
		t.Fatal("explicit future lease capability did not use the closed wire shape")
	}
}

func TestCredentialBrokerAuthorizationIsTenantAndLeaseBound(t *testing.T) {
	api := newTestAPI(t)
	api.store.credentialAuthorization = providerauth.RepositoryCredentialAuthorization{
		SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID:  "credential-" + strings.Repeat("a", 96), AuthorizedUntil: api.now.Add(5 * time.Minute),
		QuarantineUntil: api.now.Add(65 * time.Minute),
	}
	scope := providerauth.RepositoryCredentialRequest{SchemaVersion: providerauth.RepositoryCredentialRequestSchemaVersion,
		Provider: providerauth.ProviderGitHub, IntegrationID: "github-001", RepositoryID: "acme/payments",
		Permission: providerauth.PermissionReadRepositoryContents,
		Authority: providerauth.RepositoryAuthority{OrganizationID: "org-001", RunnerID: "runner-001", JobID: "job-001",
			LeaseID: "lease-001", LeaseAttempt: 1, CommitSHA: "0123456789abcdef0123456789abcdef01234567",
			AcquisitionGrant: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}}
	response := performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/repository-authorizations", api.brokerToken, scope)
	if response.Code != http.StatusOK || api.store.credentialOrganization != "org-001" || api.store.credentialBroker != "broker-001" || api.store.credentialRequest != scope || !strings.Contains(response.Body.String(), "authorized_until") {
		t.Fatalf("authorization status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	fingerprint, err := providerauth.CredentialFingerprint("ghs_controlplane-lifecycle-canary")
	if err != nil {
		t.Fatal(err)
	}
	issuance := providerauth.RepositoryCredentialIssuance{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: api.store.credentialAuthorization.CredentialID, TokenFingerprint: fingerprint,
		ProviderExpiresAt: api.now.Add(time.Hour)}
	response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/repository-issuances", api.brokerToken, issuance)
	if response.Code != http.StatusNoContent || api.store.credentialIssuance != issuance {
		t.Fatalf("issuance status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	cleanup := providerauth.RepositoryCredentialCleanup{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: issuance.CredentialID, TokenFingerprint: fingerprint}
	response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/repository-cleanup-authorizations", api.brokerToken, cleanup)
	if response.Code != http.StatusNoContent || api.store.credentialCleanupAuthorized != cleanup {
		t.Fatalf("cleanup authorization status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/repository-cleanups", api.brokerToken, cleanup)
	if response.Code != http.StatusNoContent || api.store.credentialCleanup != cleanup {
		t.Fatalf("cleanup status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	nonIssuance := providerauth.RepositoryCredentialNonIssuance{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: issuance.CredentialID}
	response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/repository-non-issuances", api.brokerToken, nonIssuance)
	if response.Code != http.StatusNoContent || api.store.credentialNonIssuance != nonIssuance {
		t.Fatalf("non-issuance status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	for _, token := range []string{api.runnerToken, api.adminToken} {
		response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/repository-authorizations", token, scope)
		if response.Code != http.StatusForbidden {
			t.Fatalf("non-broker principal status=%d", response.Code)
		}
		response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/repository-cleanups", token, cleanup)
		if response.Code != http.StatusForbidden {
			t.Fatalf("non-broker cleanup principal status=%d", response.Code)
		}
	}
	wrongOrganization := scope
	wrongOrganization.Authority.OrganizationID = "org-002"
	response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/repository-authorizations", api.brokerToken, wrongOrganization)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("cross-tenant authority status=%d body=%s", response.Code, response.Body.String())
	}
	api.store.credentialErr = postgres.ErrCredentialNotAuthorized
	response = performJSON(t, api.server, http.MethodPost, "/v1/credential-broker/repository-authorizations", api.brokerToken, scope)
	if response.Code != http.StatusForbidden || strings.Contains(response.Body.String(), scope.Authority.AcquisitionGrant) {
		t.Fatalf("denial status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestJobCancellationHeartbeatAndFailureAuthorityBoundaries(t *testing.T) {
	api := newTestAPI(t)
	api.store.cancelResult = postgres.JobLifecycle{JobID: "job-001", State: execution.JobRunning}
	response := performJSON(t, api.server, http.MethodPost, "/v1/scan-jobs/job-001/cancel", api.adminToken, map[string]any{})
	if response.Code != http.StatusOK || api.store.cancelOrganization != "org-001" || api.store.cancelActor != "user-001" || api.store.cancelJobID != "job-001" {
		t.Fatalf("cancellation authority failed: status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/scan-jobs/job-001/cancel", api.runnerToken, map[string]any{})
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner requested administrative cancellation: status=%d", response.Code)
	}

	api.store.heartbeatResult = execution.LeaseHeartbeat{JobID: "job-001", LeaseID: "lease-001", LeaseAttempt: 2,
		ExpiresAt: api.now.Add(5 * time.Minute), Active: true, JobState: execution.JobRunning}
	response = performJSON(t, api.server, http.MethodPost, "/v1/runner/leases/lease-001/heartbeat", api.runnerToken,
		map[string]any{"job_id": "job-001", "lease_attempt": 2, "ttl_seconds": 300})
	if response.Code != http.StatusOK || api.store.heartbeatOrganization != "org-001" || api.store.heartbeatRunner != "runner-001" || api.store.heartbeatLeaseID != "lease-001" || api.store.heartbeatAttempt != 2 {
		t.Fatalf("heartbeat authority failed: status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/runner/leases/lease-001/heartbeat", api.adminToken,
		map[string]any{"job_id": "job-001", "lease_attempt": 2, "ttl_seconds": 300})
	if response.Code != http.StatusForbidden {
		t.Fatalf("administrator impersonated runner heartbeat: status=%d", response.Code)
	}

	report := execution.JobFailureReport{ReportID: strings.Repeat("f", 32), JobID: "job-001", LeaseID: "lease-001",
		LeaseAttempt: 2, Stage: execution.FailureStageScan, Code: execution.FailureScan, Retryable: true}
	api.store.failureDecision = execution.JobFailureDecision{ReportID: report.ReportID, JobID: report.JobID,
		Disposition: execution.FailureRetryQueued, JobState: execution.JobQueued, Attempt: 2, RecordedAt: api.now}
	response = performJSON(t, api.server, http.MethodPost, "/v1/runner/failures", api.runnerToken, report)
	if response.Code != http.StatusOK || api.store.failureOrganization != "org-001" || api.store.failureRunner != "runner-001" || api.store.failureMaxAttempts != 3 || api.store.failureReport != report {
		t.Fatalf("failure report authority failed: status=%d store=%+v body=%s", response.Code, api.store, response.Body.String())
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/runner/failures", api.runnerToken,
		map[string]any{"report_id": report.ReportID, "job_id": report.JobID, "lease_id": report.LeaseID,
			"lease_attempt": 2, "stage": report.Stage, "code": report.Code, "retryable": true, "raw_error": "PRIVATE KEY"})
	if response.Code != http.StatusBadRequest {
		t.Fatalf("failure report accepted arbitrary raw error: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRunnerKeyRegistrationIsPublicOnlyAndBoundToAdminActor(t *testing.T) {
	api := newTestAPI(t)
	publicKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x21}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	response := performJSON(t, api.server, http.MethodPost, "/v1/runners/runner-001/keys", api.adminToken, map[string]any{
		"key_id": "key-001", "algorithm": execution.SignatureEd25519,
		"public_key_base64": base64.StdEncoding.EncodeToString(publicKey),
		"valid_from":        api.now.Add(-time.Hour), "valid_until": api.now.Add(time.Hour),
	})
	if response.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if api.store.registeredActor != "user-001" || api.store.registeredKey.OrganizationID != "org-001" || api.store.registeredKey.RunnerID != "runner-001" || !bytes.Equal(api.store.registeredKey.PublicKey, publicKey) {
		t.Fatalf("runner key registration was not authority-bound: actor=%q key=%+v", api.store.registeredActor, api.store.registeredKey)
	}
	if strings.Contains(response.Body.String(), "public_key") || strings.Contains(response.Body.String(), "private") {
		t.Fatalf("key material appeared in response: %s", response.Body.String())
	}

	mlPublic, mlPrivate := deterministicAPIKeyPair()
	response = performJSON(t, api.server, http.MethodPost, "/v1/runners/runner-001/keys", api.adminToken, map[string]any{
		"key_id": "ml-key-001", "algorithm": execution.SignatureMLDSA65,
		"public_key_base64": base64.StdEncoding.EncodeToString(mlPublic.Bytes()),
		"valid_from":        api.now.Add(-time.Hour), "valid_until": api.now.Add(time.Hour),
	})
	if response.Code != http.StatusCreated || api.store.registeredKey.Algorithm != execution.SignatureMLDSA65 || !bytes.Equal(api.store.registeredKey.PublicKey, mlPublic.Bytes()) {
		t.Fatalf("ML-DSA-65 registration failed: status=%d body=%s key=%+v", response.Code, response.Body.String(), api.store.registeredKey)
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/runners/runner-001/keys", api.adminToken, map[string]any{
		"key_id": "forbidden-private-key", "algorithm": execution.SignatureMLDSA65,
		"public_key_base64": base64.StdEncoding.EncodeToString(mlPrivate.Bytes()),
		"valid_from":        api.now.Add(-time.Hour), "valid_until": api.now.Add(time.Hour),
	})
	if response.Code != http.StatusBadRequest || api.store.registerCalls != 2 || strings.Contains(response.Body.String(), base64.StdEncoding.EncodeToString(mlPrivate.Bytes())) {
		t.Fatalf("private key encoding was not rejected safely before storage: status=%d calls=%d body=%s", response.Code, api.store.registerCalls, response.Body.String())
	}
}

func TestRunnerKeyRevocationIsIdempotentStoreOperationBoundToAdminActor(t *testing.T) {
	api := newTestAPI(t)
	response := performJSON(t, api.server, http.MethodPost, "/v1/runners/runner-001/keys/ml-key-001/revoke", api.adminToken, map[string]any{})
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if api.store.revokedOrganization != "org-001" || api.store.revokedActor != "user-001" || api.store.revokedRunner != "runner-001" || api.store.revokedKey != "ml-key-001" || !api.store.revokedAt.Equal(api.now) {
		t.Fatalf("revocation was not authority-bound: %+v", api.store)
	}
	response = performJSON(t, api.server, http.MethodPost, "/v1/runners/runner-001/keys/ml-key-001/revoke", api.runnerToken, map[string]any{})
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner principal revoked a key: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRunnerKeyRegistrationConflictIsStable(t *testing.T) {
	api := newTestAPI(t)
	api.store.registerErr = postgres.ErrConflict
	publicKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	response := performJSON(t, api.server, http.MethodPost, "/v1/runners/runner-001/keys", api.adminToken, map[string]any{
		"key_id": "key-001", "algorithm": execution.SignatureEd25519,
		"public_key_base64": base64.StdEncoding.EncodeToString(publicKey),
		"valid_from":        api.now.Add(-time.Hour), "valid_until": api.now.Add(time.Hour),
	})
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"code":"conflict"`) {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func deterministicAPIKeyPair() (*mldsa65.PublicKey, *mldsa65.PrivateKey) {
	var seed [mldsa65.SeedSize]byte
	for index := range seed {
		seed[index] = byte(index + 11)
	}
	return mldsa65.NewKeyFromSeed(&seed)
}

func TestResultRejectsCrossTenantAndRunnerBeforeStore(t *testing.T) {
	api := newTestAPI(t)
	submission := testSubmission(t, "org-evil", "runner-001", api.now)
	response := performRawJSON(t, api.server, "/v1/runner/results", api.runnerToken, submission)
	if response.Code != http.StatusForbidden || api.store.acceptedOrg != "" {
		t.Fatalf("cross-tenant result reached store: status=%d org=%q body=%s", response.Code, api.store.acceptedOrg, response.Body.String())
	}
	submission = testSubmission(t, "org-001", "runner-evil", api.now)
	response = performRawJSON(t, api.server, "/v1/runner/results", api.runnerToken, submission)
	if response.Code != http.StatusForbidden || api.store.acceptedOrg != "" {
		t.Fatalf("cross-runner result reached store: status=%d org=%q body=%s", response.Code, api.store.acceptedOrg, response.Body.String())
	}
}

func TestHybridResultRouteRejectsAuthorityMismatchAndReturnsSignerReceipt(t *testing.T) {
	api := newTestAPI(t)
	submission := testHybridSubmission(t, "org-evil", "runner-001", api.now)
	response := performRawJSON(t, api.server, "/v1/runner/results/hybrid", api.runnerToken, submission)
	if response.Code != http.StatusForbidden || api.store.acceptedHybridOrg != "" {
		t.Fatalf("cross-tenant hybrid result reached store: status=%d org=%q body=%s", response.Code, api.store.acceptedHybridOrg, response.Body.String())
	}
	submission = testHybridSubmission(t, "org-001", "runner-evil", api.now)
	response = performRawJSON(t, api.server, "/v1/runner/results/hybrid", api.runnerToken, submission)
	if response.Code != http.StatusForbidden || api.store.acceptedHybridOrg != "" {
		t.Fatalf("cross-runner hybrid result reached store: status=%d org=%q body=%s", response.Code, api.store.acceptedHybridOrg, response.Body.String())
	}

	submission = testHybridSubmission(t, "org-001", "runner-001", api.now)
	signers := execution.HybridSignatureKeyRefs("ml-key-001", "key-001")
	api.store.acceptDecision = execution.AcceptanceDecision{Status: execution.AcceptanceNew, Receipt: execution.ResultReceipt{
		JobID: "job-001", OrganizationID: "org-001", RunnerID: "runner-001", LeaseID: "lease-001", LeaseAttempt: 1,
		IdempotencyKey: strings.Repeat("i", 32), SubmissionDigest: testDigest, EnvelopeDigest: testDigest,
		Outcome: execution.OutcomeCompleted, SignatureProfile: execution.HybridSignatureProfile, Signers: signers, AcceptedAt: api.now,
	}}
	response = performRawJSON(t, api.server, "/v1/runner/results/hybrid", api.runnerToken, submission)
	if response.Code != http.StatusOK || api.store.acceptedHybridOrg != "org-001" || !strings.Contains(response.Body.String(), `"signers":[{"key_id":"ml-key-001","algorithm":"ML-DSA-65"},{"key_id":"key-001","algorithm":"Ed25519"}]`) || strings.Contains(response.Body.String(), `"key_id":""`) {
		t.Fatalf("hybrid receipt response is incomplete: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestHybridResultRouteRejectsAmbiguousJSONBeforeStore(t *testing.T) {
	api := newTestAPI(t)
	submission := testHybridSubmission(t, "org-001", "runner-001", api.now)
	body, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string][]byte{
		"duplicate lease":         bytes.Replace(body, []byte(`"lease_id":"lease-001",`), []byte(`"lease_id":"lease-001","lease_id":"lease-001",`), 1),
		"nested duplicate tenant": bytes.Replace(body, []byte(`"organization_id":"org-001",`), []byte(`"organization_id":"org-001","organization_id":"org-001",`), 1),
		"unknown canary":          bytes.Replace(body, []byte(`"lease_id":`), []byte(`"unexpected":"PRIVATE KEY CANARY","lease_id":`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(body, changed) {
				t.Fatal("adversarial mutation missed the signed fixture")
			}
			request := httptest.NewRequest(http.MethodPost, "/v1/runner/results/hybrid", bytes.NewReader(changed))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+api.runnerToken)
			response := httptest.NewRecorder()
			api.server.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || api.store.acceptedHybridOrg != "" || strings.Contains(response.Body.String(), "PRIVATE KEY CANARY") {
				t.Fatalf("ambiguous or secret-bearing result reached store or response: status=%d org=%q body=%s", response.Code, api.store.acceptedHybridOrg, response.Body.String())
			}
		})
	}
}

func TestJSONBoundary(t *testing.T) {
	api := newTestAPI(t)
	request := httptest.NewRequest(http.MethodPost, "/v1/runner/leases", strings.NewReader(`{}`))
	request.Header.Set("Authorization", "Bearer "+api.runnerToken)
	response := httptest.NewRecorder()
	api.server.ServeHTTP(response, request)
	if response.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("missing JSON content type status=%d", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/v1/runner/leases", bytes.NewReader(bytes.Repeat([]byte("x"), int(defaultMaxBodyBytes+1))))
	request.Header.Set("Authorization", "Bearer "+api.runnerToken)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	api.server.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize status=%d", response.Code)
	}
}

func performJSON(t *testing.T, server http.Handler, method, path, token string, value any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	return response
}

func performRawJSON(t *testing.T, server http.Handler, path, token string, value any) *httptest.ResponseRecorder {
	return performJSON(t, server, http.MethodPost, path, token, value)
}

func performGET(t *testing.T, server http.Handler, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	return response
}

func apiPolicyProfile(now time.Time) policyprofile.Profile {
	expires := now.AddDate(1, 0, 0)
	return policyprofile.Profile{
		SchemaVersion: policyprofile.SchemaVersion,
		ID:            "org-001.crypto-baseline",
		Version:       "2026.1",
		Name:          "Organization cryptographic baseline",
		Description:   "Adds organization requirements without changing scanner evidence.",
		Issuer:        policyprofile.Issuer{ID: "org-001", Name: "Example Organization", Type: policyprofile.AuthorityOrganization},
		Mode:          policyprofile.ModeEnforced,
		Jurisdictions: []string{"US"},
		EffectiveAt:   now.Add(time.Hour),
		ExpiresAt:     &expires,
		Source:        policyprofile.Source{Title: "Cryptographic Standard", URI: "urn:example:crypto:2026", PublishedAt: now.Add(-time.Hour)},
		Compatibility: policyprofile.Compatibility{EngineVersions: []string{"0.24.0"}, JobSchemaVersions: []string{"1.0.0"}, ReportSchemaVersions: []string{"1.4.0"}},
		Rules: []policyprofile.Rule{{
			ID: "rsa-minimum", Title: "RSA minimum strength", Reference: "ORG-CRYPTO-4.2",
			Selector:    policyprofile.Selector{CryptoRules: []string{"rsa"}, Operations: []model.CryptoOperation{model.OperationSigning}},
			Requirement: policyprofile.Requirement{Kind: policyprofile.RequirementMinimumKeyBits, Minimum: 3072}, Violation: model.ComplianceDisallowed,
		}},
	}
}

func apiAttributeSet(now time.Time) assetgraph.AttributeSet {
	return assetgraph.AttributeSet{
		SchemaVersion: assetgraph.SchemaVersion,
		AssetID:       "payments",
		Version:       1,
		Attributes: map[string]any{
			"organization.business_criticality": "high",
			"organization.data_classification":  "restricted",
		},
		Provenance: assetgraph.Provenance{Kind: "manual", SourceID: "user-001", ObservedAt: now, Confidence: "verified"},
		ValidFrom:  now,
	}
}

func apiRelationship(now time.Time) assetgraph.Relationship {
	return assetgraph.Relationship{
		SchemaVersion: assetgraph.SchemaVersion,
		ID:            "payments-calls-identity",
		Version:       1,
		SourceAssetID: "payments",
		TargetAssetID: "identity",
		TypeID:        "calls",
		Attributes:    map[string]any{"organization.protocol": "HTTPS"},
		Provenance:    assetgraph.Provenance{Kind: "manual", SourceID: "user-001", ObservedAt: now, Confidence: "verified"},
		ValidFrom:     now,
	}
}

func testAsset() execution.AssetContext {
	return execution.AssetContext{ID: "payments", Name: "Payments", Type: "repository", Platform: "GitHub",
		Owner: execution.OwnerSnapshot{DirectoryID: "user-002", Name: "Alex", Email: "alex@example.com", Team: "Payments"}}
}

func testSubmission(t *testing.T, organizationID, runnerID string, now time.Time) execution.ResultSubmission {
	t.Helper()
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	report := model.Report{SchemaVersion: "1.4.0", ToolVersion: "0.24.0", GeneratedAt: now,
		Target: "example/payments@0123456789abcdef0123456789abcdef01234567",
		Asset: model.Asset{ID: "payments", Name: "Payments", Type: "repository", Platform: "GitHub", LastScanned: now,
			Owner: &model.Owner{Name: "Alex", Email: "alex@example.com", Team: "Payments"}},
		Status: model.Gray, Summary: map[model.Status]int{model.Gray: 0}, Findings: []model.Finding{}, CBOM: []model.Component{}, Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1}}
	envelope := execution.ScanResultEnvelope{SchemaVersion: execution.ResultSchemaVersion, JobID: "job-001", OrganizationID: organizationID,
		AssetID: "payments", Outcome: execution.OutcomeCompleted, Runner: execution.RunnerIdentity{ID: runnerID, Version: "0.24.0", Mode: execution.ExecutionManaged},
		StartedAt: now.Add(-time.Minute), CompletedAt: now, Target: execution.TargetIdentity{Kind: "repository", RepositoryID: "example/payments", CommitSHA: "0123456789abcdef0123456789abcdef01234567"},
		Ruleset: execution.RulesetRef{Name: "default", Version: "1.0.0", Digest: testDigest}, Policy: execution.PolicyRef{Name: "readiness", Version: "1.0.0", Digest: testDigest},
		Evidence: execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}, Report: report}
	submission, err := execution.SignResultSubmission(privateKey, "lease-001", 1, strings.Repeat("i", 32), "key-001", now, envelope)
	if err != nil {
		t.Fatal(err)
	}
	return submission
}

func testHybridSubmission(t *testing.T, organizationID, runnerID string, now time.Time) execution.HybridResultSubmission {
	t.Helper()
	legacy := testSubmission(t, organizationID, runnerID, now)
	mlPublic, mlPrivate := deterministicAPIKeyPair()
	_ = mlPublic
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	submission, err := execution.SignHybridResultSubmission(mlPrivate, edPrivate, legacy.LeaseID, legacy.LeaseAttempt,
		legacy.IdempotencyKey, "ml-key-001", "key-001", legacy.SignedAt, legacy.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	return submission
}
