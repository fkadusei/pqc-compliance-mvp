package controlplane

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/administration"
	"github.com/example/pqcscan/internal/assetgraph"
	"github.com/example/pqcscan/internal/dashboard"
	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/dispatch"
	"github.com/example/pqcscan/internal/evidence"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/jsonbound"
	"github.com/example/pqcscan/internal/platformhealth"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/providerauth"
	"github.com/example/pqcscan/internal/storage/postgres"
)

const defaultMaxBodyBytes int64 = 2 << 20

type Store interface {
	UpsertAsset(context.Context, string, string, execution.AssetContext) error
	GetAsset(context.Context, string, string) (execution.AssetContext, error)
	ListDashboardAssets(context.Context, string, dashboard.AssetQuery, time.Time) (dashboard.AssetPage, error)
	GetDashboardPortfolioSummary(context.Context, string, time.Time) (dashboard.PortfolioSummary, error)
	GetDashboardAssetDetail(context.Context, string, string, time.Time) (dashboard.AssetDetail, error)
	GetDashboardAssetArtifacts(context.Context, string, string, time.Time) (dashboard.AssetArtifacts, error)
	ListDashboardAssetFindings(context.Context, string, string, dashboard.PageQuery, time.Time) (dashboard.FindingPage, error)
	ListDashboardAssetCBOM(context.Context, string, string, dashboard.PageQuery, time.Time) (dashboard.ComponentPage, error)
	ListDashboardAssetHistory(context.Context, string, string, dashboard.PageQuery, time.Time) (dashboard.AssetHistory, error)
	CompareDashboardEvidence(context.Context, string, string, dashboard.EvidenceRef, dashboard.EvidenceRef, time.Time) (dashboard.EvidenceComparison, error)
	ListDashboardAssetRelationships(context.Context, string, string, dashboard.PageQuery, time.Time) (dashboard.RelationshipPage, error)
	ListDashboardAudit(context.Context, string, dashboard.PageQuery, time.Time) (dashboard.AuditPage, error)
	GetOrganizationAdministrationStatus(context.Context, string, time.Time) (administration.StatusSnapshot, error)
	RegisterAssetAttributeSet(context.Context, string, string, assetgraph.AttributeSet) (assetgraph.AttributeSetRecord, error)
	GetAssetAttributeSet(context.Context, string, string, int64) (assetgraph.AttributeSetRecord, error)
	RegisterAssetRelationship(context.Context, string, string, assetgraph.Relationship) (assetgraph.RelationshipRecord, error)
	GetAssetRelationship(context.Context, string, string, int64) (assetgraph.RelationshipRecord, error)
	RegisterPolicyProfile(context.Context, string, string, policyprofile.Profile) (policyprofile.Record, error)
	GetPolicyProfile(context.Context, string, string, string) (policyprofile.Record, error)
	RegisterEvidenceImport(context.Context, string, string, evidence.Batch) (evidence.Record, error)
	GetEvidenceImport(context.Context, string, string) (evidence.Record, error)
	RegisterDiscoveryDispatchConfig(context.Context, string, string, dispatch.Config) (dispatch.ConfigRecord, error)
	DispatchNextScanIntent(context.Context, string, time.Time) (dispatch.Outcome, error)
	RegisterDiscoveryLifecycleConfig(context.Context, string, string, discovery.LifecycleConfig) (discovery.LifecycleConfigRecord, error)
	ReconcileNextDiscoveryLifecycle(context.Context, string, time.Time) (discovery.LifecycleEventRecord, error)
	RetireDiscoveryAsset(context.Context, string, string, discovery.RetirementRequest, time.Time) (discovery.LifecycleEventRecord, error)
	LeaseNextCollectorRun(context.Context, string, string, time.Time) (discovery.CollectorAuthority, error)
	CompleteCollectorRun(context.Context, string, string, discovery.CollectorRunOutcome, time.Time) error
	AcceptCollectorObservation(context.Context, string, string, string, discovery.Observation, time.Time) (discovery.DurableAcceptance, error)
	GetCollectorTelemetry(context.Context, string, time.Time) (discovery.CollectorTelemetry, error)
	GetCollectorRunInspection(context.Context, string, string, time.Time) (discovery.CollectorRunInspection, error)
	RequestCollectorRunRecovery(context.Context, string, string, string, discovery.CollectorRecoveryRequest, time.Time) (discovery.CollectorRecoveryRecord, error)
	RegisterWebhookSecretActivation(context.Context, string, string, discovery.WebhookSecretActivationRequest, time.Time) (discovery.WebhookSecretGovernanceRecord, error)
	RevokeWebhookSecret(context.Context, string, string, discovery.WebhookSecretRevocationRequest, time.Time) (discovery.WebhookSecretGovernanceRecord, error)
	GetWebhookSecretGovernanceStatus(context.Context, string, string, time.Time) (discovery.WebhookSecretGovernanceStatus, error)
	CreateJob(context.Context, execution.ScanJob) error
	RequestJobCancellation(context.Context, string, string, string, time.Time) (postgres.JobLifecycle, error)
	RegisterRunnerKey(context.Context, string, execution.RunnerVerificationKey) error
	RevokeRunnerKey(context.Context, string, string, string, string, time.Time) (time.Time, error)
	LeaseNextJob(context.Context, string, string, string, execution.ExecutionMode, string, []execution.SignatureKeyRef, time.Time, time.Duration, execution.CompatibilityPolicy) (postgres.LeasedJob, error)
	AuthorizeRepositoryCredential(context.Context, string, string, providerauth.RepositoryCredentialRequest, time.Time) (providerauth.RepositoryCredentialAuthorization, error)
	RecordRepositoryCredentialIssued(context.Context, string, string, providerauth.RepositoryCredentialIssuance, time.Time) error
	RecordRepositoryCredentialNotIssued(context.Context, string, string, providerauth.RepositoryCredentialNonIssuance, time.Time) error
	AuthorizeRepositoryCredentialCleanup(context.Context, string, string, providerauth.RepositoryCredentialCleanup, time.Time) error
	ConfirmRepositoryCredentialCleanup(context.Context, string, string, providerauth.RepositoryCredentialCleanup, time.Time) error
	AuthorizeCollectorCredential(context.Context, string, string, discovery.CollectorCredentialAuthorization, time.Time) (discovery.CollectorCredentialAuthorizationGrant, error)
	RecordCollectorCredentialIssued(context.Context, string, string, discovery.CollectorCredentialIssuance, time.Time) error
	RecordCollectorCredentialNotIssued(context.Context, string, string, discovery.CollectorCredentialNonIssuance, time.Time) error
	AuthorizeCollectorCredentialCleanup(context.Context, string, string, discovery.CollectorCredentialCleanup, time.Time) error
	ConfirmCollectorCredentialCleanup(context.Context, string, string, discovery.CollectorCredentialCleanup, time.Time) error
	RenewLease(context.Context, string, string, string, string, uint64, time.Time, time.Duration) (execution.LeaseHeartbeat, error)
	ReportJobFailure(context.Context, string, string, execution.JobFailureReport, time.Time, uint64) (execution.JobFailureDecision, error)
	AcceptResult(context.Context, string, execution.ResultSubmission, time.Time, execution.CompatibilityPolicy) (execution.AcceptanceDecision, error)
	AcceptHybridResult(context.Context, string, execution.HybridResultSubmission, time.Time, execution.CompatibilityPolicy) (execution.AcceptanceDecision, error)
}

type Config struct {
	Authenticator           Authenticator
	WorkloadAuthenticator   WorkloadAuthenticator
	DiscoveryHandler        http.Handler
	Store                   Store
	Compatibility           execution.CompatibilityPolicy
	Clock                   func() time.Time
	MaxBodyBytes            int64
	MaxJobAttempts          uint64
	PlatformFreshnessWindow time.Duration
}

type platformHealthStore interface {
	RecordPlatformComponentHeartbeat(context.Context, string, platformhealth.Component, string, time.Time) error
	GetPlatformComponentFreshness(context.Context, time.Time, time.Duration) (platformhealth.Snapshot, error)
}

type Server struct {
	authenticator           Authenticator
	workloadAuthenticator   WorkloadAuthenticator
	store                   Store
	compatibility           execution.CompatibilityPolicy
	clock                   func() time.Time
	maxBodyBytes            int64
	maxJobAttempts          uint64
	platformFreshnessWindow time.Duration
	heartbeatMu             sync.Mutex
	heartbeatAttempts       map[string]time.Time
	evidence                *evidence.Gateway
	handler                 http.Handler
}

func NewServer(config Config) (*Server, error) {
	if config.Authenticator == nil || config.Store == nil {
		return nil, errors.New("control plane: authenticator and store are required")
	}
	if len(config.Compatibility.ResultSchemaVersions) == 0 || len(config.Compatibility.ReportSchemaVersions) == 0 || len(config.Compatibility.RunnerVersions) == 0 || config.Compatibility.MaxClockSkew < 0 || config.Compatibility.MaxClockSkew > 5*time.Minute {
		return nil, errors.New("control plane: valid compatibility policy is required")
	}
	if config.Clock == nil {
		config.Clock = func() time.Time { return time.Now().UTC() }
	}
	if config.MaxBodyBytes == 0 {
		config.MaxBodyBytes = defaultMaxBodyBytes
	}
	if config.MaxBodyBytes < 1024 || config.MaxBodyBytes > 16<<20 {
		return nil, errors.New("control plane: request body limit must be between 1 KiB and 16 MiB")
	}
	if config.MaxJobAttempts == 0 {
		config.MaxJobAttempts = 3
	}
	if config.MaxJobAttempts < 1 || config.MaxJobAttempts > 100 {
		return nil, errors.New("control plane: max job attempts must be between 1 and 100")
	}
	if config.PlatformFreshnessWindow == 0 {
		config.PlatformFreshnessWindow = platformhealth.DefaultFreshnessWindow
	}
	if config.PlatformFreshnessWindow != platformhealth.DefaultFreshnessWindow {
		return nil, errors.New("control plane: platform freshness window must use the reviewed ten-minute profile")
	}
	evidenceGateway, err := evidence.NewDefault()
	if err != nil {
		return nil, fmt.Errorf("control plane: initialize evidence gateway: %w", err)
	}
	server := &Server{authenticator: config.Authenticator, workloadAuthenticator: config.WorkloadAuthenticator, store: config.Store,
		compatibility: config.Compatibility, clock: config.Clock, maxBodyBytes: config.MaxBodyBytes,
		maxJobAttempts: config.MaxJobAttempts, platformFreshnessWindow: config.PlatformFreshnessWindow,
		heartbeatAttempts: make(map[string]time.Time), evidence: evidenceGateway}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", server.health)
	if config.DiscoveryHandler != nil {
		// Provider ingress performs its own delivery authentication. It is not
		// a user or workload bearer-authenticated control-plane operation.
		mux.Handle("POST /v1/discovery/providers/{provider}/{hook_id}", config.DiscoveryHandler)
	}
	mux.Handle("PUT /v1/assets/{asset_id}", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.upsertAsset)))
	mux.Handle("GET /v1/dashboard/assets", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.listDashboardAssets)))
	mux.Handle("GET /v1/dashboard/portfolio-summary", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getDashboardPortfolioSummary)))
	mux.Handle("GET /v1/dashboard/assets/{asset_id}", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getDashboardAssetDetail)))
	mux.Handle("GET /v1/dashboard/assets/{asset_id}/artifacts", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getDashboardAssetArtifacts)))
	mux.Handle("GET /v1/dashboard/assets/{asset_id}/findings", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getDashboardAssetFindings)))
	mux.Handle("GET /v1/dashboard/assets/{asset_id}/cbom", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getDashboardAssetCBOM)))
	mux.Handle("GET /v1/dashboard/assets/{asset_id}/history", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getDashboardAssetHistory)))
	mux.Handle("GET /v1/dashboard/assets/{asset_id}/history/compare", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.compareDashboardEvidence)))
	mux.Handle("GET /v1/dashboard/assets/{asset_id}/relationships", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getDashboardAssetRelationships)))
	mux.Handle("GET /v1/dashboard/audit", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getDashboardAudit)))
	mux.Handle("GET /v1/administration/status", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getOrganizationAdministrationStatus)))
	mux.Handle("GET /v1/platform/component-freshness", server.authorize(RolePlatformHealthReader, PrincipalPlatformHealthReader, http.HandlerFunc(server.getPlatformComponentFreshness)))
	mux.Handle("POST /v1/assets/{asset_id}/attribute-sets", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.registerAssetAttributeSet)))
	mux.Handle("GET /v1/assets/{asset_id}/attribute-sets/{version}", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getAssetAttributeSet)))
	mux.Handle("GET /v1/asset-relationship-types", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getAssetRelationshipTypes)))
	mux.Handle("POST /v1/asset-relationships", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.registerAssetRelationship)))
	mux.Handle("GET /v1/asset-relationships/{relationship_id}/versions/{version}", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getAssetRelationship)))
	mux.Handle("POST /v1/policy-profiles", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.registerPolicyProfile)))
	mux.Handle("GET /v1/policy-profiles/{profile_id}/versions/{version}", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getPolicyProfile)))
	mux.Handle("POST /v1/evidence-imports", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.registerEvidenceImport)))
	mux.Handle("GET /v1/evidence-imports/{import_id}", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getEvidenceImport)))
	mux.Handle("POST /v1/assets/{asset_id}/discovery-dispatch-configs", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.registerDiscoveryDispatchConfig)))
	mux.Handle("POST /v1/discovery/dispatch", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.dispatchNextScanIntent)))
	mux.Handle("POST /v1/assets/{asset_id}/discovery-lifecycle-configs", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.registerDiscoveryLifecycleConfig)))
	mux.Handle("POST /v1/discovery/lifecycle/reconcile", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.reconcileNextDiscoveryLifecycle)))
	mux.Handle("POST /v1/controller/discovery/lifecycle/reconcile", server.authorize(RoleDiscoveryController, PrincipalDiscoveryController, http.HandlerFunc(server.reconcileNextDiscoveryLifecycleForController)))
	mux.Handle("POST /v1/collector/runs/lease", server.authorize(RoleRepositoryCollector, PrincipalRepositoryCollector, http.HandlerFunc(server.leaseCollectorRun)))
	mux.Handle("POST /v1/collector/runs/{run_id}/outcomes", server.authorize(RoleRepositoryCollector, PrincipalRepositoryCollector, http.HandlerFunc(server.completeCollectorRun)))
	mux.Handle("POST /v1/collector/runs/{run_id}/observations", server.authorize(RoleRepositoryCollector, PrincipalRepositoryCollector, http.HandlerFunc(server.acceptCollectorObservation)))
	mux.Handle("GET /v1/discovery/collector-telemetry", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getCollectorTelemetry)))
	mux.Handle("GET /v1/discovery/collector-runs/{run_id}", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getCollectorRunInspection)))
	mux.Handle("POST /v1/discovery/collector-runs/{run_id}/recoveries", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.requestCollectorRunRecovery)))
	mux.Handle("POST /v1/discovery/integrations/{integration_id}/webhook-secret-activations", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.registerWebhookSecretActivation)))
	mux.Handle("POST /v1/discovery/integrations/{integration_id}/webhook-secret-revocations", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.revokeWebhookSecret)))
	mux.Handle("GET /v1/discovery/integrations/{integration_id}/webhook-secret-governance", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.getWebhookSecretGovernanceStatus)))
	mux.Handle("POST /v1/assets/{asset_id}/discovery-retirements", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.retireDiscoveryAsset)))
	mux.Handle("POST /v1/scan-jobs", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.createJob)))
	mux.Handle("POST /v1/scan-jobs/{job_id}/cancel", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.cancelJob)))
	mux.Handle("POST /v1/runners/{runner_id}/keys", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.registerRunnerKey)))
	mux.Handle("POST /v1/runners/{runner_id}/keys/{key_id}/revoke", server.authorize(RoleOrganizationAdmin, PrincipalUser, http.HandlerFunc(server.revokeRunnerKey)))
	mux.Handle("POST /v1/runner/leases", server.authorize(RoleRunner, PrincipalRunner, http.HandlerFunc(server.leaseJob)))
	mux.Handle("POST /v1/runner/policy", server.authorize(RoleRunner, PrincipalRunner, http.HandlerFunc(server.resolveLeasedPolicy)))
	mux.Handle("POST /v1/credential-broker/repository-authorizations", server.authorize(RoleCredentialBroker, PrincipalCredentialBroker, http.HandlerFunc(server.authorizeRepositoryCredential)))
	mux.Handle("POST /v1/credential-broker/repository-issuances", server.authorize(RoleCredentialBroker, PrincipalCredentialBroker, http.HandlerFunc(server.recordRepositoryCredentialIssued)))
	mux.Handle("POST /v1/credential-broker/repository-non-issuances", server.authorize(RoleCredentialBroker, PrincipalCredentialBroker, http.HandlerFunc(server.recordRepositoryCredentialNotIssued)))
	mux.Handle("POST /v1/credential-broker/repository-cleanup-authorizations", server.authorize(RoleCredentialBroker, PrincipalCredentialBroker, http.HandlerFunc(server.authorizeRepositoryCredentialCleanup)))
	mux.Handle("POST /v1/credential-broker/repository-cleanups", server.authorize(RoleCredentialBroker, PrincipalCredentialBroker, http.HandlerFunc(server.confirmRepositoryCredentialCleanup)))
	mux.Handle("POST /v1/credential-broker/collector-authorizations", server.authorize(RoleCredentialBroker, PrincipalCredentialBroker, http.HandlerFunc(server.authorizeCollectorCredential)))
	mux.Handle("POST /v1/credential-broker/collector-issuances", server.authorize(RoleCredentialBroker, PrincipalCredentialBroker, http.HandlerFunc(server.recordCollectorCredentialIssued)))
	mux.Handle("POST /v1/credential-broker/collector-non-issuances", server.authorize(RoleCredentialBroker, PrincipalCredentialBroker, http.HandlerFunc(server.recordCollectorCredentialNotIssued)))
	mux.Handle("POST /v1/credential-broker/collector-cleanup-authorizations", server.authorize(RoleCredentialBroker, PrincipalCredentialBroker, http.HandlerFunc(server.authorizeCollectorCredentialCleanup)))
	mux.Handle("POST /v1/credential-broker/collector-cleanups", server.authorize(RoleCredentialBroker, PrincipalCredentialBroker, http.HandlerFunc(server.confirmCollectorCredentialCleanup)))
	mux.Handle("POST /v1/runner/leases/{lease_id}/heartbeat", server.authorize(RoleRunner, PrincipalRunner, http.HandlerFunc(server.heartbeatLease)))
	mux.Handle("POST /v1/runner/failures", server.authorize(RoleRunner, PrincipalRunner, http.HandlerFunc(server.reportJobFailure)))
	mux.Handle("POST /v1/runner/results", server.authorize(RoleRunner, PrincipalRunner, http.HandlerFunc(server.acceptResult)))
	mux.Handle("POST /v1/runner/results/hybrid", server.authorize(RoleRunner, PrincipalRunner, http.HandlerFunc(server.acceptHybridResult)))
	server.handler = server.securityHeaders(server.requestID(mux))
	return server, nil
}

func (s *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	s.handler.ServeHTTP(writer, request)
}

func (s *Server) listDashboardAssets(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	if principal.OrganizationID == "" {
		writeAPIError(writer, request, http.StatusUnauthorized, "unauthenticated", "valid authentication is required")
		return
	}
	query, err := parseDashboardAssetQuery(request)
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_query", "dashboard query is invalid")
		return
	}
	page, err := s.store.ListDashboardAssets(request.Context(), principal.OrganizationID, query, s.clock().UTC())
	if errors.Is(err, dashboard.ErrInvalidQuery) {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_query", "dashboard query is invalid")
		return
	}
	if errors.Is(err, dashboard.ErrSnapshotStale) {
		writeAPIError(writer, request, http.StatusConflict, "stale_snapshot", "dashboard snapshot changed; restart pagination")
		return
	}
	if err != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	writeJSON(writer, http.StatusOK, page)
}

func (s *Server) getDashboardAssetDetail(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	detail, err := s.store.GetDashboardAssetDetail(request.Context(), principal.OrganizationID, request.PathValue("asset_id"), s.clock().UTC())
	if errors.Is(err, postgres.ErrNotFound) {
		writeAPIError(writer, request, http.StatusNotFound, "not_found", "dashboard asset was not found")
		return
	}
	if errors.Is(err, dashboard.ErrInvalidQuery) || errors.Is(err, postgres.ErrInvalidInput) {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_asset", "dashboard asset identifier is invalid")
		return
	}
	if err != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	writeJSON(writer, http.StatusOK, detail)
}

func (s *Server) getDashboardAssetArtifacts(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_query", "dashboard artifacts query is invalid")
		return
	}
	principal := principalFrom(request)
	result, err := s.store.GetDashboardAssetArtifacts(request.Context(), principal.OrganizationID, request.PathValue("asset_id"), s.clock().UTC())
	if errors.Is(err, postgres.ErrNotFound) {
		writeAPIError(writer, request, http.StatusNotFound, "not_found", "dashboard asset was not found")
		return
	}
	if errors.Is(err, dashboard.ErrInvalidQuery) {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_asset", "dashboard asset identifier is invalid")
		return
	}
	if err != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	writeJSON(writer, http.StatusOK, result)
}

func (s *Server) getDashboardPortfolioSummary(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_query", "dashboard summary query is invalid")
		return
	}
	p := principalFrom(request)
	value, err := s.store.GetDashboardPortfolioSummary(request.Context(), p.OrganizationID, s.clock().UTC())
	s.writeDashboardRead(writer, request, value, err)
}

func (s *Server) getOrganizationAdministrationStatus(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 || request.ContentLength > 0 {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "administration status request is invalid")
		return
	}
	principal := principalFrom(request)
	value, err := s.store.GetOrganizationAdministrationStatus(request.Context(), principal.OrganizationID, s.clock().UTC())
	if err != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	writeJSON(writer, http.StatusOK, value)
}

func (s *Server) getDashboardAssetFindings(writer http.ResponseWriter, request *http.Request) {
	query, err := parseDashboardPageQuery(request)
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_query", "dashboard findings query is invalid")
		return
	}
	p := principalFrom(request)
	value, err := s.store.ListDashboardAssetFindings(request.Context(), p.OrganizationID, request.PathValue("asset_id"), query, s.clock().UTC())
	s.writeDashboardRead(writer, request, value, err)
}

func (s *Server) getDashboardAssetCBOM(writer http.ResponseWriter, request *http.Request) {
	query, err := parseDashboardPageQuery(request)
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_query", "dashboard CBOM query is invalid")
		return
	}
	p := principalFrom(request)
	value, err := s.store.ListDashboardAssetCBOM(request.Context(), p.OrganizationID, request.PathValue("asset_id"), query, s.clock().UTC())
	s.writeDashboardRead(writer, request, value, err)
}

func (s *Server) getDashboardAssetHistory(writer http.ResponseWriter, request *http.Request) {
	query, err := parseDashboardPageQuery(request)
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_query", "dashboard history query is invalid")
		return
	}
	p := principalFrom(request)
	result, err := s.store.ListDashboardAssetHistory(request.Context(), p.OrganizationID, request.PathValue("asset_id"), query, s.clock().UTC())
	s.writeDashboardRead(writer, request, result, err)
}

func (s *Server) compareDashboardEvidence(writer http.ResponseWriter, request *http.Request) {
	values := request.URL.Query()
	allowed := map[string]bool{"baseline_kind": true, "baseline_id": true, "current_kind": true, "current_id": true}
	for k, v := range values {
		if !allowed[k] || len(v) != 1 || v[0] == "" {
			writeAPIError(writer, request, http.StatusBadRequest, "invalid_query", "dashboard comparison query is invalid")
			return
		}
	}
	if len(values) != 4 {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_query", "dashboard comparison query is invalid")
		return
	}
	if (values.Get("baseline_kind") != "NATIVE_SIGNED_SCAN" && values.Get("baseline_kind") != "EXTERNAL_EVIDENCE_IMPORT") || (values.Get("current_kind") != "NATIVE_SIGNED_SCAN" && values.Get("current_kind") != "EXTERNAL_EVIDENCE_IMPORT") {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_query", "dashboard comparison query is invalid")
		return
	}
	p := principalFrom(request)
	result, err := s.store.CompareDashboardEvidence(request.Context(), p.OrganizationID, request.PathValue("asset_id"), dashboard.EvidenceRef{SourceKind: values.Get("baseline_kind"), EvidenceID: values.Get("baseline_id")}, dashboard.EvidenceRef{SourceKind: values.Get("current_kind"), EvidenceID: values.Get("current_id")}, s.clock().UTC())
	s.writeDashboardRead(writer, request, result, err)
}

func (s *Server) writeDashboardRead(writer http.ResponseWriter, request *http.Request, value any, err error) {
	if errors.Is(err, postgres.ErrNotFound) {
		writeAPIError(writer, request, http.StatusNotFound, "not_found", "dashboard record was not found")
		return
	}
	if errors.Is(err, dashboard.ErrInvalidQuery) || errors.Is(err, postgres.ErrInvalidInput) {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_query", "dashboard query is invalid")
		return
	}
	if errors.Is(err, dashboard.ErrSnapshotStale) {
		writeAPIError(writer, request, http.StatusConflict, "stale_snapshot", "dashboard snapshot changed; restart pagination")
		return
	}
	if err != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	writeJSON(writer, http.StatusOK, value)
}

func (s *Server) getDashboardAssetRelationships(w http.ResponseWriter, r *http.Request) {
	query, err := parseDashboardPageQuery(r)
	if err != nil {
		writeAPIError(w, r, http.StatusBadRequest, "invalid_query", "dashboard relationship query is invalid")
		return
	}
	p := principalFrom(r)
	v, e := s.store.ListDashboardAssetRelationships(r.Context(), p.OrganizationID, r.PathValue("asset_id"), query, s.clock().UTC())
	s.writeDashboardRead(w, r, v, e)
}
func (s *Server) getDashboardAudit(w http.ResponseWriter, r *http.Request) {
	query, err := parseDashboardPageQuery(r)
	if err != nil {
		writeAPIError(w, r, http.StatusBadRequest, "invalid_query", "dashboard audit query is invalid")
		return
	}
	p := principalFrom(r)
	v, e := s.store.ListDashboardAudit(r.Context(), p.OrganizationID, query, s.clock().UTC())
	s.writeDashboardRead(w, r, v, e)
}

func parseDashboardAssetQuery(request *http.Request) (dashboard.AssetQuery, error) {
	values := request.URL.Query()
	allowed := map[string]bool{"limit": true, "cursor": true, "type": true, "platform": true, "owner_team": true, "source_kind": true, "pqc_status": true, "classical_status": true, "standards_status": true}
	for key, entries := range values {
		if !allowed[key] || len(entries) != 1 || entries[0] == "" {
			return dashboard.AssetQuery{}, dashboard.ErrInvalidQuery
		}
	}
	query := dashboard.AssetQuery{Limit: dashboard.DefaultLimit, Cursor: values.Get("cursor"), Filters: dashboard.AssetFilters{
		Type: values.Get("type"), Platform: strings.ToLower(values.Get("platform")), OwnerTeam: strings.ToLower(values.Get("owner_team")),
		SourceKind: values.Get("source_kind"), PQCStatus: values.Get("pqc_status"), ClassicalStatus: values.Get("classical_status"), StandardsStatus: values.Get("standards_status")}}
	if raw := values.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > dashboard.MaximumLimit || strconv.Itoa(limit) != raw {
			return dashboard.AssetQuery{}, dashboard.ErrInvalidQuery
		}
		query.Limit = limit
	}
	if dashboard.ValidateAssetFilters(query.Filters) != nil {
		return dashboard.AssetQuery{}, dashboard.ErrInvalidQuery
	}
	return query, nil
}

func parseDashboardPageQuery(request *http.Request) (dashboard.PageQuery, error) {
	values := request.URL.Query()
	for key, entries := range values {
		if (key != "limit" && key != "cursor") || len(entries) != 1 || entries[0] == "" {
			return dashboard.PageQuery{}, dashboard.ErrInvalidQuery
		}
	}
	query := dashboard.PageQuery{Limit: dashboard.DefaultLimit, Cursor: values.Get("cursor")}
	if raw := values.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > dashboard.MaximumLimit || strconv.Itoa(limit) != raw {
			return dashboard.PageQuery{}, dashboard.ErrInvalidQuery
		}
		query.Limit = limit
	}
	return query, nil
}

type principalContextKey struct{}
type requestIDContextKey struct{}

type responseStatusRecorder struct {
	http.ResponseWriter
	status int
}

func (writer *responseStatusRecorder) WriteHeader(status int) {
	if writer.status != 0 {
		return
	}
	writer.status = status
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *responseStatusRecorder) Write(body []byte) (int, error) {
	if writer.status == 0 {
		writer.status = http.StatusOK
	}
	return writer.ResponseWriter.Write(body)
}

func (s *Server) authorize(role string, principalType PrincipalType, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		principal, err := s.authenticate(request, principalType)
		if err != nil {
			if s.workloadAuthenticator == nil || principalType == PrincipalUser || principalType == PrincipalPlatformHealthReader {
				writer.Header().Set("WWW-Authenticate", "Bearer")
			}
			writeAPIError(writer, request, http.StatusUnauthorized, "unauthenticated", "valid authentication is required")
			return
		}
		if principal.Type != principalType || !principal.HasRole(role) {
			writeAPIError(writer, request, http.StatusForbidden, "forbidden", "the authenticated principal cannot perform this operation")
			return
		}
		statusWriter := &responseStatusRecorder{ResponseWriter: writer}
		next.ServeHTTP(statusWriter, request.WithContext(context.WithValue(request.Context(), principalContextKey{}, principal)))
		if statusWriter.status >= 200 && statusWriter.status < 300 {
			healthStore, ok := s.store.(platformHealthStore)
			if !ok {
				return
			}
			component := platformhealth.Component("")
			if principal.Type == PrincipalRunner {
				component = platformhealth.ComponentWorker
			} else if principal.Type == PrincipalRepositoryCollector {
				component = platformhealth.ComponentCollector
			}
			if component != "" {
				// Operational freshness must never affect the workload operation.
				// Writes are bounded and throttled; failure leaves the aggregate
				// stale/unknown instead of changing the operation result.
				observedAt := s.clock().UTC().Truncate(time.Microsecond)
				if s.shouldRecordHeartbeat(principal, component, observedAt) {
					recordContext, cancel := context.WithTimeout(context.WithoutCancel(request.Context()), time.Second)
					_ = healthStore.RecordPlatformComponentHeartbeat(recordContext, principal.OrganizationID, component, principal.Subject, observedAt)
					cancel()
				}
			}
		}
	})
}

const maximumHeartbeatAttemptEntries = 4096

func (s *Server) shouldRecordHeartbeat(principal Principal, component platformhealth.Component, now time.Time) bool {
	key := principal.OrganizationID + "\x00" + string(component) + "\x00" + principal.Subject
	minimumInterval := s.platformFreshnessWindow / 3
	s.heartbeatMu.Lock()
	defer s.heartbeatMu.Unlock()
	if previous, exists := s.heartbeatAttempts[key]; exists && now.Sub(previous) < minimumInterval {
		return false
	}
	if len(s.heartbeatAttempts) >= maximumHeartbeatAttemptEntries {
		var oldestKey string
		var oldest time.Time
		for candidate, attemptedAt := range s.heartbeatAttempts {
			if oldestKey == "" || attemptedAt.Before(oldest) {
				oldestKey, oldest = candidate, attemptedAt
			}
		}
		delete(s.heartbeatAttempts, oldestKey)
	}
	s.heartbeatAttempts[key] = now
	return true
}

func (s *Server) authenticate(request *http.Request, principalType PrincipalType) (Principal, error) {
	if principalType != PrincipalUser && principalType != PrincipalPlatformHealthReader && s.workloadAuthenticator != nil {
		if request.Header.Get("Authorization") != "" {
			return Principal{}, ErrUnauthenticated
		}
		return s.workloadAuthenticator.AuthenticateWorkload(request.Context(), request.TLS)
	}
	token, ok := bearerToken(request.Header.Get("Authorization"))
	if !ok {
		return Principal{}, ErrUnauthenticated
	}
	return s.authenticator.Authenticate(request.Context(), token)
}

func (s *Server) getPlatformComponentFreshness(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 || request.ContentLength > 0 || len(request.TransferEncoding) != 0 {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "platform freshness request is invalid")
		return
	}
	if request.Body != nil && request.Body != http.NoBody {
		var probe [1]byte
		count, readErr := request.Body.Read(probe[:])
		probe[0] = 0
		if count != 0 || readErr != io.EOF {
			writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "platform freshness request is invalid")
			return
		}
	}
	healthStore, ok := s.store.(platformHealthStore)
	if !ok {
		writeAPIError(writer, request, http.StatusServiceUnavailable, "unavailable", "platform freshness is unavailable")
		return
	}
	value, err := healthStore.GetPlatformComponentFreshness(request.Context(), s.clock().UTC().Truncate(time.Microsecond), s.platformFreshnessWindow)
	if err != nil || platformhealth.ValidateSnapshot(value) != nil {
		writeAPIError(writer, request, http.StatusServiceUnavailable, "unavailable", "platform freshness is unavailable")
		return
	}
	writeJSON(writer, http.StatusOK, value)
}

func bearerToken(header string) (string, bool) {
	if len(header) < 8 || len(header) > 4103 || !strings.EqualFold(header[:7], "Bearer ") {
		return "", false
	}
	token := header[7:]
	if token == "" || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func principalFrom(request *http.Request) Principal {
	principal, _ := request.Context().Value(principalContextKey{}).(Principal)
	return principal
}

func (s *Server) health(writer http.ResponseWriter, request *http.Request) {
	writeJSON(writer, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) upsertAsset(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	assetID := request.PathValue("asset_id")
	var body struct {
		Name     string                  `json:"name"`
		Type     string                  `json:"type"`
		Platform string                  `json:"platform"`
		Owner    execution.OwnerSnapshot `json:"owner"`
	}
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	asset := execution.AssetContext{ID: assetID, Name: body.Name, Type: body.Type, Platform: body.Platform, Owner: body.Owner}
	if err := s.store.UpsertAsset(request.Context(), principal.OrganizationID, principal.Subject, asset); err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, asset)
}

func (s *Server) registerAssetAttributeSet(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	body, err := s.readBody(writer, request)
	if err != nil {
		return
	}
	set, err := assetgraph.ParseAttributeSet(body)
	if err != nil || set.AssetID != request.PathValue("asset_id") {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "asset attribute set failed deterministic validation or path binding")
		return
	}
	record, err := s.store.RegisterAssetAttributeSet(request.Context(), principal.OrganizationID, principal.Subject, set)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusCreated, record)
}

func (s *Server) getAssetAttributeSet(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	version, err := parsePositiveVersion(request.PathValue("version"))
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "version must be a positive integer")
		return
	}
	record, err := s.store.GetAssetAttributeSet(request.Context(), principal.OrganizationID, request.PathValue("asset_id"), version)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, record)
}

func (s *Server) getAssetRelationshipTypes(writer http.ResponseWriter, request *http.Request) {
	catalog, err := assetgraph.Catalog()
	if err != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "relationship type catalog is unavailable")
		return
	}
	writeJSON(writer, http.StatusOK, catalog)
}

func (s *Server) registerAssetRelationship(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	body, err := s.readBody(writer, request)
	if err != nil {
		return
	}
	relationship, err := assetgraph.ParseRelationship(body)
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "asset relationship failed deterministic validation")
		return
	}
	record, err := s.store.RegisterAssetRelationship(request.Context(), principal.OrganizationID, principal.Subject, relationship)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusCreated, record)
}

func (s *Server) getAssetRelationship(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	version, err := parsePositiveVersion(request.PathValue("version"))
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "version must be a positive integer")
		return
	}
	record, err := s.store.GetAssetRelationship(request.Context(), principal.OrganizationID, request.PathValue("relationship_id"), version)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, record)
}

func parsePositiveVersion(raw string) (int64, error) {
	version, err := strconv.ParseInt(raw, 10, 32)
	if err != nil || version < 1 {
		return 0, errors.New("invalid version")
	}
	return version, nil
}

func (s *Server) registerPolicyProfile(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	body, err := s.readBody(writer, request)
	if err != nil {
		return
	}
	profile, err := policyprofile.Parse(body)
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "policy profile failed deterministic validation")
		return
	}
	record, err := s.store.RegisterPolicyProfile(request.Context(), principal.OrganizationID, principal.Subject, profile)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusCreated, record)
}

func (s *Server) getPolicyProfile(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	record, err := s.store.GetPolicyProfile(request.Context(), principal.OrganizationID, request.PathValue("profile_id"), request.PathValue("version"))
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, record)
}

func (s *Server) registerEvidenceImport(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	body, err := s.readBody(writer, request)
	if err != nil {
		return
	}
	envelope, err := evidence.Parse(body)
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "evidence envelope failed deterministic validation")
		return
	}
	asset, err := s.store.GetAsset(request.Context(), principal.OrganizationID, envelope.AssetID)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	if asset.Type != envelope.Target.Kind {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "evidence target kind does not match the governed asset")
		return
	}
	if envelope.CollectedAt.After(s.clock().UTC().Add(5 * time.Minute)) {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "evidence collection time is unreasonably far in the future")
		return
	}
	batch, err := s.evidence.Normalize(request.Context(), envelope)
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "evidence payload could not be normalized by the selected reviewed adapter")
		return
	}
	record, err := s.store.RegisterEvidenceImport(request.Context(), principal.OrganizationID, principal.Subject, batch)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusCreated, record)
}

func (s *Server) getEvidenceImport(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	record, err := s.store.GetEvidenceImport(request.Context(), principal.OrganizationID, request.PathValue("import_id"))
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, record)
}

type createJobRequest struct {
	AssetID                   string                   `json:"asset_id"`
	Deadline                  time.Time                `json:"deadline"`
	ExecutionMode             execution.ExecutionMode  `json:"execution_mode"`
	Target                    execution.Target         `json:"target"`
	Ruleset                   execution.RulesetRef     `json:"ruleset"`
	Policy                    execution.PolicyRef      `json:"policy"`
	Evidence                  execution.EvidencePolicy `json:"evidence"`
	NPMReconciliationRequired bool                     `json:"npm_reconciliation_required,omitempty"`
}

type leaseResponse struct {
	Job              execution.ScanJob `json:"job"`
	Lease            leaseView         `json:"lease"`
	AcquisitionGrant string            `json:"acquisition_grant"`
}

type leaseView struct {
	ID                      string                             `json:"id"`
	Attempt                 uint64                             `json:"attempt"`
	JobID                   string                             `json:"job_id"`
	OrganizationID          string                             `json:"organization_id"`
	RunnerID                string                             `json:"runner_id"`
	SignatureProfile        string                             `json:"signature_profile"`
	Signers                 []execution.SignatureKeyRef        `json:"signers"`
	SourceContextCapability *execution.SourceContextCapability `json:"source_context_capability,omitempty"`
	AcquiredAt              time.Time                          `json:"acquired_at"`
	ExpiresAt               time.Time                          `json:"expires_at"`
}

type acceptanceResponse struct {
	Status  execution.AcceptanceStatus `json:"status"`
	Receipt receiptView                `json:"receipt"`
}

type receiptView struct {
	JobID            string                      `json:"job_id"`
	OrganizationID   string                      `json:"organization_id"`
	RunnerID         string                      `json:"runner_id"`
	LeaseID          string                      `json:"lease_id"`
	LeaseAttempt     uint64                      `json:"lease_attempt"`
	IdempotencyKey   string                      `json:"idempotency_key"`
	SubmissionDigest string                      `json:"submission_digest"`
	EnvelopeDigest   string                      `json:"envelope_digest"`
	Outcome          execution.ResultOutcome     `json:"outcome"`
	SignatureProfile string                      `json:"signature_profile"`
	KeyID            string                      `json:"key_id,omitempty"`
	Signers          []execution.SignatureKeyRef `json:"signers,omitempty"`
	AcceptedAt       time.Time                   `json:"accepted_at"`
}

func (s *Server) createJob(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body createJobRequest
	if err := s.decodeUniqueJSON(writer, request, &body, 32<<10, 16, 5000); err != nil {
		return
	}
	asset, err := s.store.GetAsset(request.Context(), principal.OrganizationID, body.AssetID)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	jobID, err := randomID("job-")
	if err != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	jobVersion := execution.PolicyJobSchemaVersion
	if body.NPMReconciliationRequired {
		jobVersion = execution.NPMJobSchemaVersion
	}
	job := execution.ScanJob{SchemaVersion: jobVersion, JobID: jobID, OrganizationID: principal.OrganizationID,
		RequestedAt: s.clock().UTC(), RequestedBy: principal.Subject, Deadline: body.Deadline, ExecutionMode: body.ExecutionMode,
		Asset: asset, Target: body.Target, Ruleset: body.Ruleset, Policy: body.Policy, Evidence: body.Evidence}
	if err := s.store.CreateJob(request.Context(), job); err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusCreated, job)
}

func (s *Server) registerDiscoveryDispatchConfig(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var config dispatch.Config
	if err := s.decodeJSON(writer, request, &config); err != nil {
		return
	}
	if config.AssetID != request.PathValue("asset_id") || dispatch.ValidateConfig(config) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "dispatch config failed deterministic validation or path binding")
		return
	}
	record, err := s.store.RegisterDiscoveryDispatchConfig(request.Context(), principal.OrganizationID, principal.Subject, config)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusCreated, record)
}

func (s *Server) dispatchNextScanIntent(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body struct{}
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	outcome, err := s.store.DispatchNextScanIntent(request.Context(), principal.OrganizationID, s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, outcome)
}

func (s *Server) registerDiscoveryLifecycleConfig(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var config discovery.LifecycleConfig
	if err := s.decodeJSON(writer, request, &config); err != nil {
		return
	}
	if config.AssetID != request.PathValue("asset_id") || discovery.ValidateLifecycleConfig(config) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "lifecycle config failed deterministic validation or path binding")
		return
	}
	record, err := s.store.RegisterDiscoveryLifecycleConfig(request.Context(), principal.OrganizationID, principal.Subject, config)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusCreated, record)
}

func (s *Server) reconcileNextDiscoveryLifecycle(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body struct{}
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	record, err := s.store.ReconcileNextDiscoveryLifecycle(request.Context(), principal.OrganizationID, s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, record)
}

func (s *Server) reconcileNextDiscoveryLifecycleForController(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body struct{}
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	record, err := s.store.ReconcileNextDiscoveryLifecycle(request.Context(), principal.OrganizationID, s.clock().UTC())
	if errors.Is(err, postgres.ErrNoLifecycleTransitionAvailable) {
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, record)
}

func (s *Server) leaseCollectorRun(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body struct{}
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	authority, err := s.store.LeaseNextCollectorRun(request.Context(), principal.OrganizationID, principal.Subject, s.clock().UTC())
	if errors.Is(err, discovery.ErrNoCollectorRunAvailable) {
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, authority)
}

func (s *Server) completeCollectorRun(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body struct {
		SchemaVersion string                      `json:"schema_version"`
		Coverage      discovery.CollectorCoverage `json:"coverage"`
	}
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	now := s.clock().UTC()
	outcome := discovery.CollectorRunOutcome{SchemaVersion: body.SchemaVersion, RunID: request.PathValue("run_id"),
		Coverage: body.Coverage, CompletedAt: now}
	if discovery.ValidateCollectorRunOutcome(outcome) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "collector outcome failed deterministic validation")
		return
	}
	if err := s.store.CompleteCollectorRun(request.Context(), principal.OrganizationID, principal.Subject, outcome, now); err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (s *Server) acceptCollectorObservation(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var observation discovery.Observation
	if err := s.decodeJSON(writer, request, &observation); err != nil {
		return
	}
	if discovery.ValidateObservation(observation) != nil || observation.OrganizationID != principal.OrganizationID ||
		observation.Source.Kind != discovery.SourceRepositoryCollector || observation.Source.DeliveryID != request.PathValue("run_id") {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "collector observation failed deterministic path or tenant binding")
		return
	}
	accepted, err := s.store.AcceptCollectorObservation(request.Context(), principal.OrganizationID, principal.Subject,
		request.PathValue("run_id"), observation, s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, accepted)
}

func (s *Server) getCollectorTelemetry(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	telemetry, err := s.store.GetCollectorTelemetry(request.Context(), principal.OrganizationID, s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	if discovery.ValidateCollectorTelemetry(telemetry) != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	writeJSON(writer, http.StatusOK, telemetry)
}

func (s *Server) getCollectorRunInspection(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	inspection, err := s.store.GetCollectorRunInspection(request.Context(), principal.OrganizationID,
		request.PathValue("run_id"), s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	if discovery.ValidateCollectorRunInspection(inspection) != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	writeJSON(writer, http.StatusOK, inspection)
}

func (s *Server) requestCollectorRunRecovery(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var recovery discovery.CollectorRecoveryRequest
	if err := s.decodeJSON(writer, request, &recovery); err != nil {
		return
	}
	if discovery.ValidateCollectorRecoveryRequest(recovery) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "collector recovery failed deterministic validation")
		return
	}
	record, err := s.store.RequestCollectorRunRecovery(request.Context(), principal.OrganizationID, principal.Subject,
		request.PathValue("run_id"), recovery, s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	if discovery.ValidateCollectorRecoveryRecord(record) != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	writeJSON(writer, http.StatusCreated, record)
}

func (s *Server) registerWebhookSecretActivation(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var activation discovery.WebhookSecretActivationRequest
	if err := s.decodeJSON(writer, request, &activation); err != nil {
		return
	}
	if activation.IntegrationID != request.PathValue("integration_id") ||
		discovery.ValidateWebhookSecretActivationRequest(activation) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request",
			"webhook secret activation failed deterministic validation or path binding")
		return
	}
	record, err := s.store.RegisterWebhookSecretActivation(request.Context(), principal.OrganizationID,
		principal.Subject, activation, s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	if discovery.ValidateWebhookSecretGovernanceEvent(record.Event) != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	writeJSON(writer, http.StatusCreated, record)
}

func (s *Server) revokeWebhookSecret(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var revocation discovery.WebhookSecretRevocationRequest
	if err := s.decodeJSON(writer, request, &revocation); err != nil {
		return
	}
	if revocation.IntegrationID != request.PathValue("integration_id") ||
		discovery.ValidateWebhookSecretRevocationRequest(revocation) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request",
			"webhook secret revocation failed deterministic validation or path binding")
		return
	}
	record, err := s.store.RevokeWebhookSecret(request.Context(), principal.OrganizationID,
		principal.Subject, revocation, s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	if discovery.ValidateWebhookSecretGovernanceEvent(record.Event) != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	writeJSON(writer, http.StatusCreated, record)
}

func (s *Server) getWebhookSecretGovernanceStatus(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	status, err := s.store.GetWebhookSecretGovernanceStatus(request.Context(), principal.OrganizationID,
		request.PathValue("integration_id"), s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	if discovery.ValidateWebhookSecretGovernanceStatus(status) != nil {
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
		return
	}
	writeJSON(writer, http.StatusOK, status)
}

func (s *Server) retireDiscoveryAsset(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var retirement discovery.RetirementRequest
	if err := s.decodeJSON(writer, request, &retirement); err != nil {
		return
	}
	if retirement.AssetID != request.PathValue("asset_id") || discovery.ValidateRetirementRequest(retirement) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "retirement request failed deterministic validation or path binding")
		return
	}
	record, err := s.store.RetireDiscoveryAsset(request.Context(), principal.OrganizationID, principal.Subject, retirement, s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusCreated, record)
}

func (s *Server) cancelJob(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body struct{}
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	lifecycle, err := s.store.RequestJobCancellation(request.Context(), principal.OrganizationID, principal.Subject,
		request.PathValue("job_id"), s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, lifecycle)
}

func (s *Server) registerRunnerKey(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	runnerID := request.PathValue("runner_id")
	var body struct {
		KeyID      string    `json:"key_id"`
		Algorithm  string    `json:"algorithm"`
		PublicKey  string    `json:"public_key_base64"`
		ValidFrom  time.Time `json:"valid_from"`
		ValidUntil time.Time `json:"valid_until"`
	}
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	publicKey, err := base64.StdEncoding.Strict().DecodeString(body.PublicKey)
	if err != nil || execution.ValidateRunnerPublicKey(body.Algorithm, publicKey) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "public_key_base64 must contain one supported public verification key matching algorithm")
		return
	}
	key := execution.RunnerVerificationKey{OrganizationID: principal.OrganizationID, RunnerID: runnerID, KeyID: body.KeyID,
		Algorithm: body.Algorithm, PublicKey: append([]byte(nil), publicKey...), ValidFrom: body.ValidFrom, ValidUntil: body.ValidUntil}
	if err := s.store.RegisterRunnerKey(request.Context(), principal.Subject, key); err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusCreated, map[string]any{"runner_id": runnerID, "key_id": body.KeyID, "algorithm": body.Algorithm, "valid_from": body.ValidFrom, "valid_until": body.ValidUntil})
}

func (s *Server) revokeRunnerKey(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body struct{}
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	runnerID, keyID := request.PathValue("runner_id"), request.PathValue("key_id")
	revokedAt, err := s.store.RevokeRunnerKey(request.Context(), principal.OrganizationID, principal.Subject, runnerID, keyID, s.clock().UTC())
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"runner_id": runnerID, "key_id": keyID, "revoked_at": revokedAt})
}

func (s *Server) leaseJob(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body struct {
		RunnerVersion                  string                      `json:"runner_version"`
		ExecutionMode                  execution.ExecutionMode     `json:"execution_mode"`
		SignatureProfile               string                      `json:"signature_profile"`
		Signers                        []execution.SignatureKeyRef `json:"signers"`
		TTLSeconds                     int                         `json:"ttl_seconds"`
		PolicyResultSchemaVersion      string                      `json:"policy_result_schema_version,omitempty"`
		NPMReconciliationSchemaVersion string                      `json:"npm_reconciliation_schema_version,omitempty"`
		SourceContextSchemaVersion     json.RawMessage             `json:"source_context_schema_version,omitempty"`
	}
	if err := s.decodeUniqueJSON(writer, request, &body, 16<<10, 16, 2000); err != nil {
		return
	}
	if body.TTLSeconds < 30 || body.TTLSeconds > 3600 {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "ttl_seconds must be between 30 and 3600")
		return
	}
	if body.SourceContextSchemaVersion != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "report 1.7 leasing is disabled")
		return
	}
	var leased postgres.LeasedJob
	var err error
	if body.NPMReconciliationSchemaVersion != "" {
		if body.NPMReconciliationSchemaVersion != "1.0.0" || body.PolicyResultSchemaVersion != "1.3.0" {
			writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "unsupported npm reconciliation capability")
			return
		}
		npmStore, ok := s.store.(interface {
			LeaseNextNPMJob(context.Context, string, string, string, execution.ExecutionMode, string, []execution.SignatureKeyRef, time.Time, time.Duration, execution.CompatibilityPolicy) (postgres.LeasedJob, error)
		})
		if !ok {
			writeAPIError(writer, request, http.StatusServiceUnavailable, "unavailable", "npm reconciliation leasing is unavailable")
			return
		}
		leased, err = npmStore.LeaseNextNPMJob(request.Context(), principal.OrganizationID, principal.Subject, body.RunnerVersion, body.ExecutionMode, body.SignatureProfile, body.Signers, s.clock().UTC(), time.Duration(body.TTLSeconds)*time.Second, s.compatibility)
	} else if body.PolicyResultSchemaVersion != "" {
		if body.PolicyResultSchemaVersion != "1.3.0" {
			writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "unsupported policy-result capability")
			return
		}
		policyStore, ok := s.store.(interface {
			LeaseNextPolicyJob(context.Context, string, string, string, execution.ExecutionMode, string, []execution.SignatureKeyRef, time.Time, time.Duration, execution.CompatibilityPolicy) (postgres.LeasedJob, error)
		})
		if !ok {
			writeAPIError(writer, request, http.StatusServiceUnavailable, "unavailable", "policy-bound leasing is unavailable")
			return
		}
		leased, err = policyStore.LeaseNextPolicyJob(request.Context(), principal.OrganizationID, principal.Subject, body.RunnerVersion, body.ExecutionMode, body.SignatureProfile, body.Signers, s.clock().UTC(), time.Duration(body.TTLSeconds)*time.Second, s.compatibility)
	} else {
		leased, err = s.store.LeaseNextJob(request.Context(), principal.OrganizationID, principal.Subject, body.RunnerVersion,
			body.ExecutionMode, body.SignatureProfile, body.Signers, s.clock().UTC(), time.Duration(body.TTLSeconds)*time.Second, s.compatibility)
	}
	if errors.Is(err, postgres.ErrNoJobAvailable) {
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, leaseResponse{Job: leased.Job, AcquisitionGrant: leased.AcquisitionGrant, Lease: leaseView{
		ID: leased.Lease.ID, Attempt: leased.Lease.Attempt, JobID: leased.Lease.JobID,
		OrganizationID: leased.Lease.OrganizationID, RunnerID: leased.Lease.RunnerID,
		SignatureProfile: leased.Lease.SignatureProfile, Signers: leased.Lease.Signers[:],
		AcquiredAt: leased.Lease.AcquiredAt, ExpiresAt: leased.Lease.ExpiresAt,
	}})
}

func (s *Server) authorizeRepositoryCredential(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body providerauth.RepositoryCredentialRequest
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	if providerauth.ValidateRequest(body) != nil || body.Authority.OrganizationID != principal.OrganizationID {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "repository authorization request is invalid")
		return
	}
	authorization, err := s.store.AuthorizeRepositoryCredential(request.Context(), principal.OrganizationID, principal.Subject, body, s.clock().UTC())
	if errors.Is(err, postgres.ErrCredentialNotAuthorized) {
		writeAPIError(writer, request, http.StatusForbidden, "not_authorized", "repository credential authority is not active")
		return
	}
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, authorization)
}

func (s *Server) recordRepositoryCredentialIssued(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	now := s.clock().UTC()
	var body providerauth.RepositoryCredentialIssuance
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	if providerauth.ValidateIssuance(body, now) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "repository credential issuance is invalid")
		return
	}
	if err := s.store.RecordRepositoryCredentialIssued(request.Context(), principal.OrganizationID, principal.Subject, body, now); err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (s *Server) recordRepositoryCredentialNotIssued(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body providerauth.RepositoryCredentialNonIssuance
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	if providerauth.ValidateNonIssuance(body) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "repository credential non-issuance is invalid")
		return
	}
	if err := s.store.RecordRepositoryCredentialNotIssued(request.Context(), principal.OrganizationID, principal.Subject, body, s.clock().UTC()); err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (s *Server) confirmRepositoryCredentialCleanup(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body providerauth.RepositoryCredentialCleanup
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	if providerauth.ValidateCleanup(body) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "repository credential cleanup is invalid")
		return
	}
	if err := s.store.ConfirmRepositoryCredentialCleanup(request.Context(), principal.OrganizationID, principal.Subject, body, s.clock().UTC()); err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (s *Server) authorizeRepositoryCredentialCleanup(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body providerauth.RepositoryCredentialCleanup
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	if providerauth.ValidateCleanup(body) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "repository credential cleanup authority is invalid")
		return
	}
	if err := s.store.AuthorizeRepositoryCredentialCleanup(request.Context(), principal.OrganizationID, principal.Subject, body, s.clock().UTC()); err != nil {
		if errors.Is(err, postgres.ErrCredentialNotAuthorized) {
			writeAPIError(writer, request, http.StatusForbidden, "not_authorized", "repository credential cleanup is not authorized")
			return
		}
		s.writeStoreError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (s *Server) authorizeCollectorCredential(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	now := s.clock().UTC()
	var body discovery.CollectorCredentialAuthorization
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	if body.SchemaVersion != discovery.CollectorAuthoritySchemaVersion ||
		discovery.ValidateCollectorAuthority(body.Authority, now) != nil ||
		body.Authority.OrganizationID != principal.OrganizationID {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "collector authorization request is invalid")
		return
	}
	authorization, err := s.store.AuthorizeCollectorCredential(request.Context(), principal.OrganizationID, principal.Subject, body, now)
	if errors.Is(err, postgres.ErrCredentialNotAuthorized) {
		writeAPIError(writer, request, http.StatusForbidden, "not_authorized", "collector credential authority is not active")
		return
	}
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, authorization)
}

func (s *Server) recordCollectorCredentialIssued(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	now := s.clock().UTC()
	var body discovery.CollectorCredentialIssuance
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	if discovery.ValidateCollectorCredentialIssuance(body, now) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "collector credential issuance is invalid")
		return
	}
	if err := s.store.RecordCollectorCredentialIssued(request.Context(), principal.OrganizationID, principal.Subject, body, now); err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (s *Server) recordCollectorCredentialNotIssued(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body discovery.CollectorCredentialNonIssuance
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	if discovery.ValidateCollectorCredentialNonIssuance(body) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "collector credential non-issuance is invalid")
		return
	}
	if err := s.store.RecordCollectorCredentialNotIssued(request.Context(), principal.OrganizationID, principal.Subject, body, s.clock().UTC()); err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (s *Server) authorizeCollectorCredentialCleanup(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body discovery.CollectorCredentialCleanup
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	if discovery.ValidateCollectorCredentialCleanup(body) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "collector credential cleanup authority is invalid")
		return
	}
	if err := s.store.AuthorizeCollectorCredentialCleanup(request.Context(), principal.OrganizationID, principal.Subject, body, s.clock().UTC()); err != nil {
		if errors.Is(err, postgres.ErrCredentialNotAuthorized) {
			writeAPIError(writer, request, http.StatusForbidden, "not_authorized", "collector credential cleanup is not authorized")
			return
		}
		s.writeStoreError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (s *Server) confirmCollectorCredentialCleanup(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body discovery.CollectorCredentialCleanup
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	if discovery.ValidateCollectorCredentialCleanup(body) != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "collector credential cleanup is invalid")
		return
	}
	if err := s.store.ConfirmCollectorCredentialCleanup(request.Context(), principal.OrganizationID, principal.Subject, body, s.clock().UTC()); err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (s *Server) heartbeatLease(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var body struct {
		JobID        string `json:"job_id"`
		LeaseAttempt uint64 `json:"lease_attempt"`
		TTLSeconds   int    `json:"ttl_seconds"`
	}
	if err := s.decodeJSON(writer, request, &body); err != nil {
		return
	}
	if body.TTLSeconds < 30 || body.TTLSeconds > 3600 {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "ttl_seconds must be between 30 and 3600")
		return
	}
	heartbeat, err := s.store.RenewLease(request.Context(), principal.OrganizationID, principal.Subject, body.JobID,
		request.PathValue("lease_id"), body.LeaseAttempt, s.clock().UTC(), time.Duration(body.TTLSeconds)*time.Second)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, heartbeat)
}

func (s *Server) reportJobFailure(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	var report execution.JobFailureReport
	if err := s.decodeJSON(writer, request, &report); err != nil {
		return
	}
	if err := execution.ValidateJobFailureReport(report); err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "failure report must use documented identifiers and classifications")
		return
	}
	decision, err := s.store.ReportJobFailure(request.Context(), principal.OrganizationID, principal.Subject, report,
		s.clock().UTC(), s.maxJobAttempts)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, decision)
}

func (s *Server) acceptResult(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	body, err := s.readBody(writer, request)
	if err != nil {
		return
	}
	submission, err := execution.ParseResultSubmission(body)
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "result submission is invalid")
		return
	}
	if submission.Envelope.OrganizationID != principal.OrganizationID || submission.Envelope.Runner.ID != principal.Subject {
		writeAPIError(writer, request, http.StatusForbidden, "forbidden", "result tenant or runner does not match the authenticated principal")
		return
	}
	decision, err := s.store.AcceptResult(request.Context(), principal.OrganizationID, submission, s.clock().UTC(), s.compatibility)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	s.writeAcceptanceResponse(writer, decision)
}

func (s *Server) acceptHybridResult(writer http.ResponseWriter, request *http.Request) {
	principal := principalFrom(request)
	body, err := s.readBody(writer, request)
	if err != nil {
		return
	}
	submission, err := execution.ParseHybridResultSubmission(body)
	if err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "hybrid result submission is invalid")
		return
	}
	if submission.Envelope.OrganizationID != principal.OrganizationID || submission.Envelope.Runner.ID != principal.Subject {
		writeAPIError(writer, request, http.StatusForbidden, "forbidden", "result tenant or runner does not match the authenticated principal")
		return
	}
	decision, err := s.store.AcceptHybridResult(request.Context(), principal.OrganizationID, submission, s.clock().UTC(), s.compatibility)
	if err != nil {
		s.writeStoreError(writer, request, err)
		return
	}
	s.writeAcceptanceResponse(writer, decision)
}

func (s *Server) writeAcceptanceResponse(writer http.ResponseWriter, decision execution.AcceptanceDecision) {
	receipt := decision.Receipt
	view := receiptView{
		JobID: receipt.JobID, OrganizationID: receipt.OrganizationID, RunnerID: receipt.RunnerID,
		LeaseID: receipt.LeaseID, LeaseAttempt: receipt.LeaseAttempt, IdempotencyKey: receipt.IdempotencyKey,
		SubmissionDigest: receipt.SubmissionDigest, EnvelopeDigest: receipt.EnvelopeDigest, Outcome: receipt.Outcome,
		SignatureProfile: receipt.SignatureProfile, KeyID: receipt.KeyID, AcceptedAt: receipt.AcceptedAt,
	}
	if receipt.SignatureProfile == execution.HybridSignatureProfile {
		view.Signers = receipt.Signers[:]
	}
	writeJSON(writer, http.StatusOK, acceptanceResponse{Status: decision.Status, Receipt: view})
}

func (s *Server) decodeJSON(writer http.ResponseWriter, request *http.Request, target any) error {
	body, err := s.readBody(writer, request)
	if err != nil {
		return err
	}
	return s.decodeJSONBody(writer, request, body, target)
}

func (s *Server) decodeUniqueJSON(writer http.ResponseWriter, request *http.Request, target any, maxBytes, maxDepth, maxTokens int) error {
	body, err := s.readBody(writer, request)
	if err != nil {
		return err
	}
	if err := jsonbound.Validate(body, maxBytes, maxDepth, maxTokens); err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "request JSON is ambiguous or unbounded")
		return err
	}
	return s.decodeJSONBody(writer, request, body, target)
}

func (s *Server) decodeJSONBody(writer http.ResponseWriter, request *http.Request, body []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "request body must be valid JSON with only documented fields")
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "request body must contain exactly one JSON value")
		return errors.New("multiple JSON values")
	}
	return nil
}

func (s *Server) readBody(writer http.ResponseWriter, request *http.Request) ([]byte, error) {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeAPIError(writer, request, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return nil, errors.New("unsupported media type")
	}
	limited := http.MaxBytesReader(writer, request.Body, s.maxBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var sizeError *http.MaxBytesError
		if errors.As(err, &sizeError) {
			writeAPIError(writer, request, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the configured limit")
		} else {
			writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "request body could not be read")
		}
		return nil, err
	}
	if len(body) == 0 {
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "request body is required")
		return nil, errors.New("empty request body")
	}
	return body, nil
}

func (s *Server) writeStoreError(writer http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, postgres.ErrNoScanIntentAvailable):
		writeAPIError(writer, request, http.StatusNotFound, "no_pending_intent", "no pending scan intent is available")
	case errors.Is(err, postgres.ErrNoLifecycleTransitionAvailable):
		writeAPIError(writer, request, http.StatusNotFound, "no_lifecycle_transition", "no discovery lifecycle transition is due")
	case errors.Is(err, discovery.ErrNoCollectorRunAvailable):
		writeAPIError(writer, request, http.StatusNotFound, "no_collector_run", "no governed collector run is available")
	case errors.Is(err, discovery.ErrAssetRetired):
		writeAPIError(writer, request, http.StatusConflict, "asset_retired", "the governed asset is retired")
	case errors.Is(err, postgres.ErrDispatchRetryScheduled):
		writeAPIError(writer, request, http.StatusServiceUnavailable, "dispatch_retry_scheduled", "dispatch failed closed and a bounded retry was scheduled")
	case errors.Is(err, postgres.ErrNotFound):
		writeAPIError(writer, request, http.StatusNotFound, "not_found", "the requested resource was not found")
	case errors.Is(err, postgres.ErrConflict):
		writeAPIError(writer, request, http.StatusConflict, "conflict", "the requested change conflicts with existing state")
	case errors.Is(err, postgres.ErrRunnerNotReady):
		writeAPIError(writer, request, http.StatusConflict, "runner_not_ready", "runner does not have the requested active hybrid verification-key pair")
	case errors.Is(err, postgres.ErrInvalidInput):
		writeAPIError(writer, request, http.StatusBadRequest, "invalid_request", "the request failed deterministic validation")
	case errors.Is(err, context.DeadlineExceeded):
		writeAPIError(writer, request, http.StatusGatewayTimeout, "deadline_exceeded", "the request deadline was exceeded")
	default:
		writeAPIError(writer, request, http.StatusInternalServerError, "internal_error", "the request could not be completed")
	}
}

func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestID, err := randomID("req-")
		if err != nil {
			http.Error(writer, "internal error", http.StatusInternalServerError)
			return
		}
		writer.Header().Set("X-Request-ID", requestID)
		next.ServeHTTP(writer, request.WithContext(context.WithValue(request.Context(), requestIDContextKey{}, requestID)))
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		writer.Header().Set("Referrer-Policy", "no-referrer")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(writer, request)
	})
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func writeAPIError(writer http.ResponseWriter, request *http.Request, status int, code, message string) {
	requestID, _ := request.Context().Value(requestIDContextKey{}).(string)
	writeJSON(writer, status, map[string]any{"error": map[string]string{"code": code, "message": message}, "request_id": requestID})
}

func randomID(prefix string) (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("control plane: generate identifier: %w", err)
	}
	return prefix + hex.EncodeToString(value[:]), nil
}
