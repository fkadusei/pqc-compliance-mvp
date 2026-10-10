//go:build postgres_integration && github_collector_integration && github_worker_integration

package controlplane_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/appsigning"
	"github.com/example/pqcscan/internal/controlplane"
	"github.com/example/pqcscan/internal/credentialbroker"
	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/dispatch"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/providerauth"
	"github.com/example/pqcscan/internal/storage/postgres"
	workerengine "github.com/example/pqcscan/internal/worker"
)

const liveWorkerExpectedCommitEnvironment = "PQC_GITHUB_EXPECTED_COMMIT"

func TestLiveGovernedGitHubWorkerRun(t *testing.T) {
	adminDSN := requiredLiveCollectorEnvironment(t, "PQC_POSTGRES_ADMIN_TEST_DSN")
	appDSN := requiredLiveCollectorEnvironment(t, "PQC_POSTGRES_APP_TEST_DSN")
	region := requiredLiveCollectorEnvironment(t, liveCollectorRegionEnvironment)
	keyARN := requiredLiveCollectorEnvironment(t, liveCollectorKeyEnvironment)
	fingerprint := requiredLiveCollectorEnvironment(t, liveCollectorFingerprintEnvironment)
	clientID := requiredLiveCollectorEnvironment(t, liveCollectorClientIDEnvironment)
	installationID := requiredLiveCollectorInt64(t, liveCollectorInstallationEnvironment)
	providerRepositoryID := requiredLiveCollectorInt64(t, liveCollectorRepositoryIDEnvironment)
	repositoryFullName := requiredLiveCollectorEnvironment(t, liveCollectorRepositoryEnvironment)
	expectedCommit := requiredLiveCollectorEnvironment(t, liveWorkerExpectedCommitEnvironment)
	if len(expectedCommit) != 40 || strings.ToLower(expectedCommit) != expectedCommit || !isLowerHex(expectedCommit) {
		t.Fatal("PQC_GITHUB_EXPECTED_COMMIT must be one lowercase SHA-1 Git object identity")
	}
	repositoryParts := strings.Split(repositoryFullName, "/")
	if len(repositoryParts) != 2 || repositoryParts[0] == "" || repositoryParts[1] == "" {
		t.Fatal("PQC_GITHUB_REPOSITORY_FULL_NAME is outside reviewed bounds")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	adminDB := openLiveCollectorDatabase(t, ctx, adminDSN)
	t.Cleanup(func() { adminDB.Close() })
	if err := postgres.ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openLiveCollectorDatabase(t, ctx, appDSN)
	t.Cleanup(func() { appDB.Close() })
	store := creationLiveStore(t, ctx, appDB)
	organizationID := fmt.Sprintf("github-worker-live-%d", time.Now().UnixNano())
	t.Cleanup(func() { cleanupLiveCollectorOrganization(t, adminDB, organizationID) })
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "GitHub Worker Live Qualification"}); err != nil {
		t.Fatal(err)
	}
	profile := liveCollectorPolicyProfile(organizationID, now)
	if _, err := store.RegisterPolicyProfile(ctx, organizationID, "admin-live", profile); err != nil {
		t.Fatal(err)
	}
	assetID := "github-worker-live-fixture"
	asset := execution.AssetContext{ID: assetID, Name: "GitHub Worker Live Qualification Fixture", Type: "repository", Platform: "GitHub",
		Owner: execution.OwnerSnapshot{DirectoryID: "custodian-live", Name: "Qualification Custodian",
			Email: "qualification@example.invalid", Team: "Platform Security"}}
	if err := store.UpsertAsset(ctx, organizationID, "admin-live", asset); err != nil {
		t.Fatal(err)
	}
	integrationID := "github-live-qualification"
	digest := "sha256:" + strings.Repeat("a", 64)
	dispatchConfig := dispatch.Config{SchemaVersion: dispatch.ConfigSchemaVersion, AssetID: assetID, Version: 1, Enabled: true,
		Repository: dispatch.RepositoryAuthority{IntegrationID: integrationID, RepositoryID: repositoryFullName, Ref: "refs/heads/main"},
		Policy:     dispatch.PolicySelection{ProfileID: profile.ID, ProfileVersion: profile.Version},
		Ruleset:    execution.RulesetRef{Name: "pqcscan-default", Version: "1.0.0", Digest: digest},
		Evidence:   execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}, ExecutionMode: execution.ExecutionManaged,
		EngineVersion: app.Version, ReportSchemaVersion: engine.ReportSchemaVersion, DeadlineSeconds: 900}
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-live", dispatchConfig); err != nil {
		t.Fatal(err)
	}
	lifecycle := discovery.LifecycleConfig{SchemaVersion: discovery.LifecycleConfigSchemaVersion, AssetID: assetID, Version: 1,
		SourceKind: discovery.SourceRepositoryCollector, IntegrationID: integrationID, ScopeID: "github-worker-live-main",
		CadenceSeconds: 3600, StaleAfterSeconds: 7200, MissingAfterSeconds: 21600}
	if _, err := store.RegisterDiscoveryLifecycleConfig(ctx, organizationID, "admin-live", lifecycle); err != nil {
		t.Fatal(err)
	}
	authority, err := store.LeaseNextCollectorRun(ctx, organizationID, "collector-seed", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	observedAt := time.Now().UTC()
	observation := discovery.Observation{SchemaVersion: discovery.ObservationSchemaVersion, ObservationID: authority.RunID,
		OrganizationID: organizationID, AssetID: assetID,
		Source:     discovery.ObservationSource{Kind: discovery.SourceRepositoryCollector, IntegrationID: integrationID, DeliveryID: authority.RunID},
		Target:     discovery.RepositoryTarget{Kind: "repository", RepositoryID: repositoryFullName, Ref: "refs/heads/main", CommitSHA: expectedCommit},
		ObservedAt: observedAt}
	if _, err := store.AcceptCollectorObservation(ctx, organizationID, authority.CollectorID, authority.RunID, observation, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	collectorOutcome := discovery.CollectorRunOutcome{SchemaVersion: discovery.CollectorRunOutcomeSchemaVersion, RunID: authority.RunID,
		Coverage: discovery.CollectorCoverage{ScopeID: authority.ScopeID, State: discovery.CoverageComplete,
			ExpectedTargets: 1, ObservedTargets: 1}, CompletedAt: time.Now().UTC()}
	if err := store.CompleteCollectorRun(ctx, organizationID, authority.CollectorID, collectorOutcome, collectorOutcome.CompletedAt); err != nil {
		t.Fatal(err)
	}
	dispatched, err := store.DispatchNextScanIntent(ctx, organizationID, time.Now().UTC())
	if err != nil || dispatched.State != dispatch.OutcomeJobCreated || dispatched.JobID == "" {
		t.Fatal("collector seed did not create the immutable worker job")
	}

	runnerID := "runner-live"
	var mlSeed [mldsa65.SeedSize]byte
	for index := range mlSeed {
		mlSeed[index] = byte(index + 31)
	}
	mlPublic, mlPrivate := mldsa65.NewKeyFromSeed(&mlSeed)
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x62}, ed25519.SeedSize))
	for _, key := range []execution.RunnerVerificationKey{
		{OrganizationID: organizationID, RunnerID: runnerID, KeyID: "ml-live-001", Algorithm: execution.SignatureMLDSA65,
			PublicKey: mlPublic.Bytes(), ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)},
		{OrganizationID: organizationID, RunnerID: runnerID, KeyID: "ed-live-001", Algorithm: execution.SignatureEd25519,
			PublicKey: edPrivate.Public().(ed25519.PublicKey), ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)},
	} {
		if err := store.RegisterRunnerKey(ctx, "admin-live", key); err != nil {
			t.Fatal(err)
		}
	}
	signer := workerengine.MemoryHybridSigner{MLKeyID: "ml-live-001", EdKeyID: "ed-live-001", MLPrivate: mlPrivate, EdPrivate: edPrivate}
	runnerToken := strings.Repeat("r", 40)
	brokerToken := strings.Repeat("b", 40)
	authenticator, err := controlplane.NewStaticAuthenticator([]controlplane.StaticCredential{
		{Token: runnerToken, Principal: controlplane.Principal{OrganizationID: organizationID, Subject: runnerID,
			Type: controlplane.PrincipalRunner, Roles: []string{controlplane.RoleRunner}}},
		{Token: brokerToken, Principal: controlplane.Principal{OrganizationID: organizationID, Subject: "broker-live",
			Type: controlplane.PrincipalCredentialBroker, Roles: []string{controlplane.RoleCredentialBroker}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	api, err := controlplane.NewServer(controlplane.Config{Authenticator: authenticator, Store: store, Clock: time.Now,
		Compatibility: execution.CompatibilityPolicy{ResultSchemaVersions: []string{execution.ResultSchemaVersion},
			ReportSchemaVersions: []string{engine.ReportSchemaVersion}, RunnerVersions: []string{app.Version}, MaxClockSkew: 30 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	apiServer := httptest.NewServer(api)
	defer apiServer.Close()
	httpControl, err := workerengine.NewHTTPControlPlane(workerengine.HTTPControlPlaneConfig{BaseURL: apiServer.URL,
		Client: &http.Client{Timeout: 15 * time.Second}, Authentication: workerengine.HTTPAuthenticationDevelopmentBearer,
		TokenSource: func(context.Context) (string, error) { return runnerToken, nil }, AllowPlaintextLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	control := &recordingWorkerControl{inner: httpControl}
	authorizer, err := credentialbroker.NewHTTPLeaseAuthorizer(credentialbroker.HTTPLeaseAuthorizerConfig{BaseURL: apiServer.URL,
		Client: &http.Client{Timeout: 15 * time.Second}, Authentication: credentialbroker.ControlPlaneAuthenticationDevelopmentBearer,
		TokenSource: func(context.Context) (string, error) { return brokerToken, nil }, AllowPlaintextLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	kmsSigner, err := appsigning.Build(ctx, appsigning.Config{Adapter: appsigning.AdapterAWSKMSImportedRSA,
		AWSKMS: &appsigning.AWSKMSConfig{Region: region, KeyARN: keyARN, PublicKeySHA256: fingerprint, OperationTimeoutSeconds: 15}})
	if err != nil {
		t.Fatal("build worker live KMS App signer")
	}
	jwtSource, err := credentialbroker.NewGitHubAppJWTSource(clientID, kmsSigner, time.Now)
	if err != nil {
		t.Fatal("build worker live GitHub JWT source")
	}
	trace := &liveWorkerGitHubTrace{base: http.DefaultTransport, expectedCommit: expectedCommit,
		expectedTokenPath:  fmt.Sprintf("/app/installations/%d/access_tokens", installationID),
		expectedRepoPrefix: "/repos/" + url.PathEscape(repositoryParts[0]) + "/" + url.PathEscape(repositoryParts[1])}
	providerClient := &http.Client{Timeout: 20 * time.Second, Transport: trace}
	tokenSource, err := credentialbroker.NewGitHubInstallationTokenSource(credentialbroker.GitHubInstallationTokenSourceConfig{
		BaseURL: liveCollectorAPIBaseURL, APIVersion: liveCollectorAPIVersion, Client: providerClient, JWTSource: jwtSource,
		Repositories: []credentialbroker.GitHubRepositoryGrant{{IntegrationID: integrationID, RepositoryID: repositoryFullName,
			InstallationID: installationID, ProviderRepositoryID: providerRepositoryID}}, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	audit := &liveWorkerAudit{}
	brokerHandler, err := credentialbroker.NewBrokerHandler(tokenSource, authorizer, audit, time.Now, 1)
	if err != nil {
		t.Fatal(err)
	}
	brokerServer := httptest.NewServer(brokerHandler)
	defer brokerServer.Close()
	brokerClient := &liveWorkerCredentialClient{baseURL: brokerServer.URL, client: &http.Client{Timeout: 15 * time.Second}}
	resources := workerengine.DefaultResourcePolicy()
	githubSource, err := workerengine.NewGitHubAPISource(workerengine.GitHubAPISourceConfig{BaseURL: liveCollectorAPIBaseURL,
		APIVersion: liveCollectorAPIVersion, Client: providerClient, Credentials: brokerClient,
		Repositories: []workerengine.GitHubRepository{{IntegrationID: integrationID, RepositoryID: repositoryFullName,
			Owner: repositoryParts[0], Name: repositoryParts[1]}}, Resources: resources, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	workspaceRoot := t.TempDir()
	if err := os.Chmod(workspaceRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	acquirer, err := workerengine.NewWorkspaceAcquirerWithPolicy(workspaceRoot, githubSource, resources)
	if err != nil {
		t.Fatal(err)
	}
	outboxRoot := filepath.Join(t.TempDir(), "outbox")
	outbox, err := workerengine.NewFileOutboxWithPolicy(outboxRoot, resources)
	if err != nil {
		t.Fatal(err)
	}
	scanEngine, err := engine.NewDefault(app.Version)
	if err != nil {
		t.Fatal(err)
	}
	var ids atomic.Uint64
	runner, err := workerengine.New(workerengine.Config{RunnerID: runnerID, Version: app.Version, Mode: execution.ExecutionManaged,
		LeaseTTL: 5 * time.Minute, HeartbeatInterval: time.Second, Resources: resources, Now: time.Now,
		NewID: func() (string, error) { return fmt.Sprintf("%032x", ids.Add(1)), nil }, Control: control,
		Acquirer: acquirer, Engine: scanEngine, Signer: signer, Outbox: outbox})
	if err != nil {
		t.Fatal(err)
	}
	result, err := runner.RunOnce(ctx)
	if err != nil || result.Status != execution.AcceptanceNew || result.JobID != dispatched.JobID || result.Receipt.JobID != dispatched.JobID {
		t.Fatalf("live worker result status=%s job=%s error=%v", result.Status, result.JobID, err)
	}
	grant := control.grant()
	if grant == nil || grant.Job.JobID != dispatched.JobID || grant.Job.Target.Repository == nil ||
		grant.Job.Target.Repository.CommitSHA != expectedCommit {
		t.Fatal("live worker did not retain the collector-created immutable job")
	}
	if status := replayWorkerCredentialRequest(t, brokerServer.URL, *grant); status != http.StatusForbidden {
		t.Fatalf("completed live worker job obtained another provider credential: HTTP %d", status)
	}
	if audit.count() != 1 {
		t.Fatal("live worker broker audit did not record exactly one issuance")
	}
	events := trace.snapshot()
	if err := validateLiveWorkerGitHubTrace(events); err != nil {
		t.Fatal("live worker GitHub trace left the exact token/commit/tree/blob/revoke path")
	}
	rows, err := adminDB.QueryContext(ctx, `SELECT event_type,credential_fingerprint IS NOT NULL,
		row_to_json(repository_credential_revocation_events)::text LIKE '%ghs_%'
		FROM repository_credential_revocation_events WHERE organization_id=$1 AND job_id=$2
		ORDER BY event_sequence`, organizationID, dispatched.JobID)
	if err != nil {
		t.Fatal(err)
	}
	var credentialLifecycle []string
	for rows.Next() {
		var eventType string
		var hasFingerprint, hasTokenCanary bool
		if err := rows.Scan(&eventType, &hasFingerprint, &hasTokenCanary); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if hasTokenCanary || eventType == "AUTHORIZED" && hasFingerprint || eventType != "AUTHORIZED" && !hasFingerprint {
			rows.Close()
			t.Fatal("live worker credential lifecycle stored secret or invalid fingerprint state")
		}
		credentialLifecycle = append(credentialLifecycle, eventType)
	}
	if err := rows.Close(); err != nil || !slices.Equal(credentialLifecycle, []string{"AUTHORIZED", "ISSUED", "CLEANUP_CONFIRMED"}) {
		t.Fatalf("live worker credential lifecycle=%v error=%v", credentialLifecycle, err)
	}
	pending, err := outbox.Pending(ctx)
	if err != nil || len(pending) != 0 {
		t.Fatal("accepted live worker result remained in the outbox")
	}
	entries, err := os.ReadDir(workspaceRoot)
	if err != nil || len(entries) != 0 {
		t.Fatal("live worker source workspace was not removed before result publication")
	}
	var submissionBody []byte
	if err := adminDB.QueryRowContext(ctx, `SELECT submission_json FROM scan_results WHERE organization_id=$1 AND job_id=$2`,
		organizationID, dispatched.JobID).Scan(&submissionBody); err != nil {
		t.Fatal(err)
	}
	submission, err := execution.ParseHybridResultSubmission(submissionBody)
	if err != nil || execution.ValidateResultForJob(grant.Job, submission.Envelope) != nil ||
		submission.Envelope.Target.CommitSHA != expectedCommit || submission.Envelope.Report.SchemaVersion != engine.ReportSchemaVersion ||
		submission.Envelope.Report.Coverage.FilesDiscovered < 1 || strings.Contains(string(submissionBody), "-----BEGIN") {
		t.Fatal("persisted live worker result was invalid, incomplete, substituted, or contained private material")
	}
	trees, blobs := liveWorkerGitHubObjectCounts(events)
	t.Logf("GitHub request_ids issue=%s commit=%s revoke=%s trees=%d blobs=%d",
		events[0].requestID, events[1].requestID, events[len(events)-1].requestID, trees, blobs)
	t.Logf("accepted job=%s commit=%s posture=%s findings=%d files=%d", dispatched.JobID, expectedCommit,
		submission.Envelope.Report.Status, len(submission.Envelope.Report.Findings), submission.Envelope.Report.Coverage.FilesDiscovered)
}

type recordingWorkerControl struct {
	inner workerengine.ControlPlane
	mu    sync.Mutex
	last  *workerengine.LeaseGrant
}

func (control *recordingWorkerControl) Lease(ctx context.Context, request workerengine.LeaseRequest) (*workerengine.LeaseGrant, error) {
	grant, err := control.inner.Lease(ctx, request)
	if grant != nil {
		copyValue := *grant
		control.mu.Lock()
		control.last = &copyValue
		control.mu.Unlock()
	}
	return grant, err
}

func (control *recordingWorkerControl) Heartbeat(ctx context.Context, request workerengine.HeartbeatRequest) (execution.LeaseHeartbeat, error) {
	return control.inner.Heartbeat(ctx, request)
}

func (control *recordingWorkerControl) ResolvePolicy(ctx context.Context, grant workerengine.LeaseGrant) (execution.LeasedPolicy, error) {
	return control.inner.ResolvePolicy(ctx, grant)
}

func (control *recordingWorkerControl) ReportFailure(ctx context.Context, report execution.JobFailureReport) (execution.JobFailureDecision, error) {
	return control.inner.ReportFailure(ctx, report)
}

func (control *recordingWorkerControl) Submit(ctx context.Context, submission execution.HybridResultSubmission) (execution.AcceptanceDecision, error) {
	return control.inner.Submit(ctx, submission)
}

func (control *recordingWorkerControl) grant() *workerengine.LeaseGrant {
	control.mu.Lock()
	defer control.mu.Unlock()
	if control.last == nil {
		return nil
	}
	copyValue := *control.last
	return &copyValue
}

type liveWorkerCredentialClient struct {
	baseURL string
	client  *http.Client
}

func (client *liveWorkerCredentialClient) Credential(ctx context.Context,
	requestValue providerauth.RepositoryCredentialRequest) (providerauth.ShortLivedCredential, error) {
	body, err := json.Marshal(requestValue)
	if err != nil {
		return providerauth.ShortLivedCredential{}, errors.New("live worker credential request unavailable")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.baseURL+"/v1/repository-credentials", bytes.NewReader(body))
	if err != nil {
		return providerauth.ShortLivedCredential{}, errors.New("live worker credential request unavailable")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.client.Do(request)
	if err != nil {
		return providerauth.ShortLivedCredential{}, errors.New("live worker credential request unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return providerauth.ShortLivedCredential{}, errors.New("live worker credential request denied")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return providerauth.ShortLivedCredential{}, errors.New("live worker credential response invalid")
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, 16<<10))
	if err != nil || len(encoded) >= 16<<10 {
		return providerauth.ShortLivedCredential{}, errors.New("live worker credential response invalid")
	}
	var credential providerauth.ShortLivedCredential
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credential); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		providerauth.ValidateCredential(credential, time.Now().UTC()) != nil {
		return providerauth.ShortLivedCredential{}, errors.New("live worker credential response invalid")
	}
	return credential, nil
}

func (client *liveWorkerCredentialClient) ConfirmCredentialCleanup(ctx context.Context, credential providerauth.ShortLivedCredential) error {
	value := providerauth.RepositoryCredentialCleanupRequest{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: credential.CredentialID, AccessToken: credential.AccessToken}
	body, err := json.Marshal(value)
	if err != nil {
		return errors.New("live worker credential cleanup unavailable")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.baseURL+"/v1/repository-credential-cleanups", bytes.NewReader(body))
	if err != nil {
		return errors.New("live worker credential cleanup unavailable")
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.client.Do(request)
	if err != nil {
		return errors.New("live worker credential cleanup unavailable")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode != http.StatusNoContent {
		return errors.New("live worker credential cleanup denied")
	}
	return nil
}

type liveWorkerAudit struct {
	mu     sync.Mutex
	events []credentialbroker.AuditEvent
}

func (audit *liveWorkerAudit) Record(_ context.Context, event credentialbroker.AuditEvent) error {
	audit.mu.Lock()
	defer audit.mu.Unlock()
	audit.events = append(audit.events, event)
	return nil
}

func (audit *liveWorkerAudit) count() int {
	audit.mu.Lock()
	defer audit.mu.Unlock()
	return len(audit.events)
}

type liveWorkerGitHubEvent struct {
	operation string
	requestID string
	status    int
}

type liveWorkerGitHubTrace struct {
	base               http.RoundTripper
	expectedTokenPath  string
	expectedRepoPrefix string
	expectedCommit     string
	mu                 sync.Mutex
	events             []liveWorkerGitHubEvent
}

func (trace *liveWorkerGitHubTrace) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := trace.base.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	operation := "unexpected"
	switch {
	case request.Method == http.MethodPost && request.URL.Path == trace.expectedTokenPath:
		operation = "installation_token_issue"
	case request.Method == http.MethodGet && request.URL.Path == trace.expectedRepoPrefix+"/git/commits/"+trace.expectedCommit:
		operation = "commit"
	case request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, trace.expectedRepoPrefix+"/git/trees/"):
		operation = "tree"
	case request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, trace.expectedRepoPrefix+"/git/blobs/"):
		operation = "blob"
	case request.Method == http.MethodDelete && request.URL.Path == "/installation/token":
		operation = "installation_token_revoke"
	}
	trace.mu.Lock()
	trace.events = append(trace.events, liveWorkerGitHubEvent{operation: operation,
		requestID: strings.TrimSpace(response.Header.Get("X-GitHub-Request-Id")), status: response.StatusCode})
	trace.mu.Unlock()
	return response, nil
}

func (trace *liveWorkerGitHubTrace) snapshot() []liveWorkerGitHubEvent {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	return append([]liveWorkerGitHubEvent(nil), trace.events...)
}

func validateLiveWorkerGitHubTrace(events []liveWorkerGitHubEvent) error {
	if len(events) < 5 || events[0].operation != "installation_token_issue" || events[0].status != http.StatusCreated ||
		events[1].operation != "commit" || events[1].status != http.StatusOK ||
		events[len(events)-1].operation != "installation_token_revoke" || events[len(events)-1].status != http.StatusNoContent {
		return errors.New("live worker GitHub trace has an invalid lifecycle")
	}
	for _, event := range events {
		if !liveCollectorRequestIDPattern.MatchString(event.requestID) || event.operation == "unexpected" {
			return errors.New("live worker GitHub trace has an invalid request identity or operation")
		}
	}
	trees, blobs := liveWorkerGitHubObjectCounts(events)
	if trees < 1 || blobs < 1 {
		return errors.New("live worker GitHub trace did not materialize a bounded repository")
	}
	return nil
}

func liveWorkerGitHubObjectCounts(events []liveWorkerGitHubEvent) (trees, blobs int) {
	for _, event := range events {
		switch event.operation {
		case "tree":
			trees++
		case "blob":
			blobs++
		}
	}
	return trees, blobs
}

func replayWorkerCredentialRequest(t *testing.T, baseURL string, grant workerengine.LeaseGrant) int {
	t.Helper()
	target := grant.Job.Target.Repository
	requestValue := providerauth.RepositoryCredentialRequest{SchemaVersion: providerauth.RepositoryCredentialRequestSchemaVersion,
		Provider: providerauth.ProviderGitHub, IntegrationID: target.IntegrationID, RepositoryID: target.RepositoryID,
		Permission: providerauth.PermissionReadRepositoryContents,
		Authority: providerauth.RepositoryAuthority{OrganizationID: grant.Job.OrganizationID, RunnerID: grant.Lease.RunnerID,
			JobID: grant.Job.JobID, LeaseID: grant.Lease.ID, LeaseAttempt: grant.Lease.Attempt,
			CommitSHA: target.CommitSHA, AcquisitionGrant: grant.AcquisitionGrant}}
	body, err := json.Marshal(requestValue)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/v1/repository-credentials", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	return response.StatusCode
}

func isLowerHex(value string) bool {
	for _, character := range value {
		if character < '0' || character > '9' {
			if character < 'a' || character > 'f' {
				return false
			}
		}
	}
	return true
}

var _ workerengine.ControlPlane = (*recordingWorkerControl)(nil)
var _ providerauth.RepositoryCredentialSource = (*liveWorkerCredentialClient)(nil)
var _ providerauth.RepositoryCredentialCleanupSource = (*liveWorkerCredentialClient)(nil)
var _ credentialbroker.AuditSink = (*liveWorkerAudit)(nil)
