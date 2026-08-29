//go:build postgres_integration && github_collector_integration

package controlplane_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/appsigning"
	collectorworker "github.com/example/pqcscan/internal/collector"
	"github.com/example/pqcscan/internal/controlplane"
	"github.com/example/pqcscan/internal/credentialbroker"
	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/dispatch"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/storage/postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
)

const (
	liveCollectorRegionEnvironment       = "PQC_AWS_REGION"
	liveCollectorKeyEnvironment          = "PQC_AWS_KMS_GITHUB_APP_KEY_ARN"
	liveCollectorFingerprintEnvironment  = "PQC_GITHUB_APP_PUBLIC_KEY_SHA256"
	liveCollectorClientIDEnvironment     = "PQC_GITHUB_APP_CLIENT_ID"
	liveCollectorInstallationEnvironment = "PQC_GITHUB_INSTALLATION_ID"
	liveCollectorRepositoryIDEnvironment = "PQC_GITHUB_REPOSITORY_ID"
	liveCollectorRepositoryEnvironment   = "PQC_GITHUB_REPOSITORY_FULL_NAME"
	liveCollectorAPIBaseURL              = "https://api.github.com"
	liveCollectorAPIVersion              = "2026-03-10"
)

var liveCollectorRequestIDPattern = regexp.MustCompile(`^[\x21-\x7e]{1,128}$`)

func TestLiveGovernedGitHubCollectorRun(t *testing.T) {
	adminDSN := requiredLiveCollectorEnvironment(t, "PQC_POSTGRES_ADMIN_TEST_DSN")
	appDSN := requiredLiveCollectorEnvironment(t, "PQC_POSTGRES_APP_TEST_DSN")
	region := requiredLiveCollectorEnvironment(t, liveCollectorRegionEnvironment)
	keyARN := requiredLiveCollectorEnvironment(t, liveCollectorKeyEnvironment)
	fingerprint := requiredLiveCollectorEnvironment(t, liveCollectorFingerprintEnvironment)
	clientID := requiredLiveCollectorEnvironment(t, liveCollectorClientIDEnvironment)
	installationID := requiredLiveCollectorInt64(t, liveCollectorInstallationEnvironment)
	providerRepositoryID := requiredLiveCollectorInt64(t, liveCollectorRepositoryIDEnvironment)
	repositoryFullName := requiredLiveCollectorEnvironment(t, liveCollectorRepositoryEnvironment)
	repositoryParts := strings.Split(repositoryFullName, "/")
	if len(repositoryParts) != 2 || repositoryParts[0] == "" || repositoryParts[1] == "" {
		t.Fatal("PQC_GITHUB_REPOSITORY_FULL_NAME is outside reviewed bounds")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	adminDB := openLiveCollectorDatabase(t, ctx, adminDSN)
	t.Cleanup(func() { adminDB.Close() })
	if err := postgres.ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openLiveCollectorDatabase(t, ctx, appDSN)
	t.Cleanup(func() { appDB.Close() })
	store, err := postgres.New(appDB)
	if err != nil {
		t.Fatal(err)
	}
	organizationID := fmt.Sprintf("github-live-%d", time.Now().UnixNano())
	t.Cleanup(func() { cleanupLiveCollectorOrganization(t, adminDB, organizationID) })
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "GitHub Live Qualification"}); err != nil {
		t.Fatal(err)
	}
	profile := liveCollectorPolicyProfile(organizationID, now)
	if _, err := store.RegisterPolicyProfile(ctx, organizationID, "admin-live", profile); err != nil {
		t.Fatal(err)
	}
	assetID := "github-live-fixture"
	asset := execution.AssetContext{ID: assetID, Name: "GitHub Live Qualification Fixture", Type: "repository", Platform: "GitHub",
		Owner: execution.OwnerSnapshot{DirectoryID: "custodian-live", Name: "Qualification Custodian",
			Email: "qualification@example.invalid", Team: "Platform Security"}}
	if err := store.UpsertAsset(ctx, organizationID, "admin-live", asset); err != nil {
		t.Fatal(err)
	}
	integrationID := "github-live-qualification"
	repositoryID := repositoryFullName
	digest := "sha256:" + strings.Repeat("a", 64)
	dispatchConfig := dispatch.Config{SchemaVersion: dispatch.ConfigSchemaVersion, AssetID: assetID, Version: 1, Enabled: true,
		Repository: dispatch.RepositoryAuthority{IntegrationID: integrationID, RepositoryID: repositoryID, Ref: "refs/heads/main"},
		Policy:     dispatch.PolicySelection{ProfileID: profile.ID, ProfileVersion: profile.Version},
		Ruleset:    execution.RulesetRef{Name: "pqcscan-default", Version: "1.0.0", Digest: digest},
		Evidence:   execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}, ExecutionMode: execution.ExecutionManaged,
		EngineVersion: app.Version, ReportSchemaVersion: "1.4.0", DeadlineSeconds: 900}
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-live", dispatchConfig); err != nil {
		t.Fatal(err)
	}
	lifecycle := discovery.LifecycleConfig{SchemaVersion: discovery.LifecycleConfigSchemaVersion, AssetID: assetID, Version: 1,
		SourceKind: discovery.SourceRepositoryCollector, IntegrationID: integrationID, ScopeID: "github-live-main",
		CadenceSeconds: 3600, StaleAfterSeconds: 7200, MissingAfterSeconds: 21600}
	if _, err := store.RegisterDiscoveryLifecycleConfig(ctx, organizationID, "admin-live", lifecycle); err != nil {
		t.Fatal(err)
	}

	collectorID := "collector-live"
	brokerID := "broker-live"
	collectorToken := strings.Repeat("c", 40)
	brokerToken := strings.Repeat("b", 40)
	authenticator, err := controlplane.NewStaticAuthenticator([]controlplane.StaticCredential{
		{Token: collectorToken, Principal: controlplane.Principal{OrganizationID: organizationID, Subject: collectorID,
			Type: controlplane.PrincipalRepositoryCollector, Roles: []string{controlplane.RoleRepositoryCollector}}},
		{Token: brokerToken, Principal: controlplane.Principal{OrganizationID: organizationID, Subject: brokerID,
			Type: controlplane.PrincipalCredentialBroker, Roles: []string{controlplane.RoleCredentialBroker}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	api, err := controlplane.NewServer(controlplane.Config{Authenticator: authenticator, Store: store, Clock: time.Now,
		Compatibility: execution.CompatibilityPolicy{ResultSchemaVersions: []string{execution.ResultSchemaVersion},
			ReportSchemaVersions: []string{"1.4.0"}, RunnerVersions: []string{app.Version}, MaxClockSkew: 30 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	apiServer := httptest.NewServer(api)
	defer apiServer.Close()
	control, err := collectorworker.NewHTTPControlPlane(collectorworker.HTTPControlPlaneConfig{BaseURL: apiServer.URL,
		ExpectedOrganizationID: organizationID, Client: &http.Client{Timeout: 10 * time.Second},
		Authentication: collectorworker.AuthenticationDevelopmentBearer,
		TokenSource:    func(context.Context) (string, error) { return collectorToken, nil }, AllowPlaintextLoopback: true, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	authorizer, err := credentialbroker.NewHTTPCollectorAuthorizer(credentialbroker.HTTPLeaseAuthorizerConfig{BaseURL: apiServer.URL,
		Client: &http.Client{Timeout: 10 * time.Second}, AllowPlaintextLoopback: true,
		Authentication: credentialbroker.ControlPlaneAuthenticationDevelopmentBearer,
		TokenSource:    func(context.Context) (string, error) { return brokerToken, nil }})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := appsigning.Build(ctx, appsigning.Config{Adapter: appsigning.AdapterAWSKMSImportedRSA,
		AWSKMS: &appsigning.AWSKMSConfig{Region: region, KeyARN: keyARN, PublicKeySHA256: fingerprint, OperationTimeoutSeconds: 15}})
	if err != nil {
		t.Fatal("build governed live KMS signer")
	}
	jwtSource, err := credentialbroker.NewGitHubAppJWTSource(clientID, signer, time.Now)
	if err != nil {
		t.Fatal("build governed live GitHub JWT source")
	}
	trace := &governedGitHubTrace{base: http.DefaultTransport,
		expectedTokenPath: fmt.Sprintf("/app/installations/%d/access_tokens", installationID),
		expectedRefPath: "/repos/" + url.PathEscape(repositoryParts[0]) + "/" + url.PathEscape(repositoryParts[1]) +
			"/git/ref/heads/main"}
	providerClient := &http.Client{Timeout: 15 * time.Second, Transport: trace}
	tokenSource, err := credentialbroker.NewGitHubInstallationTokenSource(credentialbroker.GitHubInstallationTokenSourceConfig{
		BaseURL: liveCollectorAPIBaseURL, APIVersion: liveCollectorAPIVersion, Client: providerClient, JWTSource: jwtSource,
		Repositories: []credentialbroker.GitHubRepositoryGrant{{IntegrationID: integrationID, RepositoryID: repositoryID,
			InstallationID: installationID, ProviderRepositoryID: providerRepositoryID}}, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := credentialbroker.NewGitHubCollectorCredentialIssuer(tokenSource)
	if err != nil {
		t.Fatal(err)
	}
	audit := &governedCollectorAudit{}
	brokerHandler, err := credentialbroker.NewCollectorBrokerHandler(issuer, authorizer, audit,
		governedCollectorPeer{organizationID: organizationID, collectorID: collectorID}, time.Now, 1)
	if err != nil {
		t.Fatal(err)
	}
	brokerServer := httptest.NewServer(brokerHandler)
	defer brokerServer.Close()
	credentials, err := discovery.NewHTTPCollectorCredentialSource(discovery.HTTPCollectorCredentialSourceConfig{BaseURL: brokerServer.URL,
		Client: &http.Client{Timeout: 10 * time.Second}, AllowPlaintextLoopback: true, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	githubSource, err := discovery.NewGitHubRepositoryStateSource(discovery.GitHubRepositoryStateSourceConfig{
		BaseURL: liveCollectorAPIBaseURL, Client: providerClient, Credentials: credentials, Now: time.Now,
		Repositories: []discovery.GitHubCollectorRepository{{IntegrationID: integrationID, RepositoryID: repositoryID,
			Owner: repositoryParts[0], Name: repositoryParts[1]}}})
	if err != nil {
		t.Fatal(err)
	}
	repositoryCollector, err := discovery.NewRepositoryCollector(githubSource, control, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	recorder := &recordingLiveCollector{inner: repositoryCollector}
	runner, err := collectorworker.NewRunner(control, recorder)
	if err != nil {
		t.Fatal(err)
	}
	worked, err := runner.RunOnce(ctx)
	if err != nil || !worked || recorder.result.Coverage.State != discovery.CoverageComplete ||
		recorder.result.Acceptance == nil || recorder.result.Acceptance.Acceptance.Record.Observation.Target.CommitSHA == "" {
		t.Fatal("governed live collector run did not complete with durable normalized coverage")
	}
	inspection, err := store.GetCollectorRunInspection(ctx, organizationID, recorder.authority.RunID, time.Now().UTC())
	if err != nil || inspection.State != discovery.CollectorRunComplete {
		t.Fatal("governed live collector run did not close durably")
	}
	dispatched, err := store.DispatchNextScanIntent(ctx, organizationID, time.Now().UTC())
	if err != nil || dispatched.State != dispatch.OutcomeJobCreated || dispatched.JobID == "" {
		t.Fatal("governed live collector observation did not create an immutable scan job")
	}
	if status := replayCollectorCredentialRequest(t, brokerServer.URL, recorder.authority); status != http.StatusForbidden {
		t.Fatalf("completed governed run obtained another provider credential: HTTP %d", status)
	}
	events := trace.snapshot()
	if err := validateGovernedGitHubTrace(events); err != nil {
		t.Fatal("governed live GitHub trace was outside the exact issue/ref/revoke path")
	}
	rows, err := adminDB.QueryContext(ctx, `SELECT event_type,credential_fingerprint IS NOT NULL,
		row_to_json(collector_credential_revocation_events)::text LIKE '%ghs_%'
		FROM collector_credential_revocation_events WHERE organization_id=$1 AND run_id=$2
		ORDER BY event_sequence`, organizationID, recorder.authority.RunID)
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
			t.Fatal("live collector credential lifecycle stored secret or invalid fingerprint state")
		}
		credentialLifecycle = append(credentialLifecycle, eventType)
	}
	iterationErr := rows.Err()
	if err := rows.Close(); err != nil || iterationErr != nil || !slices.Equal(credentialLifecycle,
		[]string{"AUTHORIZED", "ISSUED", "CLEANUP_CONFIRMED"}) {
		t.Fatalf("live collector credential lifecycle=%v iteration_error=%v close_error=%v", credentialLifecycle, iterationErr, err)
	}
	if audit.count() != 1 {
		t.Fatal("governed live broker audit did not record exactly one issuance")
	}
	for _, event := range events {
		t.Logf("GitHub operation=%s status=%d request_id=%s", event.operation, event.status, event.requestID)
	}
	t.Logf("governed run_id=%s commit=%s scan_job=%s", recorder.authority.RunID,
		recorder.result.Acceptance.Acceptance.Record.Observation.Target.CommitSHA, dispatched.JobID)
}

type recordingLiveCollector struct {
	inner     collectorworker.Collector
	authority discovery.CollectorAuthority
	result    discovery.CollectorResult
}

func (collector *recordingLiveCollector) Collect(ctx context.Context, authority discovery.CollectorAuthority) (discovery.CollectorResult, error) {
	collector.authority = authority
	result, err := collector.inner.Collect(ctx, authority)
	collector.result = result
	return result, err
}

type governedCollectorPeer struct{ organizationID, collectorID string }

func (peer governedCollectorPeer) AuthenticateCollector(context.Context, *tls.ConnectionState) (string, string, error) {
	return peer.organizationID, peer.collectorID, nil
}

type governedCollectorAudit struct {
	mu     sync.Mutex
	events []credentialbroker.CollectorAuditEvent
}

func (audit *governedCollectorAudit) RecordCollector(_ context.Context, event credentialbroker.CollectorAuditEvent) error {
	audit.mu.Lock()
	defer audit.mu.Unlock()
	audit.events = append(audit.events, event)
	return nil
}

func (audit *governedCollectorAudit) count() int {
	audit.mu.Lock()
	defer audit.mu.Unlock()
	return len(audit.events)
}

type governedGitHubTraceEvent struct {
	operation string
	requestID string
	status    int
}

type governedGitHubTrace struct {
	base              http.RoundTripper
	expectedTokenPath string
	expectedRefPath   string
	mu                sync.Mutex
	events            []governedGitHubTraceEvent
}

func (trace *governedGitHubTrace) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := trace.base.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	operation := "unexpected"
	switch {
	case request.Method == http.MethodPost && request.URL.Path == trace.expectedTokenPath:
		operation = "installation_token_issue"
	case request.Method == http.MethodGet && request.URL.Path == trace.expectedRefPath:
		operation = "repository_ref"
	case request.Method == http.MethodDelete && request.URL.Path == "/installation/token":
		operation = "installation_token_revoke"
	}
	trace.mu.Lock()
	trace.events = append(trace.events, governedGitHubTraceEvent{operation: operation,
		requestID: strings.TrimSpace(response.Header.Get("X-GitHub-Request-Id")), status: response.StatusCode})
	trace.mu.Unlock()
	return response, nil
}

func (trace *governedGitHubTrace) snapshot() []governedGitHubTraceEvent {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	return append([]governedGitHubTraceEvent(nil), trace.events...)
}

func validateGovernedGitHubTrace(events []governedGitHubTraceEvent) error {
	if len(events) != 3 || events[0].operation != "installation_token_issue" || events[0].status != http.StatusCreated ||
		events[1].operation != "repository_ref" || events[1].status != http.StatusOK ||
		events[2].operation != "installation_token_revoke" || events[2].status != http.StatusNoContent {
		return errors.New("governed GitHub trace has an invalid lifecycle")
	}
	for _, event := range events {
		if !liveCollectorRequestIDPattern.MatchString(event.requestID) {
			return errors.New("governed GitHub trace has an invalid request identity")
		}
	}
	return nil
}

func replayCollectorCredentialRequest(t *testing.T, baseURL string, authority discovery.CollectorAuthority) int {
	t.Helper()
	body, err := json.Marshal(discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion,
		Authority: authority})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/v1/collector-repository-credentials", bytes.NewReader(body))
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

func liveCollectorPolicyProfile(organizationID string, now time.Time) policyprofile.Profile {
	expires := now.AddDate(1, 0, 0)
	return policyprofile.Profile{SchemaVersion: policyprofile.SchemaVersion, ID: organizationID + ".crypto-baseline", Version: "2026.1",
		Name: "GitHub live qualification baseline", Description: "Qualification-only deterministic policy profile.",
		Issuer: policyprofile.Issuer{ID: organizationID, Name: "GitHub Live Qualification", Type: policyprofile.AuthorityOrganization},
		Mode:   policyprofile.ModeEnforced, Jurisdictions: []string{"US"}, EffectiveAt: now.Add(-time.Hour), ExpiresAt: &expires,
		Source: policyprofile.Source{Title: "Qualification Policy", URI: "urn:pqcscan:github-live:policy", PublishedAt: now.Add(-2 * time.Hour)},
		Compatibility: policyprofile.Compatibility{EngineVersions: []string{app.Version}, JobSchemaVersions: []string{execution.JobSchemaVersion},
			ReportSchemaVersions: []string{"1.4.0"}},
		Rules: []policyprofile.Rule{{ID: "rsa-minimum", Title: "RSA minimum strength", Reference: "QUAL-1",
			Selector:    policyprofile.Selector{CryptoRules: []string{"rsa"}, Operations: []model.CryptoOperation{model.OperationSigning}},
			Requirement: policyprofile.Requirement{Kind: policyprofile.RequirementMinimumKeyBits, Minimum: 2048}, Violation: model.ComplianceDisallowed}}}
}

func requiredLiveCollectorEnvironment(t *testing.T, name string) string {
	t.Helper()
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" || value != os.Getenv(name) {
		t.Fatalf("%s is required for the explicit governed GitHub collector integration test", name)
	}
	return value
}

func requiredLiveCollectorInt64(t *testing.T, name string) int64 {
	t.Helper()
	value := requiredLiveCollectorEnvironment(t, name)
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < 1 {
		t.Fatalf("%s must be a positive integer", name)
	}
	return parsed
}

func openLiveCollectorDatabase(t *testing.T, ctx context.Context, dsn string) *sql.DB {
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

func cleanupLiveCollectorOrganization(t *testing.T, database *sql.DB, organizationID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Logf("live collector cleanup begin: %v", err)
		return
	}
	defer tx.Rollback()
	for _, statement := range []string{
		`DELETE FROM platform_component_heartbeats WHERE organization_id=$1`,
		`DELETE FROM discovery_ingress_rate_windows WHERE organization_id=$1`,
		`DELETE FROM webhook_secret_governance_events WHERE organization_id=$1`,
		`DELETE FROM result_receipts WHERE organization_id=$1`, `DELETE FROM scan_results WHERE organization_id=$1`,
		`DELETE FROM scan_job_failures WHERE organization_id=$1`, `DELETE FROM scan_leases WHERE organization_id=$1`,
		`DELETE FROM discovery_collector_run_recoveries WHERE organization_id=$1`,
		`DELETE FROM discovery_collector_run_outcomes WHERE organization_id=$1`,
		`DELETE FROM discovery_collector_run_authorities WHERE organization_id=$1`,
		`DELETE FROM discovery_lifecycle_events WHERE organization_id=$1`,
		`DELETE FROM discovery_dispatch_attempts WHERE organization_id=$1`,
		`DELETE FROM discovery_scan_dispatches WHERE organization_id=$1`, `DELETE FROM scan_jobs WHERE organization_id=$1`,
		`DELETE FROM discovery_scan_intents WHERE organization_id=$1`, `DELETE FROM asset_observations WHERE organization_id=$1`,
		`DELETE FROM evidence_imports WHERE organization_id=$1`, `DELETE FROM discovery_lifecycle_configs WHERE organization_id=$1`,
		`DELETE FROM discovery_dispatch_configs WHERE organization_id=$1`, `DELETE FROM policy_profiles WHERE organization_id=$1`,
		`DELETE FROM runner_keys WHERE organization_id=$1`, `DELETE FROM asset_relationships WHERE organization_id=$1`,
		`DELETE FROM asset_attribute_sets WHERE organization_id=$1`, `DELETE FROM assets WHERE organization_id=$1`,
		`DELETE FROM audit_events WHERE organization_id=$1`, `DELETE FROM organizations WHERE id=$1`,
	} {
		if _, err := tx.ExecContext(ctx, statement, organizationID); err != nil {
			t.Logf("live collector cleanup: %v", err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		t.Logf("live collector cleanup commit: %v", err)
	}
}
