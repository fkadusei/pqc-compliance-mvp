//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type providerRetentionOutcome struct {
	result providermanagement.RetentionResult
	err    error
}

type providerIngressOutcome struct {
	decision providermanagement.IngressDecision
	err      error
}

func TestPostgresProviderOperationsRateAndRetention(t *testing.T) {
	adminDSN, appDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if adminDSN == "" || appDSN == "" {
		t.Fatal("disposable database configuration required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	admin := openIntegrationDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openIntegrationDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := New(app)
	organizationID, _ := randomID("provider-operations-")
	defer cleanupIntegrationOrganization(t, admin, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Provider operations qualification"}); err != nil {
		t.Fatal(err)
	}
	provider, _ := managedUserTestProvider(t, store)
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	actor, password := activateManagedUserAdministratorFoundation(t, ctx, store, provider, organizationID, base)
	defer password.Destroy()
	at := base.Add(10 * time.Second)
	session := createProviderOperationsSession(t, ctx, store, organizationID, actor.ApplicationSubject,
		actor.RevocationVersion, at)

	admission, err := NewProductionProviderIngressAdmission(store, organizationID, 2, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		decision, err := admission.AdmitProviderIngress(ctx, session, providermanagement.IngressProviderTestStart, at)
		if err != nil || !decision.Allowed {
			t.Fatalf("admission %d decision=%+v error=%v", index, decision, err)
		}
	}
	decision, err := admission.AdmitProviderIngress(ctx, session, providermanagement.IngressProviderTestStart, at)
	if err != nil || decision.Allowed || decision.RetryAfter < time.Second || decision.RetryAfter > 10*time.Second {
		t.Fatalf("closed window decision=%+v error=%v", decision, err)
	}
	changedWindow, _ := NewProductionProviderIngressAdmission(store, organizationID, 2, 20*time.Second)
	if _, err := changedWindow.AdmitProviderIngress(ctx, session, providermanagement.IngressProviderTestStart, at); !errors.Is(err, providermanagement.ErrUnavailable) {
		t.Fatalf("changed active-window configuration error=%v", err)
	}
	otherOperation, err := admission.AdmitProviderIngress(ctx, session, providermanagement.IngressPolicyRead, at)
	if err != nil || !otherOperation.Allowed {
		t.Fatal("one operation incorrectly exhausted another operation window")
	}
	reset, err := admission.AdmitProviderIngress(ctx, session, providermanagement.IngressProviderTestStart, at.Add(10*time.Second))
	if err != nil || !reset.Allowed {
		t.Fatal("next exact rate window did not reopen")
	}
	rateOutcomes := make(chan providerIngressOutcome, 8)
	for index := 0; index < 8; index++ {
		go func() {
			value, runErr := admission.AdmitProviderIngress(ctx, session, providermanagement.IngressProviderMutation, at.Add(20*time.Second))
			rateOutcomes <- providerIngressOutcome{decision: value, err: runErr}
		}()
	}
	concurrentAllowed := 0
	for index := 0; index < 8; index++ {
		outcome := <-rateOutcomes
		if outcome.err != nil {
			t.Fatalf("concurrent distributed admission error=%v", outcome.err)
		}
		if outcome.decision.Allowed {
			concurrentAllowed++
		}
	}
	if concurrentAllowed != 2 {
		t.Fatalf("concurrent distributed admissions=%d want=2", concurrentAllowed)
	}

	create := providerManagementCreateRequest("retention-oidc", "retention-provider-create")
	digest, _ := providermanagement.ConfigurationDigest(create.Configuration)
	created, err := store.CreateCandidate(ctx, providerManagementAuthority(actor, at), create, digest)
	if err != nil {
		t.Fatal(err)
	}
	oldOperational := at.Add(-45 * 24 * time.Hour)
	oldProposal := at.Add(-500 * 24 * time.Hour)
	seedProviderRetentionHistory(t, ctx, admin, organizationID, created.Candidate, oldOperational, oldProposal)
	request := providermanagement.RetentionRequest{SchemaVersion: providermanagement.SchemaVersion,
		RequestID: "provider-retention-001", OrganizationID: organizationID,
		OperationalRetentionDays: 30, ProposalRetentionDays: 400, BatchLimit: 10}
	result, err := RetainProviderHistory(ctx, admin, request)
	if err != nil || result.BrowserIntentsRemoved != 1 || result.FederatedAttemptsRemoved != 1 ||
		result.DirectoryAttemptsRemoved != 0 || result.PolicyProposalsRemoved != 1 || result.Replayed {
		t.Fatalf("retention result=%+v error=%v", result, err)
	}
	replay, err := RetainProviderHistory(ctx, admin, request)
	if err != nil || !replay.Replayed || replay.ExecutedAt != result.ExecutedAt || replay.BrowserIntentsRemoved != 1 {
		t.Fatalf("retention replay=%+v error=%v", replay, err)
	}
	changed := request
	changed.BatchLimit = 11
	if _, err := RetainProviderHistory(ctx, admin, changed); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("changed retention replay error=%v", err)
	}
	if _, err := RetainProviderHistory(ctx, app, providermanagement.RetentionRequest{SchemaVersion: providermanagement.SchemaVersion,
		RequestID: "provider-retention-app-denied", OrganizationID: organizationID,
		OperationalRetentionDays: 30, ProposalRetentionDays: 400, BatchLimit: 10}); !errors.Is(err, providermanagement.ErrForbidden) {
		t.Fatalf("application retention error=%v", err)
	}
	concurrentRequest := request
	concurrentRequest.RequestID = "provider-retention-concurrent"
	outcomes := make(chan providerRetentionOutcome, 2)
	for index := 0; index < 2; index++ {
		go func() {
			value, runErr := RetainProviderHistory(ctx, admin, concurrentRequest)
			outcomes <- providerRetentionOutcome{value, runErr}
		}()
	}
	replays := 0
	for index := 0; index < 2; index++ {
		outcome := <-outcomes
		if outcome.err != nil {
			t.Fatalf("concurrent exact retention error=%v", outcome.err)
		}
		if outcome.result.Replayed {
			replays++
		}
	}
	if replays != 1 {
		t.Fatalf("concurrent exact retention replays=%d", replays)
	}
	var policies, retentionAudit int
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM web_provider_change_policies WHERE organization_id=$1`, organizationID).Scan(&policies); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1
		AND action='identity_provider.history_retained' AND object_id=$2`, organizationID, request.RequestID).Scan(&retentionAudit); err != nil {
		t.Fatal(err)
	}
	if policies != 2 || retentionAudit != 1 {
		t.Fatalf("current policies=%d retention audit=%d", policies, retentionAudit)
	}
}

func createProviderOperationsSession(t *testing.T, ctx context.Context, store *Store, organizationID, subject string,
	revocationVersion uint64, at time.Time) webaccess.OpaqueValue {
	t.Helper()
	session, key, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	_, csrf, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	policy := webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: time.Hour}
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: key, CSRF: csrf,
		OrganizationID: organizationID, Subject: subject, ProviderID: localmanaged.AdapterName,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Strength: webaccess.StrengthAAL1,
		State: webaccess.SessionActive, CustodyReference: webaccess.CustodyReference{Adapter: "development-memory", Value: "memory://provider-operations", Version: 1},
		AuthenticatedAt: at, IssuedAt: at, LastSeenAt: at, IdleExpiresAt: at.Add(policy.IdleTTL),
		AbsoluteExpiresAt: at.Add(policy.AbsoluteTTL), RevocationVersion: revocationVersion, Version: 1}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "provider-operations-session", Record: record}, policy); err != nil {
		t.Fatal(err)
	}
	return session
}

func seedProviderRetentionHistory(t *testing.T, ctx context.Context, admin *sql.DB, organizationID string,
	candidate providermanagement.Candidate, oldOperational, oldProposal time.Time) {
	t.Helper()
	tx, err := admin.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	intentDigest := strings.Repeat("1", 96)
	stateDigest := strings.Repeat("2", 96)
	commandDigest := "sha3-384:" + strings.Repeat("3", 96)
	if _, err := tx.ExecContext(ctx, `INSERT INTO web_provider_browser_intents(
		organization_id,intent_profile,intent_purpose,intent_digest,session_profile,session_digest,action,
		command_digest,request_id,provider_id,issued_at,expires_at)
		VALUES($1,'opaque-random-sha3-384-v1','provider-mutation',$2,'opaque-random-sha3-384-v1',$3,
		'test',$4,'retained-test-request',$5,$6,$7)`, organizationID, intentDigest, strings.Repeat("4", 96),
		commandDigest, candidate.ProviderID, oldOperational, oldOperational.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO web_provider_test_attempts(
		organization_id,test_id,request_id,command_digest,provider_id,provider_version,configuration_digest,
		access_plane,session_profile,session_digest,state_profile,state_purpose,state_digest,issued_at,expires_at)
		VALUES($1,'retained-test','retained-attempt-request',$2,$3,$4,$5,$6,'opaque-random-sha3-384-v1',$7,
		'opaque-random-sha3-384-v1','oauth-state',$8,$9,$10)`, organizationID, commandDigest,
		candidate.ProviderID, candidate.Version, candidate.ConfigurationDigest, candidate.Plane, strings.Repeat("5", 96),
		stateDigest, oldOperational, oldOperational.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	var currentDigest string
	if err := tx.QueryRowContext(ctx, `SELECT policy_digest FROM web_provider_change_policies
		WHERE organization_id=$1 AND access_plane='USER' AND version=1`, organizationID).Scan(&currentDigest); err != nil {
		t.Fatal(err)
	}
	proposalDigest := "sha3-384:" + strings.Repeat("6", 96)
	proposalID := "retained-policy-proposal"
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(
		organization_id,occurred_at,actor_type,actor_id,action,object_type,object_id,details)
		VALUES($1,$2,'user','retention-actor','identity_provider.change_policy_proposed',
		'identity_provider_change_policy_proposal',$3,jsonb_build_object(
		'command_digest',$4::text,'current_policy_digest',$5::text,'proposed_policy_digest',$6::text))`, organizationID,
		oldProposal, proposalID, commandDigest, currentDigest, proposalDigest); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO web_provider_change_policy_proposals(
		organization_id,proposal_id,schema_version,access_plane,actor_subject,current_policy_version,
		current_policy_digest,current_minimum_strength,current_maximum_authentication_age_seconds,current_require_approval,
		proposed_policy_version,proposed_policy_digest,proposed_minimum_strength,
		proposed_maximum_authentication_age_seconds,proposed_require_approval,command_digest,impact,created_at,expires_at)
		VALUES($1,$2,'1.0.0','USER','retention-actor',1,$3,'AAL1',900,false,2,$4,'AAL2',600,false,$5,
		'TIGHTENING',$6,$7)`, organizationID, proposalID, currentDigest, proposalDigest, commandDigest,
		oldProposal, oldProposal.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}
