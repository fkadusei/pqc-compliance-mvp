//go:build postgres_integration

package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

func TestPostgresWebhookSecretGovernance(t *testing.T) {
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
	store, err := New(appDB)
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(appDB)
	if err != nil {
		t.Fatal(err)
	}
	organizationID, err := randomID("webhook-governance-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupIntegrationOrganization(t, adminDB, organizationID) })
	now := time.Date(2026, time.August, 22, 12, 0, 0, 0, time.UTC)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Webhook Governance Integration"}); err != nil {
		t.Fatal(err)
	}
	profile := integrationPolicyProfile(organizationID, now)
	if _, err := store.RegisterPolicyProfile(ctx, organizationID, "admin-001", profile); err != nil {
		t.Fatal(err)
	}
	asset := dispatchAsset("webhook-repository")
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001",
		dispatchConfig(asset.ID, profile.ID, profile.Version)); err != nil {
		t.Fatal(err)
	}
	secrets := map[string][]byte{
		"vaultkvv2://github-main/v1":  []byte("11111111111111111111111111111111"),
		"vaultkvv2://github-main/v2":  []byte("22222222222222222222222222222222"),
		"vaultkvv2://github-main/v3a": []byte("33333333333333333333333333333333"),
		"vaultkvv2://github-main/v3b": []byte("44444444444444444444444444444444"),
	}
	resolver, err := discovery.NewDevelopmentWebhookSecretResolver(secrets)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resolver.Destroy)
	adapter, err := discovery.NewGovernedGitHubAdapter([]discovery.GitHubHook{{RouteID: "hook-main",
		OrganizationID: organizationID, IntegrationID: "github-app-001",
		Repositories: []discovery.GitHubRepositoryMapping{{InstallationID: 42, ProviderRepositoryID: 9001,
			ProviderRepositoryName: "example/webhook-repository", AssetID: asset.ID,
			RepositoryID: "example/webhook-repository"}}}}, resolver, second)
	if err != nil {
		t.Fatal(err)
	}

	ungoverned := activationRequest("ungoverned-001", "other-integration", 0,
		"vaultkvv2://other/v1", "v1", now.Add(30*24*time.Hour), 0)
	if _, err := store.RegisterWebhookSecretActivation(ctx, organizationID, "admin-001", ungoverned, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ungoverned integration activation error=%v", err)
	}

	firstRequest := activationRequest("activate-001", "github-app-001", 0,
		"vaultkvv2://github-main/v1", "v1", now.Add(30*24*time.Hour), 0)
	first, err := store.RegisterWebhookSecretActivation(ctx, organizationID, "admin-001", firstRequest, now)
	if err != nil || first.Event.GovernanceVersion != 1 || first.Event.Previous != nil ||
		first.Event.Active == nil || first.RecordedBy != "admin-001" {
		t.Fatalf("initial activation=%+v error=%v", first, err)
	}
	replay, err := store.RegisterWebhookSecretActivation(ctx, organizationID, "admin-999", firstRequest, now.Add(time.Minute))
	if err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatalf("initial replay=%+v error=%v", replay, err)
	}
	changedReplay := firstRequest
	changedReplay.ValidUntil = changedReplay.ValidUntil.Add(time.Hour)
	if _, err := store.RegisterWebhookSecretActivation(ctx, organizationID, "admin-001", changedReplay, now.Add(time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed activation replay error=%v", err)
	}
	assertRuntimeWebhookReferences(t, ctx, store, organizationID, "github-app-001", now.Add(time.Minute), "v1")
	assertGovernedGitHubAuthentication(t, ctx, adapter, secrets[firstRequest.Reference], now.Add(time.Minute), nil)

	rotationAt := now.Add(time.Hour)
	secondRequest := activationRequest("activate-002", "github-app-001", 1,
		"vaultkvv2://github-main/v2", "v2", now.Add(60*24*time.Hour), 3600)
	rotated, err := store.RegisterWebhookSecretActivation(ctx, organizationID, "admin-001", secondRequest, rotationAt)
	if err != nil || rotated.Event.GovernanceVersion != 2 || rotated.Event.Previous == nil ||
		rotated.Event.Previous.Version != "v1" || !rotated.Event.Previous.NotAfter.Equal(rotationAt.Add(time.Hour)) {
		t.Fatalf("rotation=%+v error=%v", rotated, err)
	}
	assertRuntimeWebhookReferences(t, ctx, second, organizationID, "github-app-001", rotationAt.Add(time.Minute), "v2", "v1")
	assertGovernedGitHubAuthentication(t, ctx, adapter, secrets[firstRequest.Reference], rotationAt.Add(time.Minute), nil)
	assertGovernedGitHubAuthentication(t, ctx, adapter, secrets[secondRequest.Reference], rotationAt.Add(time.Minute), nil)

	competingAt := now.Add(2 * time.Hour)
	requests := []discovery.WebhookSecretActivationRequest{
		activationRequest("activate-003-a", "github-app-001", 2, "vaultkvv2://github-main/v3a", "v3a", now.Add(90*24*time.Hour), 3600),
		activationRequest("activate-003-b", "github-app-001", 2, "vaultkvv2://github-main/v3b", "v3b", now.Add(90*24*time.Hour), 3600),
	}
	type activationResult struct {
		record discovery.WebhookSecretGovernanceRecord
		err    error
	}
	results := make(chan activationResult, len(requests))
	var group sync.WaitGroup
	for index, request := range requests {
		group.Add(1)
		go func(candidate discovery.WebhookSecretActivationRequest, candidateStore *Store) {
			defer group.Done()
			record, err := candidateStore.RegisterWebhookSecretActivation(ctx, organizationID, "admin-001", candidate, competingAt)
			results <- activationResult{record: record, err: err}
		}(request, []*Store{store, second}[index])
	}
	group.Wait()
	close(results)
	successes, conflicts := 0, 0
	var winner discovery.WebhookSecretGovernanceRecord
	for result := range results {
		switch {
		case result.err == nil:
			successes++
			winner = result.record
		case errors.Is(result.err, ErrConflict):
			conflicts++
		default:
			t.Fatalf("concurrent activation error=%v", result.err)
		}
	}
	if successes != 1 || conflicts != 1 || winner.Event.GovernanceVersion != 3 || winner.Event.Active == nil {
		t.Fatalf("concurrent activations successes=%d conflicts=%d winner=%+v", successes, conflicts, winner)
	}
	assertRuntimeWebhookReferences(t, ctx, store, organizationID, "github-app-001", competingAt.Add(time.Minute),
		winner.Event.Active.Version, "v2")
	assertGovernedGitHubAuthentication(t, ctx, adapter, secrets[winner.Event.Active.Reference], competingAt.Add(time.Minute), nil)

	rollback := activationRequest("activate-rollback", "github-app-001", 3,
		"vaultkvv2://github-main/v1", "v1", now.Add(100*24*time.Hour), 3600)
	if _, err := store.RegisterWebhookSecretActivation(ctx, organizationID, "admin-001", rollback,
		competingAt.Add(2*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("historical reference rollback error=%v", err)
	}

	revokeAt := now.Add(3 * time.Hour)
	revocation := discovery.WebhookSecretRevocationRequest{SchemaVersion: discovery.WebhookSecretGovernanceSchemaVersion,
		RequestID: "revoke-001", IntegrationID: "github-app-001", ExpectedCurrentVersion: 3,
		ReasonCode: discovery.WebhookSecretCompromised}
	revoked, err := second.RevokeWebhookSecret(ctx, organizationID, "admin-001", revocation, revokeAt)
	if err != nil || revoked.Event.State != discovery.WebhookSecretRevoked || revoked.Event.GovernanceVersion != 4 ||
		revoked.Event.Active != nil || revoked.Event.Previous != nil {
		t.Fatalf("revocation=%+v error=%v", revoked, err)
	}
	if _, err := store.CurrentWebhookSecretReferences(ctx, discovery.SourceIdentity{OrganizationID: organizationID,
		IntegrationID: "github-app-001"}, revokeAt); !errors.Is(err, discovery.ErrWebhookSecretUnavailable) {
		t.Fatalf("revoked runtime authority error=%v", err)
	}
	assertGovernedGitHubAuthentication(t, ctx, adapter, secrets[winner.Event.Active.Reference], revokeAt,
		discovery.ErrWebhookSecretUnavailable)
	revocationReplay, err := store.RevokeWebhookSecret(ctx, organizationID, "admin-999", revocation, revokeAt.Add(time.Minute))
	if err != nil || !reflect.DeepEqual(revocationReplay, revoked) {
		t.Fatalf("revocation replay=%+v error=%v", revocationReplay, err)
	}
	changedRevocation := revocation
	changedRevocation.ReasonCode = discovery.WebhookSecretOperatorEmergency
	if _, err := store.RevokeWebhookSecret(ctx, organizationID, "admin-001", changedRevocation,
		revokeAt.Add(time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed revocation replay error=%v", err)
	}
	status, err := store.GetWebhookSecretGovernanceStatus(ctx, organizationID, "github-app-001", revokeAt.Add(time.Minute))
	if err != nil || status.State != discovery.WebhookSecretRevoked || status.GovernanceVersion != 4 ||
		status.ActiveSecretVersion != "" || status.ActivationEvents != 3 || status.RevocationEvents != 1 {
		t.Fatalf("revoked status=%+v error=%v", status, err)
	}
	if _, err := store.GetWebhookSecretGovernanceStatus(ctx, organizationID+"-other", "github-app-001",
		revokeAt.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant status error=%v", err)
	}

	assertWebhookSecretGovernancePersistence(t, ctx, appDB, organizationID)
}

func activationRequest(requestID, integrationID string, expected int64, reference, version string,
	validUntil time.Time, overlap int64) discovery.WebhookSecretActivationRequest {
	return discovery.WebhookSecretActivationRequest{SchemaVersion: discovery.WebhookSecretGovernanceSchemaVersion,
		RequestID: requestID, IntegrationID: integrationID, ExpectedCurrentVersion: expected,
		Reference: reference, SecretVersion: version, ValidUntil: validUntil, PreviousOverlapSeconds: overlap}
}

func assertRuntimeWebhookReferences(t *testing.T, ctx context.Context, store *Store, organizationID,
	integrationID string, now time.Time, versions ...string) {
	t.Helper()
	references, err := store.CurrentWebhookSecretReferences(ctx,
		discovery.SourceIdentity{OrganizationID: organizationID, IntegrationID: integrationID}, now)
	if err != nil || len(references) != len(versions) {
		t.Fatalf("runtime references=%+v error=%v want_versions=%v", references, err, versions)
	}
	for index, version := range versions {
		if references[index].Version != version {
			t.Fatalf("runtime reference[%d]=%+v want_version=%s", index, references[index], version)
		}
	}
}

func assertWebhookSecretGovernancePersistence(t *testing.T, ctx context.Context, db *sql.DB, organizationID string) {
	t.Helper()
	if err := withTenantQuery(ctx, db, organizationID, func(tx *sql.Tx) error {
		var events, audits int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM webhook_secret_governance_events
			WHERE organization_id=$1`, organizationID).Scan(&events); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1
			AND action IN ('webhook_secret.activated','webhook_secret.revoked')
			AND details::text NOT LIKE '%vaultkvv2://%' AND details::text NOT LIKE '%secret_base64%'`, organizationID).Scan(&audits); err != nil {
			return err
		}
		if events != 4 || audits != 4 {
			return errors.New("unexpected webhook governance event or safe-audit count")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE webhook_secret_governance_events SET state='REVOKED'
			WHERE organization_id=$1`, organizationID); err == nil {
			return errors.New("runtime role updated append-only webhook governance")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM webhook_secret_governance_events WHERE organization_id=$1`, organizationID); err == nil {
			return errors.New("runtime role deleted append-only webhook governance")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func assertGovernedGitHubAuthentication(t *testing.T, ctx context.Context, adapter *discovery.GitHubAdapter,
	secret []byte, now time.Time, wantErr error) {
	t.Helper()
	body := []byte(`{"ref":"refs/heads/main","after":"0123456789abcdef0123456789abcdef01234567","deleted":false,"installation":{"id":42},"repository":{"id":9001,"full_name":"example/webhook-repository"}}`)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	delivery := discovery.ProviderDelivery{RouteID: "hook-main", ID: "delivery-" + now.Format("150405"),
		EventType: "push", Signature: "sha256=" + hex.EncodeToString(mac.Sum(nil)), Body: body}
	_, err := adapter.AuthenticateAndMap(ctx, delivery, now)
	if !errors.Is(err, wantErr) {
		t.Fatalf("governed GitHub authentication error=%v want=%v", err, wantErr)
	}
}
