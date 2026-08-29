//go:build postgres_integration

package postgres

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/administration"
	"github.com/example/pqcscan/internal/discovery"
)

func TestPostgresOrganizationAdministrationStatusIsAuthoritativeAndTenantIsolated(t *testing.T) {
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
	store, _ := New(appDB)
	organizationID, _ := randomID("admin-status-")
	otherID, _ := randomID("admin-status-other-")
	for _, id := range []string{organizationID, otherID} {
		id := id
		t.Cleanup(func() { cleanupIntegrationOrganization(t, adminDB, id) })
		if err := store.UpsertOrganization(ctx, Organization{ID: id, Name: "Administration Status"}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	empty, err := store.GetOrganizationAdministrationStatus(ctx, organizationID, now)
	if err != nil || administration.ValidateStatusSnapshot(empty) != nil {
		t.Fatalf("empty=%+v error=%v", empty, err)
	}
	if statusRecord(empty, administration.AreaIntegrations).ReasonCode != administration.ReasonNoGovernedConfiguration {
		t.Fatalf("empty status=%+v", empty.Records)
	}

	profile := integrationPolicyProfile(organizationID, now)
	if _, err := store.RegisterPolicyProfile(ctx, organizationID, "admin-001", profile); err != nil {
		t.Fatal(err)
	}
	asset := dispatchAsset("authoritative-repo")
	if err := store.UpsertAsset(ctx, organizationID, "admin-001", asset); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, organizationID, "admin-001", dispatchConfig(asset.ID, profile.ID, profile.Version)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterDiscoveryLifecycleConfig(ctx, organizationID, "admin-001", discovery.LifecycleConfig{
		SchemaVersion: discovery.LifecycleConfigSchemaVersion, AssetID: asset.ID, Version: 1, SourceKind: "repository-webhook",
		IntegrationID: "github-app-001", ScopeID: "authoritative-main", CadenceSeconds: 3600, StaleAfterSeconds: 7200, MissingAfterSeconds: 21600,
	}); err != nil {
		t.Fatal(err)
	}
	configured, err := store.GetOrganizationAdministrationStatus(ctx, organizationID, now.Add(time.Second))
	if err != nil || statusRecord(configured, administration.AreaIntegrations).ReasonCode != administration.ReasonGovernedConfigurationPresent ||
		statusRecord(configured, administration.AreaSchedules).ReasonCode != administration.ReasonGovernedConfigurationPresent ||
		statusRecord(configured, administration.AreaPolicies).ReasonCode != administration.ReasonGovernedConfigurationPresent ||
		statusRecord(configured, administration.AreaSecurityAudit).HealthState != administration.HealthHealthy {
		t.Fatalf("configured=%+v error=%v", configured.Records, err)
	}
	other, err := store.GetOrganizationAdministrationStatus(ctx, otherID, now.Add(2*time.Second))
	if err != nil || statusRecord(other, administration.AreaIntegrations).ReasonCode != administration.ReasonNoGovernedConfiguration ||
		statusRecord(other, administration.AreaPolicies).ReasonCode != administration.ReasonNoGovernedConfiguration {
		t.Fatalf("cross tenant status=%+v error=%v", other.Records, err)
	}
}

func statusRecord(snapshot administration.StatusSnapshot, area administration.Area) administration.StatusRecord {
	for _, record := range snapshot.Records {
		if record.Area == area {
			return record
		}
	}
	return administration.StatusRecord{}
}
