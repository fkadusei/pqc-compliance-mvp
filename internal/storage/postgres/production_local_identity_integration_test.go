//go:build postgres_integration

package postgres

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresProductionLocalIdentityFoundation(t *testing.T) {
	adminDSN, appDSN := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN")), strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_TEST_DSN"))
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	adminDB := openIntegrationDB(t, ctx, adminDSN)
	defer adminDB.Close()
	if err := ApplyMigrations(ctx, adminDB); err != nil {
		t.Fatal(err)
	}
	appDB := openIntegrationDB(t, ctx, appDSN)
	defer appDB.Close()
	store, err := New(appDB)
	if err != nil {
		t.Fatal(err)
	}
	organizationID, _ := randomID("prod-local-")
	defer cleanupIntegrationOrganization(t, adminDB, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Production Local Identity Integration"}); err != nil {
		t.Fatal(err)
	}

	entries := []string{"password password password", "correct horse battery staple"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, err := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "integration-reviewed", Version: "2026-08-30",
		ContentDigest: digest, EntryCount: len(entries)}, entries)
	if err != nil {
		t.Fatal(err)
	}
	service, err := localmanaged.NewService(blocklist, 1)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := localmanaged.NewProvider(store, service)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	passwordText := "production local password canary unique 2026"
	password, _ := localmanaged.NewPassword([]byte(passwordText))
	defer password.Destroy()
	request := localmanaged.StageAccountRequest{SchemaVersion: localmanaged.SchemaVersion, OrganizationID: organizationID,
		AccountID: organizationID + "-admin-one", Username: "admin.one", ApplicationSubject: "prod-admin-one",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Password: password, RequestedAt: now}
	principal, err := provider.StageAccount(ctx, request)
	if err != nil || principal.State != localmanaged.AccountStaged {
		t.Fatalf("stage principal=%+v error=%v", principal, err)
	}

	var visible int
	if err := appDB.QueryRowContext(ctx, `SELECT count(*) FROM web_production_local_accounts`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("forced RLS without tenant visible=%d error=%v", visible, err)
	}
	var persisted string
	if err := adminDB.QueryRowContext(ctx, `SELECT row_to_json(a)::text FROM web_production_local_accounts a WHERE organization_id=$1`, organizationID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(persisted, passwordText) || strings.Contains(strings.ToLower(persisted), "evaluation-v1") {
		t.Fatal("production identity persisted password or evaluation verifier material")
	}

	source, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.44"))
	auth := localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion, OrganizationID: organizationID,
		Username: "admin.one", Password: password, SourceDigest: source, RequestedAt: now.Add(time.Second)}
	if _, err := provider.Authenticate(ctx, auth); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("staged account authenticated: %v", err)
	}
	if _, err := adminDB.ExecContext(ctx, `UPDATE web_production_local_accounts SET state='ACTIVE',activated_at=$3,updated_at=$3 WHERE organization_id=$1 AND account_id=$2`, organizationID, request.AccountID, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	auth.RequestedAt = now.Add(3 * time.Second)
	result, err := provider.Authenticate(ctx, auth)
	if err != nil || result.ProviderID != localmanaged.AdapterName || result.Principal.Subject != request.ApplicationSubject {
		t.Fatalf("authentication=%+v error=%v", result, err)
	}
	if err := provider.ValidateSession(ctx, webaccess.CustodyAuthority{ProviderID: localmanaged.AdapterName, OrganizationID: organizationID}, result.CustodyReference); err != nil {
		t.Fatal(err)
	}

	wrong, _ := localmanaged.NewPassword([]byte("different production local password 2026"))
	defer wrong.Destroy()
	wrongAuth := auth
	wrongAuth.Password = wrong
	for index := 0; index < managedAccountFailureLimit; index++ {
		wrongAuth.RequestedAt = now.Add(time.Duration(4+index) * time.Second)
		_, _ = provider.Authenticate(ctx, wrongAuth)
	}
	auth.RequestedAt = now.Add(10 * time.Second)
	if _, err := provider.Authenticate(ctx, auth); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("blocked account authenticated: %v", err)
	}
	var stagedAudit, authenticatedAudit int
	if err := adminDB.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE action='production_local_identity.staged'),count(*) FILTER (WHERE action='production_local_identity.authenticated') FROM audit_events WHERE organization_id=$1`, organizationID).Scan(&stagedAudit, &authenticatedAudit); err != nil || stagedAudit != 1 || authenticatedAudit != 1 {
		t.Fatalf("audit staged=%d authenticated=%d error=%v", stagedAudit, authenticatedAudit, err)
	}
}
