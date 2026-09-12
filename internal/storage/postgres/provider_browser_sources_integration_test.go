//go:build postgres_integration

package postgres

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type productionBrowserPolicyFixture struct{}

func (productionBrowserPolicyFixture) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-browser-policy-fixture", Class: webaccess.ClassProduction}
}
func (productionBrowserPolicyFixture) CurrentBrowserPolicy(_ context.Context, organizationID string,
	plane identityprofile.AccessPlane, _ time.Time) (providermanagement.BrowserChangePolicy, error) {
	policy := providermanagement.BrowserChangePolicy{SchemaVersion: providermanagement.SchemaVersion,
		OrganizationID: organizationID, Plane: plane, Version: 1, MinimumStrength: webaccess.StrengthAAL1,
		MaximumAuthenticationAgeSeconds: 900}
	policy.Digest, _ = providermanagement.BrowserPolicyDigest(policy)
	return policy, nil
}

type productionBrowserApprovalFixture struct{}

func (productionBrowserApprovalFixture) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-browser-approval-fixture", Class: webaccess.ClassProduction}
}
func (productionBrowserApprovalFixture) CurrentBrowserApproval(context.Context, string, string, string,
	string, time.Time) (providermanagement.BrowserApproval, error) {
	return providermanagement.BrowserApproval{}, providermanagement.ErrForbidden
}

type productionProviderTestFixture struct{}

func (productionProviderTestFixture) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-provider-test-fixture", Class: webaccess.ClassProduction}
}
func (productionProviderTestFixture) TestProvider(context.Context, providermanagement.Candidate,
	providermanagement.TestRequest) (providermanagement.TestProof, error) {
	return providermanagement.TestProof{}, providermanagement.ErrUnavailable
}

type productionExternalGrantFixture struct {
	calls      int
	descriptor webaccess.AdapterDescriptor
	last       providermanagement.ExternalAdministratorGrantRequest
	mutate     func(*providermanagement.AdministratorGrant)
}

func (fixture *productionExternalGrantFixture) Descriptor() webaccess.AdapterDescriptor {
	if fixture.descriptor.Name != "" {
		return fixture.descriptor
	}
	return webaccess.AdapterDescriptor{Name: "production-external-group-resolver", Class: webaccess.ClassProduction}
}

func (fixture *productionExternalGrantFixture) ResolveCurrentExternalAdministrator(_ context.Context,
	request providermanagement.ExternalAdministratorGrantRequest) (providermanagement.AdministratorGrant, error) {
	fixture.calls++
	fixture.last = request
	grant := providermanagement.AdministratorGrant{OrganizationID: request.OrganizationID, ProviderID: request.ProviderID,
		Subject: request.Subject, GroupID: request.GroupID, Version: request.ProviderVersion, Active: true,
		ObservedAt: request.RequestedAt, ExpiresAt: request.RequestedAt.Add(30 * time.Second)}
	if fixture.mutate != nil {
		fixture.mutate(&grant)
	}
	return grant, nil
}

func TestPostgresProductionBrowserGrantAndManagedCustodySources(t *testing.T) {
	adminDSN, appDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openIntegrationDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := NewWithProviderRuntimeCapabilities(app, &providerRuntimeCapabilityFixture{sourceID: "evaluation-source-admission-runtime"})
	organizationID, _ := randomID("production-browser-sources-")
	defer cleanupIntegrationOrganization(t, admin, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Production browser sources"}); err != nil {
		t.Fatal(err)
	}
	provider, _ := managedUserTestProvider(t, store)
	base := time.Now().UTC().Truncate(time.Second)
	administrator, password := activateManagedUserAdministratorFoundation(t, ctx, store, provider, organizationID, base)
	defer password.Destroy()
	at := base.Add(10 * time.Second)
	grants, err := NewProductionAdministratorGrantSource(store, nil)
	if err != nil {
		t.Fatal(err)
	}
	var typedNilExternal *productionExternalGrantFixture
	if _, err := NewProductionAdministratorGrantSource(store, typedNilExternal); err == nil {
		t.Fatal("typed-nil external grant resolver accepted")
	}
	if _, err := NewProductionAdministratorGrantSource(store, &productionExternalGrantFixture{descriptor: webaccess.AdapterDescriptor{
		Name: "evaluation-external-grants", Class: webaccess.ClassEvaluation}}); err == nil {
		t.Fatal("evaluation external grant resolver entered production source")
	}
	group, err := grants.RequiredGroup(ctx, organizationID, localmanaged.AdapterName, at)
	if err != nil || group != adminauthority.BuiltInGroupID {
		t.Fatalf("local group=%q error=%v", group, err)
	}
	grant, err := grants.CurrentGrant(ctx, organizationID, localmanaged.AdapterName, administrator.ApplicationSubject, at)
	if err != nil || providermanagement.ValidateAdministratorGrant(grant, organizationID, localmanaged.AdapterName,
		administrator.ApplicationSubject, adminauthority.BuiltInGroupID, at) != nil {
		t.Fatalf("local grant=%+v error=%v", grant, err)
	}
	if _, err := grants.CurrentGrant(ctx, organizationID, localmanaged.AdapterName, "unknown-administrator", at); err == nil {
		t.Fatal("unknown local administrator received a grant")
	}

	sourceDigest, _ := localmanaged.DigestLoginSource(netip.MustParseAddr("192.0.2.210"))
	authenticated, err := provider.Authenticate(ctx, localmanaged.AuthenticationRequest{SchemaVersion: localmanaged.SchemaVersion,
		OrganizationID: organizationID, Username: "admin.104982", Password: password, SourceDigest: sourceDigest,
		RequestedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	session, sessionKey, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, csrfKey, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionKey, CSRF: csrfKey,
		OrganizationID: organizationID, Subject: authenticated.Principal.Subject, ProviderID: authenticated.ProviderID,
		Roles: authenticated.Principal.Roles, Strength: authenticated.Strength, State: webaccess.SessionActive,
		CustodyReference: authenticated.CustodyReference, AuthenticatedAt: at, IssuedAt: at, LastSeenAt: at,
		IdleExpiresAt: at.Add(30 * time.Minute), AbsoluteExpiresAt: at.Add(time.Hour),
		RevocationVersion: authenticated.Principal.RevocationVersion, Version: 1}
	managed, _ := NewPostgresManagedBrowserSessionSource(store)
	custody, err := providermanagement.NewProductionBrowserSessionCustody(managed, nil)
	if err != nil || custody.ValidateBrowserSession(ctx, record, at) != nil {
		t.Fatalf("managed custody error=%v", err)
	}
	if err := store.Create(ctx, webaccess.CreateRequest{RequestID: "production-browser-source-session", Record: record},
		webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	productionGovernance, err := providermanagement.NewProductionBrowserGovernance(grants, custody,
		productionBrowserPolicyFixture{}, productionBrowserApprovalFixture{})
	if err != nil {
		t.Fatal(err)
	}
	productionWorkflow, err := NewProductionProviderBrowserStore(store, productionProviderTestFixture{},
		productionGovernance, organizationID)
	if err != nil {
		t.Fatal(err)
	}
	commandBody, _ := json.Marshal(providerManagementCreateRequest("production-workflow-candidate", "production-workflow-create"))
	command, err := providermanagement.ParseBrowserCommand("create", commandBody)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := productionWorkflow.IssueProviderConfirmation(ctx, session, csrf, command, at); err != nil {
		t.Fatalf("production sources did not authorize exact managed-local workflow: %v", err)
	}
	changedReference := record
	changedReference.CustodyReference.Version++
	if custody.ValidateBrowserSession(ctx, changedReference, at) == nil {
		t.Fatal("changed managed credential version retained custody")
	}

	create := providerManagementCreateRequest("production-source-oidc", "production-source-create")
	digest, _ := providermanagement.ConfigurationDigest(create.Configuration)
	created, err := store.CreateCandidate(ctx, providerManagementAuthority(administrator, at), create, digest)
	if err != nil {
		t.Fatal(err)
	}
	tester := &postgresProviderTester{testedAt: at.Add(time.Second)}
	service, _ := providermanagement.NewService(store, tester)
	tested, err := service.Test(ctx, providerManagementAuthority(administrator, tester.testedAt), providermanagement.TestRequest{
		SchemaVersion: providermanagement.SchemaVersion, RequestID: "production-source-test", TestID: "production-source-test",
		ProviderID: created.Candidate.ProviderID, ExpectedProviderVersion: created.Candidate.Version})
	if err != nil {
		t.Fatal(err)
	}
	enabledAt := at.Add(2 * time.Second)
	enabled, err := service.Enable(ctx, providerManagementAuthority(administrator, enabledAt), providermanagement.EnableRequest{
		SchemaVersion: providermanagement.SchemaVersion, RequestID: "production-source-enable",
		ProviderID: tested.Candidate.ProviderID, ExpectedProviderVersion: tested.Candidate.Version,
		TestID: tested.Candidate.LatestTestID, ExpectedCurrentProviderID: localmanaged.AdapterName,
		ExpectedCurrentProviderVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := grants.RequiredGroup(ctx, organizationID, localmanaged.AdapterName, enabledAt); err == nil {
		t.Fatal("managed-local group remained current after external administration cutover")
	}
	if _, err := grants.CurrentGrant(ctx, organizationID, tested.Candidate.ProviderID, "external-admin-subject", enabledAt); err == nil {
		t.Fatal("missing external resolver granted administrator authority")
	}
	external := &productionExternalGrantFixture{}
	externalGrants, err := NewProductionAdministratorGrantSource(store, external)
	if err != nil {
		t.Fatal(err)
	}
	externalGroup, err := externalGrants.RequiredGroup(ctx, organizationID, tested.Candidate.ProviderID, enabledAt)
	if err != nil || externalGroup != create.Configuration.ExternalGroupID {
		t.Fatalf("external group=%q error=%v", externalGroup, err)
	}
	externalGrant, err := externalGrants.CurrentGrant(ctx, organizationID, tested.Candidate.ProviderID,
		"external-admin-subject", enabledAt)
	if err != nil || external.calls != 1 || providermanagement.ValidateAdministratorGrant(externalGrant,
		organizationID, tested.Candidate.ProviderID, "external-admin-subject", externalGroup, enabledAt) != nil {
		t.Fatalf("external grant=%+v calls=%d error=%v", externalGrant, external.calls, err)
	}
	if external.last.OrganizationID != organizationID || external.last.ProviderID != tested.Candidate.ProviderID ||
		external.last.ProviderVersion != enabled.Candidate.Version || external.last.ConfigurationDigest != enabled.Candidate.ConfigurationDigest ||
		external.last.Plane != identityprofile.PlaneAdministration ||
		external.last.IdentityProfile != enabled.Candidate.Configuration.IdentityProfile ||
		external.last.Subject != "external-admin-subject" || external.last.GroupID != externalGroup ||
		external.last.RequestedAt != enabledAt {
		t.Fatalf("external resolver request was not exact: %+v", external.last)
	}
	substituted := &productionExternalGrantFixture{mutate: func(grant *providermanagement.AdministratorGrant) {
		grant.GroupID = "substituted-group"
	}}
	substitutedGrants, _ := NewProductionAdministratorGrantSource(store, substituted)
	if _, err := substitutedGrants.CurrentGrant(ctx, organizationID, tested.Candidate.ProviderID,
		"external-admin-subject", enabledAt); err == nil {
		t.Fatal("substituted external group received administrator authority")
	}
	if _, err := externalGrants.RequiredGroup(ctx, organizationID+"-other", tested.Candidate.ProviderID, enabledAt); err == nil {
		t.Fatal("cross-tenant group lookup succeeded")
	}
	if strings.Contains(strings.ToLower(grant.Subject+externalGrant.Subject), "password") {
		t.Fatal("grant projection contained credential material")
	}
}
