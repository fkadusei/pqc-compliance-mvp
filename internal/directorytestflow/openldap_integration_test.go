//go:build openldap_integration

package directorytestflow

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type openLDAPTrust struct{ reference, path string }

func (source openLDAPTrust) ResolveDirectoryTrust(_ context.Context, reference string) (directory.TrustBundle, error) {
	if reference != source.reference {
		return directory.TrustBundle{}, directory.ErrUnavailable
	}
	body, err := os.ReadFile(source.path)
	return directory.TrustBundle{Reference: reference, CertificatesPEM: body}, err
}

type openLDAPServiceCredential struct{ reference, path, bindDN string }

func (source openLDAPServiceCredential) UseDirectoryServiceCredential(ctx context.Context, reference string,
	callback func(string, []byte) error) error {
	if reference != source.reference || ctx.Err() != nil {
		return directory.ErrUnavailable
	}
	password, err := os.ReadFile(source.path)
	if err != nil {
		return directory.ErrUnavailable
	}
	defer clear(password)
	return callback(source.bindDN, password)
}

type openLDAPAdmission struct{}

func (openLDAPAdmission) AdmitDirectoryAuthentication(context.Context, directory.Attempt) error {
	return nil
}

type openLDAPResolver struct{ authenticator Authenticator }

func (openLDAPResolver) ProviderTestDescriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-openldap-provider-test", Class: webaccess.ClassEvaluation}
}

func (resolver openLDAPResolver) ResolveDirectoryTestAuthenticator(context.Context, providermanagement.Candidate) (Authenticator, error) {
	return resolver.authenticator, nil
}

type openLDAPBackend struct {
	candidate providermanagement.Candidate
	proof     providermanagement.TestProof
	claims    int
}

func (backend *openLDAPBackend) ProviderOrganizationID() string {
	return backend.candidate.OrganizationID
}
func (backend *openLDAPBackend) ClaimDirectoryProviderTest(_ context.Context, _, _, _ webaccess.OpaqueValue,
	_ providermanagement.BrowserCommand, at time.Time) (providermanagement.Candidate, time.Time, error) {
	backend.claims++
	if backend.claims != 1 {
		return providermanagement.Candidate{}, time.Time{}, providermanagement.ErrConflict
	}
	return backend.candidate.DefensiveCopy(), at.Add(5 * time.Minute), nil
}
func (backend *openLDAPBackend) CompleteDirectoryProviderTest(_ context.Context, _, _, _ webaccess.OpaqueValue,
	_ providermanagement.BrowserCommand, proof providermanagement.TestProof, at time.Time) (providermanagement.Result, error) {
	backend.proof = proof.DefensiveCopy()
	candidate := backend.candidate.DefensiveCopy()
	candidate.State, candidate.Version, candidate.LatestTestID, candidate.UpdatedAt = providermanagement.StateTested, candidate.Version+1, proof.TestID, at
	return providermanagement.Result{Candidate: candidate}, nil
}

func TestOpenLDAPPrivateTestProducesOnlyMinimizedProof(t *testing.T) {
	host := requireOpenLDAPEnvironment(t, "PQC_OPENLDAP_DIAL_HOST")
	port := requireOpenLDAPEnvironment(t, "PQC_OPENLDAP_LDAPS_PORT")
	caPath := requireOpenLDAPEnvironment(t, "PQC_OPENLDAP_CA_FILE")
	servicePasswordPath := requireOpenLDAPEnvironment(t, "PQC_OPENLDAP_SERVICE_PASSWORD_FILE")
	userPasswordPath := requireOpenLDAPEnvironment(t, "PQC_OPENLDAP_USER_PASSWORD_FILE")
	const baseDN = "dc=pqcscan,dc=test"
	now := time.Now().UTC().Truncate(time.Second)
	settings := providermanagement.Configuration{IdentityProfile: identityprofile.IdentityLDAP, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, ExternalGroupID: "550e8400-e29b-41d4-a716-446655440000",
		PublicTrustReference: "trust:openldap-flow:v1", CredentialReference: "custody:openldap-flow:v1",
		Directory: &providermanagement.DirectoryConfiguration{SchemaVersion: directory.SchemaVersion,
			Endpoint: "ldaps://" + host + ":" + port, Transport: directory.TransportLDAPS,
			TLSProfile: directory.TLSProfileVersion, ServerName: host, BaseDN: baseDN, LoginAttribute: "uid",
			UserObjectClass: "inetOrgPerson", StableIDAttribute: "entryUUID", StableIDKind: directory.StableEntryUUID,
			GroupStrategy: directory.GroupsLDAPEntryUUID, MaximumGroups: 64, OperationTimeoutSeconds: 5}}
	digest, err := providermanagement.ConfigurationDigest(settings)
	if err != nil {
		t.Fatal(err)
	}
	candidate := providermanagement.Candidate{SchemaVersion: providermanagement.SchemaVersion, OrganizationID: "org-openldap-flow",
		ProviderID: "openldap-flow", DisplayName: "OpenLDAP Flow", Plane: identityprofile.PlaneAdministration,
		State: providermanagement.StateDraft, Version: 1, ConfigurationDigest: digest, Configuration: settings,
		CreatedAt: now, UpdatedAt: now}
	providerConfig, _ := providermanagement.DirectoryProviderConfiguration(candidate)
	transport, err := directory.NewLDAPTransport(providerConfig, openLDAPTrust{settings.PublicTrustReference, caPath},
		openLDAPServiceCredential{settings.CredentialReference, servicePasswordPath, "uid=pqcscan-service,ou=people," + baseDN})
	if err != nil {
		t.Fatal(err)
	}
	provider, err := directory.New(providerConfig, openLDAPAdmission{}, transport)
	if err != nil {
		t.Fatal(err)
	}
	passwordBytes, err := os.ReadFile(userPasswordPath)
	if err != nil {
		t.Fatal(err)
	}
	discoveryPassword, _ := directory.NewPassword(passwordBytes)
	identity, err := provider.Authenticate(t.Context(), directory.Request{SchemaVersion: directory.SchemaVersion,
		RequestID: "discover-stable-group", Login: "alice", Password: discoveryPassword, SourceDigest: strings.Repeat("a", 96), RequestedAt: now})
	discoveryPassword.Destroy()
	if err != nil || len(identity.GroupStableIDs) == 0 {
		t.Fatalf("discover stable group: %v", err)
	}
	sort.Strings(identity.GroupStableIDs)
	candidate.Configuration.ExternalGroupID = identity.GroupStableIDs[0]
	candidate.ConfigurationDigest, _ = providermanagement.ConfigurationDigest(candidate.Configuration)
	backend := &openLDAPBackend{candidate: candidate}
	flow, err := New(backend, openLDAPResolver{provider}, func() time.Time { return now.Add(time.Second) })
	if err != nil {
		t.Fatal(err)
	}
	testRequest := providermanagement.TestRequest{SchemaVersion: providermanagement.SchemaVersion, RequestID: "openldap-test-request",
		TestID: "openldap-test", ProviderID: candidate.ProviderID, ExpectedProviderVersion: 1}
	body, _ := json.Marshal(testRequest)
	command, _ := providermanagement.ParseBrowserCommand("test", body)
	session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	confirmation, _, _ := webaccess.IssueCorrelation(webaccess.PurposeProviderMutation)
	testPassword, _ := directory.NewPassword(passwordBytes)
	clear(passwordBytes)
	result, err := flow.Test(t.Context(), session, csrf, confirmation, command, "alice", testPassword, strings.Repeat("b", 96))
	if err != nil || result.Candidate.State != providermanagement.StateTested || backend.claims != 1 ||
		backend.proof.Subject != identity.StableID || backend.proof.ExternalGroupID != candidate.Configuration.ExternalGroupID ||
		backend.proof.Issuer != "" || backend.proof.ACR != "" || len(backend.proof.AMR) != 1 || backend.proof.AMR[0] != "pwd" {
		t.Fatalf("result=%+v proof=%+v claims=%d error=%v", result, backend.proof, backend.claims, err)
	}
	encoded, _ := json.Marshal(backend.proof)
	if strings.Contains(string(encoded), "alice") || strings.Contains(string(encoded), "password") || strings.Contains(string(encoded), host) {
		t.Fatalf("proof retained authentication input or endpoint: %s", encoded)
	}
}

func requireOpenLDAPEnvironment(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required", name)
	}
	return value
}
