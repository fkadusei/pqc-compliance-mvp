package directorytestflow

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type flowFixture struct {
	candidate               providermanagement.Candidate
	now                     time.Time
	claims, authentications int
	completions             int
	failSave, deny          bool
	wrongGroup              bool
}

func (fixture *flowFixture) ProviderOrganizationID() string { return fixture.candidate.OrganizationID }
func (fixture *flowFixture) ClaimDirectoryProviderTest(_ context.Context, _, _, _ webaccess.OpaqueValue,
	_ providermanagement.BrowserCommand, at time.Time) (providermanagement.Candidate, time.Time, error) {
	fixture.claims++
	return fixture.candidate.DefensiveCopy(), at.Add(5 * time.Minute), nil
}
func (fixture *flowFixture) CompleteDirectoryProviderTest(_ context.Context, _, _, _ webaccess.OpaqueValue,
	_ providermanagement.BrowserCommand, proof providermanagement.TestProof, at time.Time) (providermanagement.Result, error) {
	fixture.completions++
	if fixture.failSave {
		fixture.failSave = false
		return providermanagement.Result{}, providermanagement.ErrUnavailable
	}
	candidate := fixture.candidate.DefensiveCopy()
	candidate.State, candidate.Version, candidate.LatestTestID, candidate.UpdatedAt = providermanagement.StateTested, candidate.Version+1, proof.TestID, at
	return providermanagement.Result{Candidate: candidate}, nil
}
func (fixture *flowFixture) ResolveDirectoryTestAuthenticator(context.Context, providermanagement.Candidate) (Authenticator, error) {
	return fixture, nil
}
func (fixture *flowFixture) ProviderTestDescriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-directory-provider-test", Class: webaccess.ClassEvaluation}
}
func (fixture *flowFixture) Configuration() directory.Configuration {
	configuration, _ := providermanagement.DirectoryProviderConfiguration(fixture.candidate)
	return configuration
}
func (fixture *flowFixture) Authenticate(_ context.Context, request directory.Request) (directory.Result, error) {
	fixture.authentications++
	if fixture.deny {
		return directory.Result{}, directory.ErrUnauthenticated
	}
	if request.Password.Use(func(value []byte) error {
		if string(value) != "one-use-password" {
			return directory.ErrInvalidCredential
		}
		return nil
	}) != nil {
		return directory.Result{}, directory.ErrUnauthenticated
	}
	groups := []string{fixture.candidate.Configuration.ExternalGroupID}
	if fixture.wrongGroup {
		groups = []string{"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}
	}
	return directory.Result{SchemaVersion: directory.SchemaVersion, ProviderID: fixture.candidate.ProviderID,
		ConfigurationVersion: fixture.candidate.Version, Profile: identityprofile.IdentityLDAP, Plane: fixture.candidate.Plane,
		StableIDKind: directory.StableEntryUUID, StableID: "11111111-1111-1111-1111-111111111111",
		GroupIDKind: directory.StableEntryUUID, GroupStableIDs: groups, AuthenticatedAt: request.RequestedAt,
		Strength: webaccess.StrengthAAL1}, nil
}

func newFlowFixture(t *testing.T) (*flowFixture, *Flow, providermanagement.BrowserCommand, webaccess.OpaqueValue, webaccess.OpaqueValue, webaccess.OpaqueValue) {
	t.Helper()
	now := time.Date(2026, 9, 8, 20, 0, 0, 0, time.UTC)
	configuration := providermanagement.Configuration{IdentityProfile: identityprofile.IdentityLDAP, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, ExternalGroupID: "550e8400-e29b-41d4-a716-446655440000",
		PublicTrustReference: "trust:directory:v1", CredentialReference: "custody:directory:v1",
		Directory: &providermanagement.DirectoryConfiguration{SchemaVersion: directory.SchemaVersion,
			Endpoint: "ldaps://ldap.example.test:636", Transport: directory.TransportLDAPS,
			TLSProfile: directory.TLSProfileVersion, ServerName: "ldap.example.test", BaseDN: "dc=example,dc=test",
			LoginAttribute: "uid", UserObjectClass: "inetOrgPerson", StableIDAttribute: "entryUUID",
			StableIDKind: directory.StableEntryUUID, GroupStrategy: directory.GroupsLDAPEntryUUID,
			MaximumGroups: 64, OperationTimeoutSeconds: 5}}
	digest, err := providermanagement.ConfigurationDigest(configuration)
	if err != nil {
		t.Fatal(err)
	}
	candidate := providermanagement.Candidate{SchemaVersion: providermanagement.SchemaVersion, OrganizationID: "org-directory",
		ProviderID: "corporate-ldap", DisplayName: "Corporate LDAP", Plane: identityprofile.PlaneAdministration,
		State: providermanagement.StateDraft, Version: 1, ConfigurationDigest: digest, Configuration: configuration,
		CreatedAt: now, UpdatedAt: now}
	fixture := &flowFixture{candidate: candidate, now: now}
	flow, err := New(fixture, fixture, func() time.Time { return fixture.now })
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(providermanagement.TestRequest{SchemaVersion: providermanagement.SchemaVersion,
		RequestID: "directory-test-request", TestID: "directory-test", ProviderID: candidate.ProviderID, ExpectedProviderVersion: 1})
	command, err := providermanagement.ParseBrowserCommand("test", body)
	if err != nil {
		t.Fatal(err)
	}
	session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	confirmation, _, _ := webaccess.IssueCorrelation(webaccess.PurposeProviderMutation)
	return fixture, flow, command, session, csrf, confirmation
}

func TestDirectoryFlowAuthenticatesOnceAndRetriesOnlyProofSave(t *testing.T) {
	fixture, flow, command, session, csrf, confirmation := newFlowFixture(t)
	fixture.failSave = true
	password, _ := directory.NewPassword([]byte("one-use-password"))
	if _, err := flow.Test(t.Context(), session, csrf, confirmation, command, "alice", password, strings.Repeat("a", 96)); !errors.Is(err, providermanagement.ErrUnavailable) {
		t.Fatalf("first save error=%v", err)
	}
	if password.Use(func([]byte) error { return nil }) == nil {
		t.Fatal("password survived first request")
	}
	otherSession, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	wrongSessionPassword, _ := directory.NewPassword([]byte("different-retry-value"))
	if _, err := flow.Test(t.Context(), otherSession, csrf, confirmation, command, "alice", wrongSessionPassword, strings.Repeat("b", 96)); !errors.Is(err, providermanagement.ErrConflict) {
		t.Fatalf("wrong-session proof retry error=%v", err)
	}
	retryPassword, _ := directory.NewPassword([]byte("different-retry-value"))
	result, err := flow.Test(t.Context(), session, csrf, confirmation, command, "ignored-on-proof-retry", retryPassword, strings.Repeat("b", 96))
	if err != nil || result.Candidate.State != providermanagement.StateTested || fixture.claims != 1 || fixture.authentications != 1 || fixture.completions != 2 {
		t.Fatalf("result=%+v error=%v claims=%d auth=%d completions=%d", result, err, fixture.claims, fixture.authentications, fixture.completions)
	}
	if retryPassword.Use(func([]byte) error { return nil }) == nil {
		t.Fatal("retry password survived request")
	}
}

func TestDirectoryFlowClosesCredentialAndGroupFailures(t *testing.T) {
	for _, test := range []struct {
		name  string
		alter func(*flowFixture, *webaccess.OpaqueValue)
	}{
		{"invalid credential", func(fixture *flowFixture, _ *webaccess.OpaqueValue) { fixture.deny = true }},
		{"wrong stable group", func(fixture *flowFixture, _ *webaccess.OpaqueValue) { fixture.wrongGroup = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, flow, command, session, csrf, confirmation := newFlowFixture(t)
			test.alter(fixture, &session)
			password, _ := directory.NewPassword([]byte("one-use-password"))
			_, err := flow.Test(t.Context(), session, csrf, confirmation, command, "alice", password, strings.Repeat("c", 96))
			if err == nil || fixture.completions != 0 {
				t.Fatalf("unsafe result error=%v completions=%d", err, fixture.completions)
			}
		})
	}
}

func TestSubmissionParserKeepsPasswordOpaqueAndRejectsAmbiguity(t *testing.T) {
	body := []byte("schema_version=1.0.0&request_id=req-1&test_id=test-1&provider_id=ldap-1&expected_provider_version=1&login=alice&password=p%40ss%2Bword")
	submission, err := ParseSubmission(body)
	if err != nil || submission.Command.ProviderID() != "ldap-1" || submission.Login != "alice" {
		t.Fatalf("submission=%+v error=%v", submission, err)
	}
	if err := submission.Password.Use(func(value []byte) error {
		if string(value) != "p@ss+word" {
			t.Fatalf("password decode mismatch")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	submission.Destroy()
	for _, invalid := range [][]byte{
		append(append([]byte(nil), body...), []byte("&password=duplicate")...),
		[]byte("schema_version=1.0.0&request_id=req&test_id=test&provider_id=ldap&expected_provider_version=01&login=alice&password=value"),
		[]byte("schema_version=1.0.0&request_id=req&test_id=test&provider_id=ldap&expected_provider_version=1&login=alice&password=%GG"),
		[]byte("schema_version=1.0.0&request_id=req&test_id=test&provider_id=ldap&expected_provider_version=1&login=alice&password="),
	} {
		if parsed, err := ParseSubmission(invalid); err == nil {
			parsed.Destroy()
			t.Fatal("ambiguous or invalid form accepted")
		}
	}
}

type productionDirectoryResolver struct{ authenticator *flowFixture }

func (*productionDirectoryResolver) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-directory-provider-test", Class: webaccess.ClassProduction}
}
func (resolver *productionDirectoryResolver) ProviderTestDescriptor() webaccess.AdapterDescriptor {
	return resolver.Descriptor()
}
func (resolver *productionDirectoryResolver) ResolveDirectoryTestAuthenticator(context.Context, providermanagement.Candidate) (Authenticator, error) {
	return resolver.authenticator, nil
}
func (*productionDirectoryResolver) TestProvider(context.Context, providermanagement.Candidate, providermanagement.TestRequest) (providermanagement.TestProof, error) {
	return providermanagement.TestProof{}, providermanagement.ErrUnavailable
}

func TestProductionDirectoryFlowRequiresAdmittedProductionResolver(t *testing.T) {
	fixture, _, command, session, csrf, confirmation := newFlowFixture(t)
	resolver := &productionDirectoryResolver{authenticator: fixture}
	flow, err := NewProduction(fixture, resolver, func() time.Time { return fixture.now })
	if err != nil {
		t.Fatal(err)
	}
	password, _ := directory.NewPassword([]byte("one-use-password"))
	result, err := flow.Test(t.Context(), session, csrf, confirmation, command, "alice", password, strings.Repeat("d", 96))
	if err != nil || result.Candidate.State != providermanagement.StateTested || fixture.authentications != 1 {
		t.Fatalf("result=%+v error=%v authentications=%d", result, err, fixture.authentications)
	}
	if _, err := NewProduction(fixture, fixture, func() time.Time { return fixture.now }); err == nil {
		t.Fatal("production directory flow accepted an evaluation-only resolver")
	}
}
