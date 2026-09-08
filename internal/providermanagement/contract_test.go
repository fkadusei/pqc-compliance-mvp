package providermanagement

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestServiceLifecycleUsesOneGovernedDomainPath(t *testing.T) {
	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	authority := testAuthority(now)
	store := &fakeStore{}
	tester := &fakeTester{}
	service, err := NewService(store, tester)
	if err != nil {
		t.Fatal(err)
	}
	create := testCreateRequest()
	created, err := service.Create(context.Background(), authority, create)
	if err != nil || created.Candidate.State != StateDraft || created.Replayed {
		t.Fatalf("created=%+v err=%v", created, err)
	}
	wantDigest, err := ConfigurationDigest(create.Configuration)
	if err != nil || created.Candidate.ConfigurationDigest != wantDigest {
		t.Fatalf("digest=%q want=%q err=%v", created.Candidate.ConfigurationDigest, wantDigest, err)
	}

	testRequest := TestRequest{SchemaVersion: SchemaVersion, RequestID: "test-request-001", TestID: "test-001",
		ProviderID: create.ProviderID, ExpectedProviderVersion: created.Candidate.Version}
	tested, err := service.Test(context.Background(), authority, testRequest)
	if err != nil || tested.Candidate.State != StateTested || tested.Candidate.LatestTestID != testRequest.TestID {
		t.Fatalf("tested=%+v err=%v", tested, err)
	}

	enable := EnableRequest{SchemaVersion: SchemaVersion, RequestID: "enable-request-001", ProviderID: create.ProviderID,
		ExpectedProviderVersion: tested.Candidate.Version, TestID: testRequest.TestID,
		ExpectedCurrentProviderID: "local-managed", ExpectedCurrentProviderVersion: 7}
	enabled, err := service.Enable(context.Background(), authority, enable)
	if err != nil || enabled.Candidate.State != StateActive || enabled.Candidate.ActivatedAt == nil {
		t.Fatalf("enabled=%+v err=%v", enabled, err)
	}

	listed, err := service.List(context.Background(), authority, identityprofile.PlaneAdministration)
	if err != nil || len(listed) != 1 || listed[0].ProviderID != create.ProviderID {
		t.Fatalf("listed=%+v err=%v", listed, err)
	}
	listed[0].Configuration.RequiredAMR[0] = "changed"
	loaded, err := service.Get(context.Background(), authority, create.ProviderID)
	if err != nil || loaded.Configuration.RequiredAMR[0] != "pwd" {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	if store.lastAuthority.Principal.OrganizationID != authority.Principal.OrganizationID || store.lastAuthority.ActorAccountID != authority.ActorAccountID {
		t.Fatal("server authority did not reach the shared store seam")
	}
}

func TestCreateParserRejectsSecretsUnknownTrailingAndOversizedBodies(t *testing.T) {
	valid, err := json.Marshal(testCreateRequest())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCreateRequest(valid); err != nil {
		t.Fatal(err)
	}
	secret := strings.Replace(string(valid), `"configuration":{`, `"client_secret":"must-not-cross", "configuration":{`, 1)
	for name, body := range map[string][]byte{
		"secret field": []byte(secret),
		"trailing":     append(append([]byte(nil), valid...), []byte(` {}`)...),
		"oversized":    []byte(strings.Repeat("x", MaximumRequestBytes+1)),
		"empty":        nil,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCreateRequest(body); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestTestRequestParserIsStrictAndVersioned(t *testing.T) {
	request := TestRequest{SchemaVersion: SchemaVersion, RequestID: "test-request-001", TestID: "test-001",
		ProviderID: "corporate-oidc", ExpectedProviderVersion: 1}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := ParseTestRequest(body); err != nil || parsed != request {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
	unknown := strings.Replace(string(body), `"test_id":`, `"assertion":"must-not-cross","test_id":`, 1)
	if _, err := ParseTestRequest([]byte(unknown)); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("unknown assertion err=%v", err)
	}
	request.SchemaVersion = "0.9.0"
	body, _ = json.Marshal(request)
	if _, err := ParseTestRequest(body); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("legacy schema err=%v", err)
	}
}

func TestConfigurationAndCandidateValidationCloseSubstitution(t *testing.T) {
	request := testCreateRequest()
	invalidConfigurations := map[string]func(*Configuration){
		"ldap not yet supported": func(value *Configuration) { value.IdentityProfile = identityprofile.IdentityLDAP },
		"http authority":         func(value *Configuration) { value.AuthorityURL = "http://idp.example.test" },
		"userinfo":               func(value *Configuration) { value.AuthorityURL = "https://user@idp.example.test" },
		"unsorted amr":           func(value *Configuration) { value.RequiredAMR = []string{"pwd", "mfa"} },
		"duplicate amr":          func(value *Configuration) { value.RequiredAMR = []string{"pwd", "pwd"} },
		"bad trust reference":    func(value *Configuration) { value.PublicTrustReference = "/private/trust.pem" },
		"long auth age":          func(value *Configuration) { value.MaximumAuthAgeSecs = 601 },
		"wrong assurance": func(value *Configuration) {
			value.Assurance = identityprofile.AssuranceHigh
			value.MFA = identityprofile.MFANone
		},
	}
	for name, mutate := range invalidConfigurations {
		t.Run(name, func(t *testing.T) {
			value := request.Configuration.DefensiveCopy()
			mutate(&value)
			if ValidateConfiguration(value) == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}

	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	digest, _ := ConfigurationDigest(request.Configuration)
	candidate := Candidate{SchemaVersion: SchemaVersion, OrganizationID: "org-001", ProviderID: request.ProviderID,
		DisplayName: request.DisplayName, Plane: request.Plane, State: StateDraft, Version: 1,
		ConfigurationDigest: digest, Configuration: request.Configuration, CreatedAt: now, UpdatedAt: now}
	if ValidateCandidate(candidate) != nil {
		t.Fatal("valid draft rejected")
	}
	for name, mutate := range map[string]func(*Candidate){
		"unknown state":  func(value *Candidate) { value.State = "UNKNOWN" },
		"test on draft":  func(value *Candidate) { value.LatestTestID = "test-001" },
		"active no time": func(value *Candidate) { value.State, value.LatestTestID = StateActive, "test-001" },
		"wrong digest":   func(value *Candidate) { value.ConfigurationDigest = "sha256:" + strings.Repeat("0", 64) },
		"configuration substitution": func(value *Candidate) {
			value.Configuration.ExternalGroupID = "substituted-group"
		},
		"noncanonical time": func(value *Candidate) { value.UpdatedAt = value.UpdatedAt.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			value := candidate.DefensiveCopy()
			mutate(&value)
			if ValidateCandidate(value) == nil {
				t.Fatal("invalid candidate accepted")
			}
		})
	}
}

func TestServiceRejectsWrongAuthorityTenantAndTestProjection(t *testing.T) {
	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	store := &fakeStore{}
	tester := &fakeTester{}
	service, _ := NewService(store, tester)
	authority := testAuthority(now)

	wrongRole := authority
	wrongRole.Principal.Roles = []webaccess.Role{webaccess.RoleSecurityAnalyst}
	if _, err := service.Create(context.Background(), wrongRole, testCreateRequest()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("wrong-role err=%v", err)
	}

	created, err := service.Create(context.Background(), authority, testCreateRequest())
	if err != nil {
		t.Fatal(err)
	}
	store.crossTenant = true
	if _, err := service.Get(context.Background(), authority, created.Candidate.ProviderID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cross-tenant err=%v", err)
	}
	store.crossTenant = false

	tester.mutate = func(proof *TestProof) { proof.Issuer = "https://attacker.example.test" }
	request := TestRequest{SchemaVersion: SchemaVersion, RequestID: "test-request-001", TestID: "test-001",
		ProviderID: created.Candidate.ProviderID, ExpectedProviderVersion: created.Candidate.Version}
	if _, err := service.Test(context.Background(), authority, request); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("substituted proof err=%v", err)
	}
	if store.recordTestCalls != 0 {
		t.Fatal("substituted proof reached persistence")
	}
}

func TestServiceClosesStaleActiveAndCancelledTests(t *testing.T) {
	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	authority := testAuthority(now)
	store := &fakeStore{}
	tester := &fakeTester{}
	service, _ := NewService(store, tester)
	created, err := service.Create(context.Background(), authority, testCreateRequest())
	if err != nil {
		t.Fatal(err)
	}
	request := TestRequest{SchemaVersion: SchemaVersion, RequestID: "test-request-001", TestID: "test-001",
		ProviderID: created.Candidate.ProviderID, ExpectedProviderVersion: created.Candidate.Version + 1}
	if _, err := service.Test(context.Background(), authority, request); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stale-version err=%v", err)
	}

	activated := now
	store.candidate.State, store.candidate.LatestTestID, store.candidate.ActivatedAt = StateActive, "prior-test", &activated
	request.ExpectedProviderVersion = store.candidate.Version
	if _, err := service.Test(context.Background(), authority, request); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("active-candidate err=%v", err)
	}

	store.candidate.State, store.candidate.LatestTestID, store.candidate.ActivatedAt = StateDraft, "", nil
	tester.err = context.Canceled
	if _, err := service.Test(context.Background(), authority, request); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cancelled-test err=%v", err)
	}
	if store.recordTestCalls != 0 {
		t.Fatal("failed test reached persistence")
	}
}

func TestPolicyEvidenceAndEnableParser(t *testing.T) {
	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	digest, _ := contentdigest.Compute([]byte("policy"), contentdigest.SHA3_384)
	evidence := PolicyEvidence{SchemaVersion: SchemaVersion, EvidenceID: "evidence-001",
		OrganizationID: "org-001", ProviderID: "corporate-oidc",
		ProviderVersion: 2, TestID: "test-001", Plane: identityprofile.PlaneAdministration,
		PolicyID: "high-assurance-admin", PolicyVersion: 3,
		PolicyDigest: digest, Requirements: []PolicyRequirement{RequirementDualApproval, RequirementFreshAssurance},
		EvidenceRefs: []string{"approval:42", "assurance:84"}, EvaluatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if ValidatePolicyEvidence(evidence) != nil {
		t.Fatal("valid policy evidence rejected")
	}
	request := EnableRequest{SchemaVersion: SchemaVersion, RequestID: "enable-001", ProviderID: "corporate-oidc",
		ExpectedProviderVersion: 2, TestID: "test-001", ExpectedCurrentProviderID: "local-managed",
		ExpectedCurrentProviderVersion: 7, PolicyEvidenceID: evidence.EvidenceID}
	body, _ := json.Marshal(request)
	parsed, err := ParseEnableRequest(body)
	if err != nil || parsed.PolicyEvidenceID != evidence.EvidenceID {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}

	invalid := request
	invalid.ExpectedCurrentProviderVersion = 0
	if ValidateEnableRequest(invalid) == nil {
		t.Fatal("partial current-provider expectation accepted")
	}
	badEvidence := evidence.DefensiveCopy()
	badEvidence.Requirements = []PolicyRequirement{RequirementFreshAssurance, RequirementDualApproval}
	if ValidatePolicyEvidence(badEvidence) == nil {
		t.Fatal("noncanonical policy requirements accepted")
	}
	store := &fakeStore{policyEvidence: evidence.DefensiveCopy()}
	authority := testAuthority(now)
	created, err := store.CreateCandidate(context.Background(), authority, testCreateRequest(), mustConfigurationDigest(t))
	if err != nil {
		t.Fatal(err)
	}
	store.candidate = created.Candidate
	store.candidate.State, store.candidate.Version, store.candidate.LatestTestID = StateTested, 2, "test-001"
	store.policyEvidence.OrganizationID = "org-other"
	service, _ := NewService(store, &fakeTester{})
	if _, err := service.Enable(context.Background(), authority, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-tenant evidence err=%v", err)
	}
}

func TestConfigurationDigestIsDeterministicAndAlgorithmLabelled(t *testing.T) {
	configuration := testCreateRequest().Configuration
	first, err := ConfigurationDigest(configuration)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ConfigurationDigest(configuration.DefensiveCopy())
	algorithm, _, parseErr := contentdigest.Parse(first)
	if err != nil || parseErr != nil || first != second || algorithm != contentdigest.SHA3_384 {
		t.Fatalf("first=%q second=%q algorithm=%q err=%v parse=%v", first, second, algorithm, err, parseErr)
	}
	changed := configuration.DefensiveCopy()
	changed.ExternalGroupID = "group-security-admins-v2"
	third, _ := ConfigurationDigest(changed)
	if first == third {
		t.Fatal("changed configuration retained digest")
	}
}

func testCreateRequest() CreateRequest {
	return CreateRequest{SchemaVersion: SchemaVersion, RequestID: "create-request-001", ProviderID: "corporate-oidc",
		DisplayName: "Corporate identity", Plane: identityprofile.PlaneAdministration,
		Configuration: Configuration{IdentityProfile: identityprofile.IdentityOIDC, MFA: identityprofile.MFANone,
			Assurance: identityprofile.AssuranceBaseline, AuthorityURL: "https://idp.example.test",
			RelyingPartyID: "pqcscan-admin", CallbackURL: "https://admin.pqcscan.example.test/auth/callback",
			MetadataURL: "https://idp.example.test/.well-known/openid-configuration", GroupClaim: "groups",
			ExternalGroupID: "group-security-admins", RequiredACR: "urn:pqcscan:baseline", RequiredAMR: []string{"pwd"},
			MaximumAuthAgeSecs: 300, PublicTrustReference: "trust:corporate-oidc:v1",
			CredentialReference: "custody:corporate-oidc:v1"}}
}

func TestProviderConfigurationRequiresVersionedReferenceKinds(t *testing.T) {
	valid := testCreateRequest().Configuration
	if ValidateConfiguration(valid) != nil {
		t.Fatal("valid governed references rejected")
	}
	for name, mutate := range map[string]func(*Configuration){
		"untyped trust":       func(value *Configuration) { value.PublicTrustReference = "corporate-oidc-v1" },
		"wrong trust kind":    func(value *Configuration) { value.PublicTrustReference = "custody:corporate-oidc:v1" },
		"trust version zero":  func(value *Configuration) { value.PublicTrustReference = "trust:corporate-oidc:v0" },
		"untyped credential":  func(value *Configuration) { value.CredentialReference = "client-secret-shaped-value" },
		"wrong custody kind":  func(value *Configuration) { value.CredentialReference = "trust:corporate-oidc:v1" },
		"custody path syntax": func(value *Configuration) { value.CredentialReference = "custody:/private/key:v1" },
	} {
		t.Run(name, func(t *testing.T) {
			value := valid.DefensiveCopy()
			mutate(&value)
			if ValidateConfiguration(value) == nil {
				t.Fatal("non-reference value accepted")
			}
		})
	}
}

func testAuthority(now time.Time) Authority {
	return Authority{Kind: AuthorityManagedLocal, Principal: webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "subject-admin-001",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 4},
		ActorAccountID: "account-admin-001", ExpectedCredentialVersion: 2, ExpectedLifecycleVersion: 3, RequestedAt: now}
}

type fakeStore struct {
	candidate       Candidate
	lastAuthority   Authority
	crossTenant     bool
	recordTestCalls int
	policyEvidence  PolicyEvidence
}

func (store *fakeStore) GetPolicyEvidence(_ context.Context, authority Authority, evidenceID string) (PolicyEvidence, error) {
	store.lastAuthority = authority
	if store.policyEvidence.EvidenceID != evidenceID {
		return PolicyEvidence{}, ErrUnavailable
	}
	return store.policyEvidence.DefensiveCopy(), nil
}

func (store *fakeStore) LookupTestResult(_ context.Context, authority Authority, _ TestRequest) (Result, bool, error) {
	store.lastAuthority = authority
	return Result{}, false, nil
}

func (store *fakeStore) RecordPolicyEvidence(_ context.Context, authority Authority, evidence PolicyEvidence) (PolicyEvidenceResult, error) {
	store.lastAuthority = authority
	store.policyEvidence = evidence.DefensiveCopy()
	return PolicyEvidenceResult{Evidence: store.policyEvidence.DefensiveCopy()}, nil
}

func (store *fakeStore) ListCandidates(_ context.Context, authority Authority, plane identityprofile.AccessPlane) ([]Candidate, error) {
	store.lastAuthority = authority
	if store.candidate.ProviderID == "" || store.candidate.Plane != plane {
		return []Candidate{}, nil
	}
	return []Candidate{store.candidate.DefensiveCopy()}, nil
}

func (store *fakeStore) GetCandidate(_ context.Context, authority Authority, providerID string) (Candidate, error) {
	store.lastAuthority = authority
	if store.candidate.ProviderID != providerID {
		return Candidate{}, ErrUnavailable
	}
	value := store.candidate.DefensiveCopy()
	if store.crossTenant {
		value.OrganizationID = "org-other"
	}
	return value, nil
}

func (store *fakeStore) CreateCandidate(_ context.Context, authority Authority, request CreateRequest, digest string) (Result, error) {
	store.lastAuthority = authority
	store.candidate = Candidate{SchemaVersion: SchemaVersion, OrganizationID: authority.Principal.OrganizationID,
		ProviderID: request.ProviderID, DisplayName: request.DisplayName, Plane: request.Plane, State: StateDraft, Version: 1,
		ConfigurationDigest: digest, Configuration: request.Configuration.DefensiveCopy(), CreatedAt: authority.RequestedAt,
		UpdatedAt: authority.RequestedAt}
	return Result{Candidate: store.candidate.DefensiveCopy()}, nil
}

func (store *fakeStore) RecordTest(_ context.Context, authority Authority, request TestRequest, _ TestProof) (Result, error) {
	store.lastAuthority = authority
	store.recordTestCalls++
	store.candidate.State = StateTested
	store.candidate.LatestTestID = request.TestID
	store.candidate.Version++
	store.candidate.UpdatedAt = authority.RequestedAt
	return Result{Candidate: store.candidate.DefensiveCopy()}, nil
}

func (store *fakeStore) EnableCandidate(_ context.Context, authority Authority, request EnableRequest) (Result, error) {
	store.lastAuthority = authority
	if request.PolicyEvidenceID != "" && (store.policyEvidence.EvidenceID != request.PolicyEvidenceID ||
		store.policyEvidence.OrganizationID != authority.Principal.OrganizationID ||
		store.policyEvidence.ProviderID != request.ProviderID || store.policyEvidence.ProviderVersion != request.ExpectedProviderVersion ||
		store.policyEvidence.TestID != request.TestID || store.policyEvidence.Plane != store.candidate.Plane) {
		return Result{}, ErrConflict
	}
	if store.candidate.Version != request.ExpectedProviderVersion || store.candidate.LatestTestID != request.TestID {
		return Result{}, ErrConflict
	}
	store.candidate.State = StateActive
	store.candidate.Version++
	store.candidate.UpdatedAt = authority.RequestedAt
	activated := authority.RequestedAt
	store.candidate.ActivatedAt = &activated
	binding := Binding{SchemaVersion: SchemaVersion, OrganizationID: authority.Principal.OrganizationID,
		Plane: store.candidate.Plane, ProviderID: store.candidate.ProviderID, ProviderVersion: store.candidate.Version,
		Version: 1, PreviousProviderID: request.ExpectedCurrentProviderID,
		PreviousProviderVersion: request.ExpectedCurrentProviderVersion, ActivatedAt: authority.RequestedAt,
		RollbackExpiresAt: authority.RequestedAt.Add(MaximumRollbackWindow)}
	return Result{Candidate: store.candidate.DefensiveCopy(), Binding: &binding}, nil
}

func (*fakeStore) RollbackCandidate(context.Context, Authority, RollbackRequest) (Result, error) {
	return Result{}, ErrUnavailable
}

type fakeTester struct {
	mutate func(*TestProof)
	err    error
}

func mustConfigurationDigest(t *testing.T) string {
	t.Helper()
	digest, err := ConfigurationDigest(testCreateRequest().Configuration)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func (tester *fakeTester) TestProvider(_ context.Context, candidate Candidate, request TestRequest) (TestProof, error) {
	if tester.err != nil {
		return TestProof{}, tester.err
	}
	proof := TestProof{SchemaVersion: SchemaVersion, TestID: request.TestID, OrganizationID: candidate.OrganizationID,
		ProviderID: candidate.ProviderID, ProviderVersion: candidate.Version, ConfigurationDigest: candidate.ConfigurationDigest,
		Plane: candidate.Plane, IdentityProfile: candidate.Configuration.IdentityProfile, Issuer: candidate.Configuration.AuthorityURL,
		Subject: "immutable-subject-001", ExternalGroupID: candidate.Configuration.ExternalGroupID,
		ACR: candidate.Configuration.RequiredACR, AMR: append([]string(nil), candidate.Configuration.RequiredAMR...),
		Strength: expectedStrength(candidate.Configuration.Assurance), AuthenticatedAt: candidate.UpdatedAt.Add(-time.Minute),
		TestedAt: candidate.UpdatedAt, ExpiresAt: candidate.UpdatedAt.Add(MaximumTestProofAge)}
	if tester.mutate != nil {
		tester.mutate(&proof)
	}
	return proof, nil
}
