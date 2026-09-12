package providermanagement

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

type governanceSources struct {
	group         string
	grant         AdministratorGrant
	approverGrant AdministratorGrant
	policy        BrowserChangePolicy
	approval      BrowserApproval
	custody       bool
	bounded       bool
}

func (*governanceSources) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-browser-governance", Class: webaccess.ClassEvaluation}
}

func (s *governanceSources) observeDeadline(ctx context.Context) {
	deadline, ok := ctx.Deadline()
	if ok && time.Until(deadline) > 0 && time.Until(deadline) <= MaximumBrowserGovernanceResolution+time.Second {
		s.bounded = true
	}
}

func (s *governanceSources) RequiredGroup(ctx context.Context, _, _ string, _ time.Time) (string, error) {
	s.observeDeadline(ctx)
	return s.group, nil
}

func (s *governanceSources) CurrentGrant(ctx context.Context, _, _, subject string, _ time.Time) (AdministratorGrant, error) {
	s.observeDeadline(ctx)
	if s.approverGrant.Subject == subject {
		return s.approverGrant, nil
	}
	return s.grant, nil
}

func (s *governanceSources) ValidateBrowserSession(ctx context.Context, _ webaccess.SessionRecord, _ time.Time) error {
	s.observeDeadline(ctx)
	if !s.custody {
		return ErrUnavailable
	}
	return nil
}

func (s *governanceSources) CurrentBrowserPolicy(ctx context.Context, _ string, _ identityprofile.AccessPlane,
	_ time.Time) (BrowserChangePolicy, error) {
	s.observeDeadline(ctx)
	return s.policy, nil
}

func (s *governanceSources) CurrentBrowserApproval(ctx context.Context, _, _, _, _ string,
	_ time.Time) (BrowserApproval, error) {
	s.observeDeadline(ctx)
	return s.approval, nil
}

func TestBrowserGovernanceIsCurrentExactAndPolicyDriven(t *testing.T) {
	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	authority := testAuthority(now)
	record := webaccess.SessionRecord{OrganizationID: authority.Principal.OrganizationID, Subject: authority.Principal.Subject, ProviderID: InstalledManagedLocalProviderID, State: webaccess.SessionActive, RevocationVersion: authority.Principal.RevocationVersion,
		IssuedAt: now.Add(-time.Minute), AuthenticatedAt: now.Add(-time.Minute), IdleExpiresAt: now.Add(time.Minute), AbsoluteExpiresAt: now.Add(time.Hour), Strength: webaccess.StrengthAAL1}
	record.SchemaVersion = webaccess.SessionSchemaVersion
	record.Version = 1
	record.Roles = authority.Principal.Roles
	record.LastSeenAt = record.IssuedAt
	_, record.Key, _ = webaccess.IssueCorrelation(webaccess.PurposeSession)
	_, record.CSRF, _ = webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	record.CustodyReference = webaccess.CustodyReference{Adapter: "development-memory", Value: "memory://governance-test", Version: 1}
	raw, _ := json.Marshal(testCreateRequest())
	command, err := ParseBrowserCommand("create", raw)
	if err != nil {
		t.Fatal(err)
	}
	base := governanceSources{group: "group-123", custody: true,
		grant:  AdministratorGrant{OrganizationID: record.OrganizationID, ProviderID: record.ProviderID, Subject: record.Subject, GroupID: "group-123", Version: 1, Active: true, ObservedAt: now, ExpiresAt: now.Add(30 * time.Second)},
		policy: BrowserChangePolicy{SchemaVersion: "1.0.0", OrganizationID: record.OrganizationID, Plane: identityprofile.PlaneAdministration, Version: 1, MinimumStrength: webaccess.StrengthAAL1, MaximumAuthenticationAgeSeconds: 900}}
	base.policy.Digest, _ = BrowserPolicyDigest(base.policy)
	verify := func(s *governanceSources) error {
		g, _ := NewBrowserGovernance(s, s, s, s)
		if err := g.VerifyCurrentAdministrator(t.Context(), record, authority, now); err != nil {
			return err
		}
		return g.VerifyChangePolicy(t.Context(), record, authority, identityprofile.PlaneAdministration, command, now)
	}
	if err := verify(&base); err != nil {
		t.Fatalf("single-admin baseline wrongly requires MFA/approval: %v", err)
	}
	if !base.bounded {
		t.Fatal("browser governance sources did not receive a bounded context")
	}
	for name, change := range map[string]func(*governanceSources){
		"removed member":      func(s *governanceSources) { s.grant.Active = false },
		"wrong tenant":        func(s *governanceSources) { s.grant.OrganizationID = "other-org" },
		"wrong provider":      func(s *governanceSources) { s.grant.ProviderID = "provider-b" },
		"wrong subject":       func(s *governanceSources) { s.grant.Subject = "another-admin" },
		"wrong group":         func(s *governanceSources) { s.grant.GroupID = "display-name" },
		"expired grant":       func(s *governanceSources) { s.grant.ExpiresAt = now },
		"stale grant":         func(s *governanceSources) { s.grant.ObservedAt = now.Add(-time.Hour) },
		"custody loss":        func(s *governanceSources) { s.custody = false },
		"policy substitution": func(s *governanceSources) { s.policy.OrganizationID = "other-org" },
		"unregistered policy": func(s *governanceSources) { s.policy.Version = 0 },
		"freshness required": func(s *governanceSources) {
			s.policy.MaximumAuthenticationAgeSeconds = 30
			s.policy.Digest, _ = BrowserPolicyDigest(s.policy)
		},
		"assurance required": func(s *governanceSources) {
			s.policy.MinimumStrength = webaccess.StrengthAAL2
			s.policy.Digest, _ = BrowserPolicyDigest(s.policy)
		},
		"approval required": func(s *governanceSources) {
			s.policy.RequireApproval = true
			s.policy.Digest, _ = BrowserPolicyDigest(s.policy)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := base
			change(&s)
			if verify(&s) == nil {
				t.Fatal("invalid authority/policy accepted")
			}
		})
	}
	approved := base
	approved.policy.RequireApproval = true
	approved.policy.Digest, _ = BrowserPolicyDigest(approved.policy)
	commandDigest, _ := command.Digest()
	approved.approval = BrowserApproval{OrganizationID: record.OrganizationID, ActorSubject: record.Subject, ApproverSubject: "independent-admin", CommandDigest: commandDigest, PolicyDigest: approved.policy.Digest, ApprovedAt: now, ExpiresAt: now.Add(time.Minute)}
	approved.approverGrant = AdministratorGrant{OrganizationID: record.OrganizationID, ProviderID: record.ProviderID,
		Subject: approved.approval.ApproverSubject, GroupID: approved.group, Version: 2, Active: true,
		ObservedAt: now, ExpiresAt: now.Add(30 * time.Second)}
	if err := verify(&approved); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*BrowserApproval){func(a *BrowserApproval) { a.ApproverSubject = a.ActorSubject }, func(a *BrowserApproval) { a.CommandDigest = "wrong" }, func(a *BrowserApproval) { a.PolicyDigest = base.policy.Digest }, func(a *BrowserApproval) { a.ExpiresAt = now }} {
		s := approved
		change(&s.approval)
		if verify(&s) == nil {
			t.Fatal("substituted approval accepted")
		}
	}
	revokedApprover := approved
	revokedApprover.approverGrant.Active = false
	if verify(&revokedApprover) == nil {
		t.Fatal("approval from a no-longer-authorized administrator was accepted")
	}
}

func TestBaselineBrowserChangePolicyIsExplicitAndDigestBound(t *testing.T) {
	for _, plane := range []identityprofile.AccessPlane{identityprofile.PlaneAdministration, identityprofile.PlaneUser} {
		policy, err := BaselineBrowserChangePolicy("org-001", plane)
		if err != nil || policy.Version != 1 || policy.MinimumStrength != webaccess.StrengthAAL1 ||
			policy.MaximumAuthenticationAgeSeconds != BaselineMaximumAuthenticationAgeSeconds ||
			policy.RequireApproval || policy.Digest == "" {
			t.Fatalf("baseline=%+v error=%v", policy, err)
		}
		digest, err := BrowserPolicyDigest(policy)
		if err != nil || digest != policy.Digest {
			t.Fatalf("baseline digest=%q recomputed=%q error=%v", policy.Digest, digest, err)
		}
	}
	if _, err := BaselineBrowserChangePolicy("", identityprofile.PlaneAdministration); err == nil {
		t.Fatal("baseline accepted invalid organization")
	}
	if _, err := BaselineBrowserChangePolicy("org-001", "unknown"); err == nil {
		t.Fatal("baseline accepted unknown plane")
	}
}

type namedGovernanceSource struct {
	*governanceSources
	descriptor webaccess.AdapterDescriptor
}

func (source *namedGovernanceSource) Descriptor() webaccess.AdapterDescriptor {
	return source.descriptor
}

type namedProviderTestSource struct{ descriptor webaccess.AdapterDescriptor }

func (source *namedProviderTestSource) Descriptor() webaccess.AdapterDescriptor {
	return source.descriptor
}
func (*namedProviderTestSource) TestProvider(context.Context, Candidate, TestRequest) (TestProof, error) {
	return TestProof{}, ErrUnavailable
}

func TestProductionBrowserGovernanceRequiresIndependentProductionSources(t *testing.T) {
	base := &governanceSources{}
	production := func(name string) *namedGovernanceSource {
		return &namedGovernanceSource{governanceSources: base,
			descriptor: webaccess.AdapterDescriptor{Name: name, Class: webaccess.ClassProduction}}
	}
	grants, custody, policies, approvals := production("production-admin-grants"), production("production-session-custody"),
		production("production-change-policy"), production("production-change-approvals")
	governance, err := NewProductionBrowserGovernance(grants, custody, policies, approvals)
	if err != nil {
		t.Fatal(err)
	}
	if mode, err := governance.DeploymentMode(); err != nil || mode != webaccess.ModeProduction {
		t.Fatalf("mode=%q error=%v", mode, err)
	}
	testSource := &namedProviderTestSource{descriptor: webaccess.AdapterDescriptor{Name: "production-provider-test", Class: webaccess.ClassProduction}}
	if err := governance.ValidateProviderTestSource(testSource); err != nil {
		t.Fatalf("independent production provider-test source rejected: %v", err)
	}
	if err := governance.ValidateProviderTestSource(&namedProviderTestSource{descriptor: grants.descriptor}); err == nil {
		t.Fatal("provider-test source reused a governance source identity")
	}
	if err := governance.ValidateProviderTestSource(&namedProviderTestSource{descriptor: webaccess.AdapterDescriptor{Name: "evaluation-provider-test", Class: webaccess.ClassEvaluation}}); err == nil {
		t.Fatal("evaluation provider-test source entered production composition")
	}
	var typedNilTest *namedProviderTestSource
	if err := governance.ValidateProviderTestSource(typedNilTest); err == nil {
		t.Fatal("typed-nil provider-test source accepted")
	}
	if _, err := NewBrowserGovernance(grants, custody, policies, approvals); err == nil {
		t.Fatal("production sources entered evaluation constructor")
	}
	evaluation := &governanceSources{}
	if _, err := NewProductionBrowserGovernance(evaluation, custody, policies, approvals); err == nil {
		t.Fatal("evaluation grant source entered production composition")
	}
	duplicate := production("production-admin-grants")
	if _, err := NewProductionBrowserGovernance(grants, duplicate, policies, approvals); err == nil {
		t.Fatal("duplicate production source identity accepted")
	}
	if _, err := NewProductionBrowserGovernance(grants, custody, policies, nil); err == nil {
		t.Fatal("missing approval source accepted")
	}
	var typedNil *namedGovernanceSource
	if _, err := NewProductionBrowserGovernance(typedNil, custody, policies, approvals); err == nil {
		t.Fatal("typed-nil production source accepted")
	}
}

func TestBrowserCommandsAreCanonicalAndClosed(t *testing.T) {
	body, _ := json.Marshal(testCreateRequest())
	first, err := ParseBrowserCommand("create", body)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	json.Unmarshal(body, &object)
	reformatted, _ := json.MarshalIndent(object, "", "  ")
	second, err := ParseBrowserCommand("create", reformatted)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := first.Digest()
	b, _ := second.Digest()
	if a != b {
		t.Fatal("formatting changed exact command identity")
	}
	if _, err := ParseBrowserCommand("delete", body); err == nil {
		t.Fatal("unknown action accepted")
	}
	if _, err := (BrowserCommand{}).Digest(); err == nil {
		t.Fatal("unparsed command accepted")
	}
}
