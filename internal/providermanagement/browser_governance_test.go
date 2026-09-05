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
	group    string
	grant    AdministratorGrant
	policy   BrowserChangePolicy
	approval BrowserApproval
	custody  bool
}

func (s *governanceSources) RequiredGroup(context.Context, string, string) (string, error) {
	return s.group, nil
}
func (s *governanceSources) CurrentGrant(context.Context, string, string, string) (AdministratorGrant, error) {
	return s.grant, nil
}
func (s *governanceSources) ValidateBrowserSession(context.Context, webaccess.SessionRecord, time.Time) error {
	if !s.custody {
		return ErrUnavailable
	}
	return nil
}
func (s *governanceSources) CurrentBrowserPolicy(context.Context, string, identityprofile.AccessPlane) (BrowserChangePolicy, error) {
	return s.policy, nil
}
func (s *governanceSources) CurrentBrowserApproval(context.Context, string, string, string) (BrowserApproval, error) {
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
		policy: BrowserChangePolicy{SchemaVersion: "1.0.0", OrganizationID: record.OrganizationID, Plane: identityprofile.PlaneAdministration, Version: 1, MinimumStrength: webaccess.StrengthAAL1}}
	base.policy.Digest, _ = BrowserPolicyDigest(base.policy)
	verify := func(s *governanceSources) error {
		g, _ := NewBrowserGovernance(s, s, s)
		if err := g.VerifyCurrentAdministrator(t.Context(), record, authority, now); err != nil {
			return err
		}
		return g.VerifyChangePolicy(t.Context(), record, authority, identityprofile.PlaneAdministration, command, now)
	}
	if err := verify(&base); err != nil {
		t.Fatalf("single-admin baseline wrongly requires MFA/approval: %v", err)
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
