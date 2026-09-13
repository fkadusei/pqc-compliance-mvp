package providermanagement

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPolicyProposalUsesCurrentPolicyAndClassifiesImpact(t *testing.T) {
	current, _ := BaselineBrowserChangePolicy("org-001", identityprofile.PlaneAdministration)
	at := time.Date(2026, 9, 12, 20, 0, 0, 0, time.UTC)
	for name, values := range map[string]struct {
		strength webaccess.AuthenticationStrength
		age      uint32
		approval bool
		impact   PolicyImpact
	}{
		"tightening": {webaccess.StrengthAAL2, 600, true, PolicyImpactTightening},
		"relaxing":   {webaccess.StrengthAAL1, 1800, false, PolicyImpactRelaxing},
		"mixed":      {webaccess.StrengthAAL2, 1800, false, PolicyImpactMixed},
	} {
		t.Run(name, func(t *testing.T) {
			request := PolicyProposalRequest{SchemaVersion: PolicyAuthoringSchemaVersion, RequestID: "proposal-001",
				Plane: current.Plane, ExpectedPolicyVersion: current.Version, ExpectedPolicyDigest: current.Digest,
				MinimumStrength: values.strength, MaximumAuthenticationAgeSeconds: values.age, RequireApproval: values.approval}
			proposal, err := BuildPolicyProposal(request, current, "subject-admin", at)
			if err != nil || proposal.Impact != values.impact || proposal.ProposedPolicy.Version != 2 ||
				proposal.ExpiresAt != at.Add(15*time.Minute) || ValidatePolicyProposal(proposal) != nil {
				t.Fatalf("proposal=%+v error=%v", proposal, err)
			}
		})
	}
}

func TestPolicyAuthoringRejectsAmbiguousWeakOrSubstitutedInput(t *testing.T) {
	current, err := BaselineBrowserChangePolicy("org-001", identityprofile.PlaneUser)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 9, 12, 20, 0, 0, 0, time.UTC)
	valid := PolicyProposalRequest{SchemaVersion: PolicyAuthoringSchemaVersion, RequestID: "proposal-001",
		Plane: current.Plane, ExpectedPolicyVersion: 1, ExpectedPolicyDigest: current.Digest,
		MinimumStrength: webaccess.StrengthAAL1, MaximumAuthenticationAgeSeconds: 600, RequireApproval: false}
	if err := ValidatePolicyProposalRequest(valid); err != nil {
		t.Fatalf("valid request rejected before parse: digest=%q error=%v", current.Digest, err)
	}
	body, _ := json.Marshal(valid)
	if _, err := ParsePolicyProposalRequest(body); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*PolicyProposalRequest){
		"unknown plane": func(v *PolicyProposalRequest) { v.Plane = "UNKNOWN" },
		"zero version":  func(v *PolicyProposalRequest) { v.ExpectedPolicyVersion = 0 },
		"wrong digest": func(v *PolicyProposalRequest) {
			v.ExpectedPolicyDigest = "sha256:" + current.Digest[len("sha3-384:"):len("sha3-384:")+64]
		},
		"unknown strength":    func(v *PolicyProposalRequest) { v.MinimumStrength = "AAL4" },
		"unbounded freshness": func(v *PolicyProposalRequest) { v.MaximumAuthenticationAgeSeconds = 0 },
		"excess freshness":    func(v *PolicyProposalRequest) { v.MaximumAuthenticationAgeSeconds = 86401 },
	} {
		t.Run(name, func(t *testing.T) {
			value := valid
			mutate(&value)
			if ValidatePolicyProposalRequest(value) == nil {
				t.Fatal("unsafe proposal accepted")
			}
		})
	}
	duplicate := []byte(`{"schema_version":"1.0.0","request_id":"proposal-001","request_id":"changed","access_plane":"USER","expected_policy_version":1,"expected_policy_digest":"` + current.Digest + `","minimum_strength":"AAL1","maximum_authentication_age_seconds":600,"require_approval":false}`)
	if _, err := ParsePolicyProposalRequest(duplicate); err == nil {
		t.Fatal("duplicate JSON accepted")
	}
	if _, err := BuildPolicyProposal(valid, current, "subject-admin", at); err != nil {
		t.Fatal(err)
	}
	changed := valid
	changed.ExpectedPolicyVersion = 2
	if _, err := BuildPolicyProposal(changed, current, "subject-admin", at); err == nil {
		t.Fatal("stale version accepted")
	}
	unchanged := valid
	unchanged.MaximumAuthenticationAgeSeconds = current.MaximumAuthenticationAgeSeconds
	if _, err := BuildPolicyProposal(unchanged, current, "subject-admin", at); err == nil {
		t.Fatal("no-op proposal accepted")
	}
}

func TestBrowserPolicyDigestRemainsStableWhenDigestIsSerialized(t *testing.T) {
	policy, _ := BaselineBrowserChangePolicy("org-001", identityprofile.PlaneAdministration)
	body, err := json.Marshal(policy)
	if err != nil || !json.Valid(body) {
		t.Fatal(err)
	}
	if digest, err := BrowserPolicyDigest(policy); err != nil || digest != policy.Digest {
		t.Fatal("serialized digest changed content identity")
	}
	var roundTrip BrowserChangePolicy
	if json.Unmarshal(body, &roundTrip) != nil || ValidateBrowserChangePolicy(roundTrip) != nil {
		t.Fatal("policy did not round trip")
	}
}

func TestPolicyProposalStatusAndWithdrawalContractsAreClosed(t *testing.T) {
	current, _ := BaselineBrowserChangePolicy("org-001", identityprofile.PlaneAdministration)
	request := PolicyProposalRequest{SchemaVersion: PolicyAuthoringSchemaVersion, RequestID: "proposal-lifecycle",
		Plane: current.Plane, ExpectedPolicyVersion: current.Version, ExpectedPolicyDigest: current.Digest,
		MinimumStrength: webaccess.StrengthAAL1, MaximumAuthenticationAgeSeconds: 600}
	proposal, _ := BuildPolicyProposal(request, current, "actor-subject",
		time.Date(2026, 9, 12, 22, 0, 0, 0, time.UTC))
	for _, status := range []PolicyProposalStatus{PolicyProposalAwaitingApproval, PolicyProposalReadyToActivate,
		PolicyProposalApplied, PolicyProposalWithdrawn, PolicyProposalSuperseded, PolicyProposalExpired} {
		if ValidatePolicyProposalView(PolicyProposalView{Proposal: proposal, Status: status}) != nil {
			t.Fatalf("valid lifecycle status rejected: %s", status)
		}
	}
	if ValidatePolicyProposalView(PolicyProposalView{Proposal: proposal, Status: "DELETED"}) == nil {
		t.Fatal("destructive proposal status accepted")
	}
	withdrawal := PolicyWithdrawalRequest{SchemaVersion: PolicyAuthoringSchemaVersion, RequestID: "withdraw-001",
		ProposalID: proposal.ProposalID, ExpectedPolicyVersion: current.Version,
		ExpectedPolicyDigest: current.Digest, ExpectedCommandDigest: proposal.CommandDigest}
	body, _ := json.Marshal(withdrawal)
	if parsed, err := ParsePolicyWithdrawalRequest(body); err != nil || parsed != withdrawal {
		t.Fatalf("withdrawal parse=%+v error=%v", parsed, err)
	}
	duplicate := []byte(strings.Replace(string(body), "\"request_id\":", "\"request_id\":\"other\",\"request_id\":", 1))
	if _, err := ParsePolicyWithdrawalRequest(duplicate); err == nil {
		t.Fatal("duplicate withdrawal JSON accepted")
	}
}

func FuzzPolicyAuthoringParsing(f *testing.F) {
	current, _ := BaselineBrowserChangePolicy("org-001", identityprofile.PlaneAdministration)
	proposal, _ := json.Marshal(PolicyProposalRequest{SchemaVersion: PolicyAuthoringSchemaVersion, RequestID: "proposal-001",
		Plane: current.Plane, ExpectedPolicyVersion: current.Version, ExpectedPolicyDigest: current.Digest,
		MinimumStrength: webaccess.StrengthAAL2, MaximumAuthenticationAgeSeconds: 600, RequireApproval: true})
	action, _ := json.Marshal(PolicyApprovalRequest{SchemaVersion: PolicyAuthoringSchemaVersion, RequestID: "approval-001",
		ProposalID: "proposal-001", ExpectedPolicyVersion: current.Version, ExpectedPolicyDigest: current.Digest,
		ExpectedCommandDigest: current.Digest})
	initialization, _ := json.Marshal(PolicyInitializationRequest{SchemaVersion: PolicyAuthoringSchemaVersion, RequestID: "initialize-001"})
	f.Add(proposal)
	f.Add(action)
	f.Add(initialization)
	f.Add([]byte(`{"schema_version":null}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if request, err := ParsePolicyProposalRequest(body); err == nil && ValidatePolicyProposalRequest(request) != nil {
			t.Fatal("invalid proposal request escaped strict parsing")
		}
		if request, err := ParsePolicyApprovalRequest(body); err == nil && ValidatePolicyApprovalRequest(request) != nil {
			t.Fatal("invalid approval request escaped strict parsing")
		}
		if request, err := ParsePolicyWithdrawalRequest(body); err == nil && ValidatePolicyWithdrawalRequest(request) != nil {
			t.Fatal("invalid withdrawal request escaped strict parsing")
		}
		if request, err := ParsePolicyInitializationRequest(body); err == nil && ValidatePolicyInitializationRequest(request) != nil {
			t.Fatal("invalid initialization request escaped strict parsing")
		}
	})
}
