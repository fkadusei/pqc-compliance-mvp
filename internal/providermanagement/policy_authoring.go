package providermanagement

import (
	"encoding/json"
	"math"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	PolicyAuthoringSchemaVersion                 = "1.0.0"
	MinimumPolicyAuthenticationAgeSeconds uint32 = 60
	MaximumPolicyAuthenticationAgeSeconds uint32 = 86400
	MaximumPolicyProposalAge                     = 15 * time.Minute
	MaximumPolicyApprovalAge                     = 5 * time.Minute
)

type PolicyImpact string
type PolicyProposalStatus string

const (
	PolicyImpactTightening         PolicyImpact         = "TIGHTENING"
	PolicyImpactRelaxing           PolicyImpact         = "RELAXING"
	PolicyImpactMixed              PolicyImpact         = "MIXED"
	PolicyProposalAwaitingApproval PolicyProposalStatus = "AWAITING_APPROVAL"
	PolicyProposalReadyToActivate  PolicyProposalStatus = "READY_TO_ACTIVATE"
	PolicyProposalApplied          PolicyProposalStatus = "APPLIED"
	PolicyProposalWithdrawn        PolicyProposalStatus = "WITHDRAWN"
	PolicyProposalSuperseded       PolicyProposalStatus = "SUPERSEDED"
	PolicyProposalExpired          PolicyProposalStatus = "EXPIRED"
)

type PolicyProposalRequest struct {
	SchemaVersion                   string                           `json:"schema_version"`
	RequestID                       string                           `json:"request_id"`
	Plane                           identityprofile.AccessPlane      `json:"access_plane"`
	ExpectedPolicyVersion           uint64                           `json:"expected_policy_version"`
	ExpectedPolicyDigest            string                           `json:"expected_policy_digest"`
	MinimumStrength                 webaccess.AuthenticationStrength `json:"minimum_strength"`
	MaximumAuthenticationAgeSeconds uint32                           `json:"maximum_authentication_age_seconds"`
	RequireApproval                 bool                             `json:"require_approval"`
}

type PolicyProposal struct {
	SchemaVersion  string              `json:"schema_version"`
	OrganizationID string              `json:"organization_id"`
	ProposalID     string              `json:"proposal_id"`
	ActorSubject   string              `json:"actor_subject"`
	CurrentPolicy  BrowserChangePolicy `json:"current_policy"`
	ProposedPolicy BrowserChangePolicy `json:"proposed_policy"`
	CommandDigest  string              `json:"command_digest"`
	Impact         PolicyImpact        `json:"impact"`
	CreatedAt      time.Time           `json:"created_at"`
	ExpiresAt      time.Time           `json:"expires_at"`
	Replayed       bool                `json:"replayed"`
}

type PolicyApprovalRequest struct {
	SchemaVersion         string `json:"schema_version"`
	RequestID             string `json:"request_id"`
	ProposalID            string `json:"proposal_id"`
	ExpectedPolicyVersion uint64 `json:"expected_policy_version"`
	ExpectedPolicyDigest  string `json:"expected_policy_digest"`
	ExpectedCommandDigest string `json:"expected_command_digest"`
}

type PolicyApplyRequest = PolicyApprovalRequest

type PolicyInitializationRequest struct {
	SchemaVersion string `json:"schema_version"`
	RequestID     string `json:"request_id"`
}

type PolicyApprovalResult struct {
	SchemaVersion   string                      `json:"schema_version"`
	OrganizationID  string                      `json:"organization_id"`
	ApprovalID      string                      `json:"approval_id"`
	ProposalID      string                      `json:"proposal_id"`
	Plane           identityprofile.AccessPlane `json:"access_plane"`
	ActorSubject    string                      `json:"actor_subject"`
	ApproverSubject string                      `json:"approver_subject"`
	CommandDigest   string                      `json:"command_digest"`
	PolicyDigest    string                      `json:"policy_digest"`
	ApprovedAt      time.Time                   `json:"approved_at"`
	ExpiresAt       time.Time                   `json:"expires_at"`
	Replayed        bool                        `json:"replayed"`
}

type PolicyApplyResult struct {
	SchemaVersion        string              `json:"schema_version"`
	RequestID            string              `json:"request_id"`
	ProposalID           string              `json:"proposal_id"`
	PreviousPolicyDigest string              `json:"previous_policy_digest"`
	Policy               BrowserChangePolicy `json:"policy"`
	AppliedAt            time.Time           `json:"applied_at"`
	Replayed             bool                `json:"replayed"`
}

type PolicyInitializationResult struct {
	SchemaVersion string                `json:"schema_version"`
	RequestID     string                `json:"request_id"`
	Policies      []BrowserChangePolicy `json:"policies"`
	InitializedAt time.Time             `json:"initialized_at"`
	Replayed      bool                  `json:"replayed"`
}

type PolicyProposalView struct {
	Proposal PolicyProposal       `json:"proposal"`
	Status   PolicyProposalStatus `json:"status"`
}

type PolicyWithdrawalRequest struct {
	SchemaVersion         string `json:"schema_version"`
	RequestID             string `json:"request_id"`
	ProposalID            string `json:"proposal_id"`
	ExpectedPolicyVersion uint64 `json:"expected_policy_version"`
	ExpectedPolicyDigest  string `json:"expected_policy_digest"`
	ExpectedCommandDigest string `json:"expected_command_digest"`
}

type PolicyWithdrawalResult struct {
	SchemaVersion  string    `json:"schema_version"`
	OrganizationID string    `json:"organization_id"`
	RequestID      string    `json:"request_id"`
	ProposalID     string    `json:"proposal_id"`
	ActorSubject   string    `json:"actor_subject"`
	WithdrawnAt    time.Time `json:"withdrawn_at"`
	Replayed       bool      `json:"replayed"`
}

func ParsePolicyProposalRequest(body []byte) (PolicyProposalRequest, error) {
	var request PolicyProposalRequest
	if parseStrict(body, &request) != nil || ValidatePolicyProposalRequest(request) != nil {
		return PolicyProposalRequest{}, ErrInvalidContract
	}
	return request, nil
}

func ValidatePolicyProposalRequest(request PolicyProposalRequest) error {
	if request.SchemaVersion != PolicyAuthoringSchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		(request.Plane != identityprofile.PlaneAdministration && request.Plane != identityprofile.PlaneUser) ||
		request.ExpectedPolicyVersion == 0 || !sha3Digest(request.ExpectedPolicyDigest) ||
		strengthRank(request.MinimumStrength) == 0 ||
		request.MaximumAuthenticationAgeSeconds < MinimumPolicyAuthenticationAgeSeconds ||
		request.MaximumAuthenticationAgeSeconds > MaximumPolicyAuthenticationAgeSeconds {
		return ErrInvalidContract
	}
	return nil
}

func PolicyProposalCommandDigest(request PolicyProposalRequest) (string, error) {
	if ValidatePolicyProposalRequest(request) != nil {
		return "", ErrInvalidContract
	}
	body, err := json.Marshal(request)
	if err != nil || len(body) > MaximumRequestBytes {
		return "", ErrInvalidContract
	}
	return contentdigest.Compute(body, contentdigest.SHA3_384)
}

func BuildPolicyProposal(request PolicyProposalRequest, current BrowserChangePolicy, actorSubject string,
	at time.Time) (PolicyProposal, error) {
	if ValidatePolicyProposalRequest(request) != nil || ValidateBrowserChangePolicy(current) != nil ||
		!validSubject(actorSubject) || !canonicalTime(at) || current.Plane != request.Plane ||
		current.Version != request.ExpectedPolicyVersion || current.Digest != request.ExpectedPolicyDigest ||
		current.Version == math.MaxUint64 {
		return PolicyProposal{}, ErrInvalidContract
	}
	proposed := BrowserChangePolicy{SchemaVersion: SchemaVersion, OrganizationID: current.OrganizationID,
		Plane: current.Plane, Version: current.Version + 1, MinimumStrength: request.MinimumStrength,
		MaximumAuthenticationAgeSeconds: request.MaximumAuthenticationAgeSeconds,
		RequireApproval:                 request.RequireApproval}
	digest, err := BrowserPolicyDigest(proposed)
	if err != nil {
		return PolicyProposal{}, ErrInvalidContract
	}
	proposed.Digest = digest
	impact, err := CompareBrowserChangePolicies(current, proposed)
	if err != nil {
		return PolicyProposal{}, err
	}
	commandDigest, err := PolicyProposalCommandDigest(request)
	if err != nil {
		return PolicyProposal{}, err
	}
	return PolicyProposal{SchemaVersion: PolicyAuthoringSchemaVersion, OrganizationID: current.OrganizationID,
		ProposalID: request.RequestID, ActorSubject: actorSubject, CurrentPolicy: current,
		ProposedPolicy: proposed, CommandDigest: commandDigest, Impact: impact,
		CreatedAt: at, ExpiresAt: at.Add(MaximumPolicyProposalAge)}, nil
}

func CompareBrowserChangePolicies(current, proposed BrowserChangePolicy) (PolicyImpact, error) {
	if ValidateBrowserChangePolicy(current) != nil || ValidateBrowserChangePolicy(proposed) != nil ||
		current.OrganizationID != proposed.OrganizationID || current.Plane != proposed.Plane ||
		proposed.Version != current.Version+1 {
		return "", ErrInvalidContract
	}
	stronger, weaker := false, false
	compare := func(value int) {
		if value > 0 {
			stronger = true
		}
		if value < 0 {
			weaker = true
		}
	}
	compare(strengthRank(proposed.MinimumStrength) - strengthRank(current.MinimumStrength))
	switch {
	case proposed.MaximumAuthenticationAgeSeconds < current.MaximumAuthenticationAgeSeconds:
		stronger = true
	case proposed.MaximumAuthenticationAgeSeconds > current.MaximumAuthenticationAgeSeconds:
		weaker = true
	}
	if proposed.RequireApproval != current.RequireApproval {
		if proposed.RequireApproval {
			stronger = true
		} else {
			weaker = true
		}
	}
	switch {
	case stronger && weaker:
		return PolicyImpactMixed, nil
	case stronger:
		return PolicyImpactTightening, nil
	case weaker:
		return PolicyImpactRelaxing, nil
	default:
		return "", ErrConflict
	}
}

func ValidatePolicyProposal(proposal PolicyProposal) error {
	if proposal.SchemaVersion != PolicyAuthoringSchemaVersion || webaccess.ValidateOrganizationID(proposal.OrganizationID) != nil ||
		!identifierPattern.MatchString(proposal.ProposalID) || !validSubject(proposal.ActorSubject) ||
		ValidateBrowserChangePolicy(proposal.CurrentPolicy) != nil || ValidateBrowserChangePolicy(proposal.ProposedPolicy) != nil ||
		proposal.CurrentPolicy.OrganizationID != proposal.OrganizationID || proposal.ProposedPolicy.OrganizationID != proposal.OrganizationID ||
		proposal.CurrentPolicy.Plane != proposal.ProposedPolicy.Plane ||
		!sha3Digest(proposal.CommandDigest) || !canonicalTime(proposal.CreatedAt) || !canonicalTime(proposal.ExpiresAt) ||
		proposal.ExpiresAt.Sub(proposal.CreatedAt) != MaximumPolicyProposalAge {
		return ErrInvalidContract
	}
	request := PolicyProposalRequest{SchemaVersion: PolicyAuthoringSchemaVersion, RequestID: proposal.ProposalID,
		Plane: proposal.CurrentPolicy.Plane, ExpectedPolicyVersion: proposal.CurrentPolicy.Version,
		ExpectedPolicyDigest: proposal.CurrentPolicy.Digest, MinimumStrength: proposal.ProposedPolicy.MinimumStrength,
		MaximumAuthenticationAgeSeconds: proposal.ProposedPolicy.MaximumAuthenticationAgeSeconds,
		RequireApproval:                 proposal.ProposedPolicy.RequireApproval}
	digest, err := PolicyProposalCommandDigest(request)
	impact, impactErr := CompareBrowserChangePolicies(proposal.CurrentPolicy, proposal.ProposedPolicy)
	if err != nil || impactErr != nil || digest != proposal.CommandDigest || impact != proposal.Impact {
		return ErrInvalidContract
	}
	return nil
}

func ParsePolicyApprovalRequest(body []byte) (PolicyApprovalRequest, error) {
	var request PolicyApprovalRequest
	if parseStrict(body, &request) != nil || ValidatePolicyApprovalRequest(request) != nil {
		return PolicyApprovalRequest{}, ErrInvalidContract
	}
	return request, nil
}

func ParsePolicyApplyRequest(body []byte) (PolicyApplyRequest, error) {
	return ParsePolicyApprovalRequest(body)
}

func ValidatePolicyApprovalRequest(request PolicyApprovalRequest) error {
	if request.SchemaVersion != PolicyAuthoringSchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		!identifierPattern.MatchString(request.ProposalID) || request.ExpectedPolicyVersion == 0 || request.ExpectedPolicyVersion == math.MaxUint64 ||
		!sha3Digest(request.ExpectedPolicyDigest) || !sha3Digest(request.ExpectedCommandDigest) {
		return ErrInvalidContract
	}
	return nil
}

func ParsePolicyInitializationRequest(body []byte) (PolicyInitializationRequest, error) {
	var request PolicyInitializationRequest
	if parseStrict(body, &request) != nil || ValidatePolicyInitializationRequest(request) != nil {
		return PolicyInitializationRequest{}, ErrInvalidContract
	}
	return request, nil
}

func ValidatePolicyInitializationRequest(request PolicyInitializationRequest) error {
	if request.SchemaVersion != PolicyAuthoringSchemaVersion || !identifierPattern.MatchString(request.RequestID) {
		return ErrInvalidContract
	}
	return nil
}

func ValidatePolicyApprovalResult(result PolicyApprovalResult) error {
	if result.SchemaVersion != PolicyAuthoringSchemaVersion || webaccess.ValidateOrganizationID(result.OrganizationID) != nil ||
		!identifierPattern.MatchString(result.ApprovalID) ||
		!identifierPattern.MatchString(result.ProposalID) ||
		(result.Plane != identityprofile.PlaneAdministration && result.Plane != identityprofile.PlaneUser) ||
		!validSubject(result.ActorSubject) || !validSubject(result.ApproverSubject) ||
		result.ActorSubject == result.ApproverSubject || !sha3Digest(result.CommandDigest) ||
		!sha3Digest(result.PolicyDigest) || !canonicalTime(result.ApprovedAt) || !canonicalTime(result.ExpiresAt) ||
		!result.ExpiresAt.After(result.ApprovedAt) || result.ExpiresAt.Sub(result.ApprovedAt) > MaximumPolicyApprovalAge {
		return ErrInvalidContract
	}
	return nil
}

func ValidatePolicyApplyResult(result PolicyApplyResult) error {
	if result.SchemaVersion != PolicyAuthoringSchemaVersion || !identifierPattern.MatchString(result.RequestID) ||
		!identifierPattern.MatchString(result.ProposalID) || !sha3Digest(result.PreviousPolicyDigest) ||
		ValidateBrowserChangePolicy(result.Policy) != nil || result.Policy.Version < 2 ||
		result.Policy.Digest == result.PreviousPolicyDigest || !canonicalTime(result.AppliedAt) {
		return ErrInvalidContract
	}
	return nil
}

func ValidatePolicyInitializationResult(result PolicyInitializationResult) error {
	if result.SchemaVersion != PolicyAuthoringSchemaVersion || !identifierPattern.MatchString(result.RequestID) ||
		len(result.Policies) != 2 || result.Policies[0].Plane != identityprofile.PlaneAdministration ||
		result.Policies[1].Plane != identityprofile.PlaneUser ||
		result.Policies[0].OrganizationID != result.Policies[1].OrganizationID ||
		ValidateBrowserChangePolicy(result.Policies[0]) != nil || ValidateBrowserChangePolicy(result.Policies[1]) != nil ||
		!canonicalTime(result.InitializedAt) {
		return ErrInvalidContract
	}
	return nil
}

func ValidatePolicyProposalView(view PolicyProposalView) error {
	if ValidatePolicyProposal(view.Proposal) != nil {
		return ErrInvalidContract
	}
	switch view.Status {
	case PolicyProposalAwaitingApproval, PolicyProposalReadyToActivate, PolicyProposalApplied,
		PolicyProposalWithdrawn, PolicyProposalSuperseded, PolicyProposalExpired:
		return nil
	default:
		return ErrInvalidContract
	}
}

func ParsePolicyWithdrawalRequest(body []byte) (PolicyWithdrawalRequest, error) {
	var request PolicyWithdrawalRequest
	if parseStrict(body, &request) != nil || ValidatePolicyWithdrawalRequest(request) != nil {
		return PolicyWithdrawalRequest{}, ErrInvalidContract
	}
	return request, nil
}

func ValidatePolicyWithdrawalRequest(request PolicyWithdrawalRequest) error {
	return ValidatePolicyApprovalRequest(PolicyApprovalRequest(request))
}

func ValidatePolicyWithdrawalResult(result PolicyWithdrawalResult) error {
	if result.SchemaVersion != PolicyAuthoringSchemaVersion || webaccess.ValidateOrganizationID(result.OrganizationID) != nil ||
		!identifierPattern.MatchString(result.RequestID) || !identifierPattern.MatchString(result.ProposalID) ||
		!validSubject(result.ActorSubject) || !canonicalTime(result.WithdrawnAt) {
		return ErrInvalidContract
	}
	return nil
}

func sha3Digest(value string) bool {
	algorithm, _, err := contentdigest.Parse(value)
	return err == nil && algorithm == contentdigest.SHA3_384
}
