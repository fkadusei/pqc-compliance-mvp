package providermanagement

import (
	"context"
	"encoding/json"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

// These sources are authenticated server-side adapters. Browser commands never
// contain grants, policy, approvals, session custody, or immutable subjects.
type AdministratorGrant struct {
	OrganizationID, ProviderID, Subject, GroupID string
	Version                                      uint64
	Active                                       bool
	ObservedAt, ExpiresAt                        time.Time
}
type AdministratorGrantSource interface {
	RequiredGroup(context.Context, string, string) (string, error)
	CurrentGrant(context.Context, string, string, string) (AdministratorGrant, error)
}
type BrowserSessionCustody interface {
	ValidateBrowserSession(context.Context, webaccess.SessionRecord, time.Time) error
}
type BrowserChangePolicy struct {
	SchemaVersion                   string                           `json:"schema_version"`
	OrganizationID                  string                           `json:"organization_id"`
	Plane                           identityprofile.AccessPlane      `json:"access_plane"`
	Version                         uint64                           `json:"version"`
	MinimumStrength                 webaccess.AuthenticationStrength `json:"minimum_strength"`
	MaximumAuthenticationAgeSeconds uint32                           `json:"maximum_authentication_age_seconds"`
	RequireApproval                 bool                             `json:"require_approval"`
	Digest                          string                           `json:"-"`
}
type BrowserApproval struct {
	OrganizationID, ActorSubject, ApproverSubject, CommandDigest, PolicyDigest string
	ApprovedAt, ExpiresAt                                                      time.Time
}
type BrowserPolicySource interface {
	CurrentBrowserPolicy(context.Context, string, identityprofile.AccessPlane) (BrowserChangePolicy, error)
	CurrentBrowserApproval(context.Context, string, string, string) (BrowserApproval, error)
}
type BrowserGovernance struct {
	grants   AdministratorGrantSource
	custody  BrowserSessionCustody
	policies BrowserPolicySource
}

func NewBrowserGovernance(grants AdministratorGrantSource, custody BrowserSessionCustody, policies BrowserPolicySource) (*BrowserGovernance, error) {
	if grants == nil || custody == nil || policies == nil {
		return nil, ErrUnavailable
	}
	return &BrowserGovernance{grants, custody, policies}, nil
}

func BrowserPolicyDigest(policy BrowserChangePolicy) (string, error) {
	if policy.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(policy.OrganizationID) != nil || (policy.Plane != identityprofile.PlaneAdministration && policy.Plane != identityprofile.PlaneUser) || policy.Version == 0 ||
		strengthRank(policy.MinimumStrength) == 0 || policy.MaximumAuthenticationAgeSeconds > 86400 {
		return "", ErrInvalidContract
	}
	body, err := json.Marshal(policy)
	if err != nil {
		return "", ErrInvalidContract
	}
	return contentdigest.Compute(body, contentdigest.SHA3_384)
}

func (governance *BrowserGovernance) VerifyCurrentAdministrator(ctx context.Context, record webaccess.SessionRecord, authority Authority, at time.Time) error {
	if governance == nil || !validBrowserSession(record, authority, at) {
		return ErrForbidden
	}
	group, err := governance.grants.RequiredGroup(ctx, record.OrganizationID, record.ProviderID)
	if err != nil || !boundedText(group, 1, 512) {
		return ErrForbidden
	}
	grant, err := governance.grants.CurrentGrant(ctx, record.OrganizationID, record.ProviderID, record.Subject)
	if err != nil || !grant.Active || grant.Version == 0 || grant.OrganizationID != record.OrganizationID || grant.ProviderID != record.ProviderID || grant.Subject != record.Subject || grant.GroupID != group ||
		!canonicalTime(grant.ObservedAt) || !canonicalTime(grant.ExpiresAt) || grant.ObservedAt.After(at) || !grant.ExpiresAt.After(at) || grant.ExpiresAt.Sub(grant.ObservedAt) > 30*time.Second {
		return ErrForbidden
	}
	if governance.custody.ValidateBrowserSession(ctx, record.DefensiveCopy(), at) != nil {
		return ErrForbidden
	}
	return nil
}

func (governance *BrowserGovernance) VerifyChangePolicy(ctx context.Context, record webaccess.SessionRecord, authority Authority, plane identityprofile.AccessPlane, command BrowserCommand, at time.Time) error {
	if governance == nil || !validBrowserSession(record, authority, at) {
		return ErrForbidden
	}
	policy, err := governance.policies.CurrentBrowserPolicy(ctx, authority.Principal.OrganizationID, plane)
	digest, digestErr := BrowserPolicyDigest(policy)
	if err != nil || digestErr != nil || digest != policy.Digest || policy.OrganizationID != authority.Principal.OrganizationID || policy.Plane != plane || strengthRank(record.Strength) < strengthRank(policy.MinimumStrength) ||
		record.AuthenticatedAt.After(at) || (policy.MaximumAuthenticationAgeSeconds > 0 && at.Sub(record.AuthenticatedAt) > time.Duration(policy.MaximumAuthenticationAgeSeconds)*time.Second) {
		return ErrForbidden
	}
	commandDigest, err := command.Digest()
	if err != nil {
		return ErrInvalidContract
	}
	if !policy.RequireApproval {
		return nil
	}
	approval, err := governance.policies.CurrentBrowserApproval(ctx, policy.OrganizationID, commandDigest, digest)
	if err != nil || approval.OrganizationID != policy.OrganizationID || approval.ActorSubject != authority.Principal.Subject || !validSubject(approval.ApproverSubject) || approval.ApproverSubject == approval.ActorSubject ||
		approval.CommandDigest != commandDigest || approval.PolicyDigest != digest || !canonicalTime(approval.ApprovedAt) || !canonicalTime(approval.ExpiresAt) || approval.ApprovedAt.After(at) ||
		!approval.ExpiresAt.After(at) || approval.ExpiresAt.Sub(approval.ApprovedAt) > 5*time.Minute {
		return ErrForbidden
	}
	return nil
}

func validBrowserSession(record webaccess.SessionRecord, authority Authority, at time.Time) bool {
	if ValidateAuthority(authority) != nil || webaccess.ValidateSessionRecord(record, webaccess.SessionPolicy{IdleTTL: webaccess.MaximumIdleTTL, AbsoluteTTL: webaccess.MaximumAbsoluteTTL}) != nil ||
		record.OrganizationID != authority.Principal.OrganizationID || record.Subject != authority.Principal.Subject || record.State != webaccess.SessionActive || record.RevocationVersion != authority.Principal.RevocationVersion ||
		!canonicalTime(at) || at.Before(record.IssuedAt) || !at.Before(record.IdleExpiresAt) || !at.Before(record.AbsoluteExpiresAt) {
		return false
	}
	if authority.Kind == AuthorityManagedLocal {
		return record.ProviderID == InstalledManagedLocalProviderID
	}
	return record.ProviderID == authority.ActorProviderID && record.Key == authority.ActorSession
}
func strengthRank(strength webaccess.AuthenticationStrength) int {
	switch strength {
	case webaccess.StrengthAAL1:
		return 1
	case webaccess.StrengthAAL2:
		return 2
	case webaccess.StrengthAAL3:
		return 3
	default:
		return 0
	}
}
