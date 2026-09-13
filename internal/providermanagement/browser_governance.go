package providermanagement

import (
	"context"
	"encoding/json"
	"reflect"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	MaximumBrowserGovernanceResolution           = 5 * time.Second
	BaselineMaximumAuthenticationAgeSeconds      = 900
	ProviderChangePolicyProvisioningActorSubject = "system:organization-provisioning"
)

type BrowserGovernanceSource interface {
	Descriptor() webaccess.AdapterDescriptor
}

// These sources are authenticated server-side adapters. Browser commands never
// contain grants, policy, approvals, session custody, or immutable subjects.
type AdministratorGrant struct {
	OrganizationID, ProviderID, Subject, GroupID string
	Version                                      uint64
	Active                                       bool
	ObservedAt, ExpiresAt                        time.Time
}
type AdministratorGrantSource interface {
	BrowserGovernanceSource
	RequiredGroup(context.Context, string, string, time.Time) (string, error)
	CurrentGrant(context.Context, string, string, string, time.Time) (AdministratorGrant, error)
}
type BrowserSessionCustody interface {
	BrowserGovernanceSource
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
	Digest                          string                           `json:"policy_digest"`
}
type BrowserApproval struct {
	OrganizationID, ActorSubject, ApproverSubject, CommandDigest, PolicyDigest string
	ApprovedAt, ExpiresAt                                                      time.Time
}
type BrowserPolicySource interface {
	BrowserGovernanceSource
	CurrentBrowserPolicy(context.Context, string, identityprofile.AccessPlane, time.Time) (BrowserChangePolicy, error)
}
type BrowserApprovalSource interface {
	BrowserGovernanceSource
	CurrentBrowserApproval(context.Context, string, string, string, string, time.Time) (BrowserApproval, error)
}
type BrowserProviderTestSource interface {
	BrowserGovernanceSource
	Tester
}
type BrowserGovernance struct {
	mode      webaccess.DeploymentMode
	grants    AdministratorGrantSource
	custody   BrowserSessionCustody
	policies  BrowserPolicySource
	approvals BrowserApprovalSource
	sources   map[string]struct{}
}

// NewBrowserGovernance is the explicit evaluation-only constructor. Production
// composition must use NewProductionBrowserGovernance and four independently
// identified production-class sources.
func NewBrowserGovernance(grants AdministratorGrantSource, custody BrowserSessionCustody,
	policies BrowserPolicySource, approvals BrowserApprovalSource) (*BrowserGovernance, error) {
	return newBrowserGovernance(webaccess.ModeEvaluation, grants, custody, policies, approvals)
}

func NewProductionBrowserGovernance(grants AdministratorGrantSource, custody BrowserSessionCustody,
	policies BrowserPolicySource, approvals BrowserApprovalSource) (*BrowserGovernance, error) {
	return newBrowserGovernance(webaccess.ModeProduction, grants, custody, policies, approvals)
}

func newBrowserGovernance(mode webaccess.DeploymentMode, grants AdministratorGrantSource, custody BrowserSessionCustody,
	policies BrowserPolicySource, approvals BrowserApprovalSource) (*BrowserGovernance, error) {
	if grants == nil || custody == nil || policies == nil || approvals == nil ||
		(mode != webaccess.ModeEvaluation && mode != webaccess.ModeProduction) {
		return nil, ErrUnavailable
	}
	names := map[string]struct{}{}
	for _, source := range []BrowserGovernanceSource{grants, custody, policies, approvals} {
		descriptor, valid := browserGovernanceSourceDescriptor(source)
		if !valid ||
			(mode == webaccess.ModeProduction && descriptor.Class != webaccess.ClassProduction) ||
			(mode == webaccess.ModeEvaluation && descriptor.Class != webaccess.ClassEvaluation) {
			return nil, ErrUnavailable
		}
		if mode == webaccess.ModeProduction {
			if _, exists := names[descriptor.Name]; exists {
				return nil, ErrUnavailable
			}
			names[descriptor.Name] = struct{}{}
		}
	}
	return &BrowserGovernance{mode: mode, grants: grants, custody: custody, policies: policies, approvals: approvals,
		sources: names}, nil
}

func browserGovernanceSourceDescriptor(source BrowserGovernanceSource) (webaccess.AdapterDescriptor, bool) {
	if source == nil {
		return webaccess.AdapterDescriptor{}, false
	}
	value := reflect.ValueOf(source)
	if !value.IsValid() || ((value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface || value.Kind() == reflect.Map ||
		value.Kind() == reflect.Slice || value.Kind() == reflect.Func || value.Kind() == reflect.Chan) && value.IsNil()) {
		return webaccess.AdapterDescriptor{}, false
	}
	descriptor := source.Descriptor()
	return descriptor, webaccess.ValidateAdapterDescriptor(descriptor) == nil
}

func BrowserPolicyDigest(policy BrowserChangePolicy) (string, error) {
	if policy.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(policy.OrganizationID) != nil || (policy.Plane != identityprofile.PlaneAdministration && policy.Plane != identityprofile.PlaneUser) || policy.Version == 0 ||
		strengthRank(policy.MinimumStrength) == 0 ||
		policy.MaximumAuthenticationAgeSeconds < MinimumPolicyAuthenticationAgeSeconds ||
		policy.MaximumAuthenticationAgeSeconds > MaximumPolicyAuthenticationAgeSeconds {
		return "", ErrInvalidContract
	}
	body, err := json.Marshal(struct {
		SchemaVersion                   string                           `json:"schema_version"`
		OrganizationID                  string                           `json:"organization_id"`
		Plane                           identityprofile.AccessPlane      `json:"access_plane"`
		Version                         uint64                           `json:"version"`
		MinimumStrength                 webaccess.AuthenticationStrength `json:"minimum_strength"`
		MaximumAuthenticationAgeSeconds uint32                           `json:"maximum_authentication_age_seconds"`
		RequireApproval                 bool                             `json:"require_approval"`
	}{policy.SchemaVersion, policy.OrganizationID, policy.Plane, policy.Version, policy.MinimumStrength,
		policy.MaximumAuthenticationAgeSeconds, policy.RequireApproval})
	if err != nil {
		return "", ErrInvalidContract
	}
	return contentdigest.Compute(body, contentdigest.SHA3_384)
}

func ValidateBrowserChangePolicy(policy BrowserChangePolicy) error {
	digest, err := BrowserPolicyDigest(policy)
	if err != nil || digest != policy.Digest {
		return ErrInvalidContract
	}
	return nil
}

func BaselineBrowserChangePolicy(organizationID string,
	plane identityprofile.AccessPlane) (BrowserChangePolicy, error) {
	policy := BrowserChangePolicy{SchemaVersion: SchemaVersion, OrganizationID: organizationID, Plane: plane,
		Version: 1, MinimumStrength: webaccess.StrengthAAL1,
		MaximumAuthenticationAgeSeconds: BaselineMaximumAuthenticationAgeSeconds, RequireApproval: false}
	digest, err := BrowserPolicyDigest(policy)
	if err != nil {
		return BrowserChangePolicy{}, err
	}
	policy.Digest = digest
	return policy, nil
}

func (governance *BrowserGovernance) VerifyCurrentAdministrator(ctx context.Context, record webaccess.SessionRecord, authority Authority, at time.Time) error {
	if governance == nil || ctx == nil || ctx.Err() != nil || !validBrowserSession(record, authority, at) {
		return ErrForbidden
	}
	operation, cancel := context.WithTimeout(ctx, MaximumBrowserGovernanceResolution)
	defer cancel()
	group, err := governance.grants.RequiredGroup(operation, record.OrganizationID, record.ProviderID, at)
	if err != nil || !boundedText(group, 1, 512) {
		return ErrForbidden
	}
	grant, err := governance.grants.CurrentGrant(operation, record.OrganizationID, record.ProviderID, record.Subject, at)
	if err != nil || operation.Err() != nil || ValidateAdministratorGrant(grant, record.OrganizationID, record.ProviderID, record.Subject, group, at) != nil {
		return ErrForbidden
	}
	if governance.custody.ValidateBrowserSession(operation, record.DefensiveCopy(), at) != nil || operation.Err() != nil {
		return ErrForbidden
	}
	return nil
}

func (governance *BrowserGovernance) VerifyChangePolicy(ctx context.Context, record webaccess.SessionRecord, authority Authority, plane identityprofile.AccessPlane, command BrowserCommand, at time.Time) error {
	commandDigest, err := command.Digest()
	if err != nil {
		return ErrInvalidContract
	}
	return governance.VerifyChangePolicyDigest(ctx, record, authority, plane, commandDigest, at)
}

// CurrentChangePolicy verifies the current administrator session against the
// active policy's assurance and freshness requirements. It deliberately does
// not satisfy an independent-approval requirement; callers use it to author or
// review an immutable proposal, not to apply the proposed policy.
func (governance *BrowserGovernance) CurrentChangePolicy(ctx context.Context, record webaccess.SessionRecord,
	authority Authority, plane identityprofile.AccessPlane, at time.Time) (BrowserChangePolicy, error) {
	if governance == nil || ctx == nil || ctx.Err() != nil || !validBrowserSession(record, authority, at) {
		return BrowserChangePolicy{}, ErrForbidden
	}
	operation, cancel := context.WithTimeout(ctx, MaximumBrowserGovernanceResolution)
	defer cancel()
	return governance.currentChangePolicy(operation, record, authority, plane, at)
}

func (governance *BrowserGovernance) currentChangePolicy(operation context.Context, record webaccess.SessionRecord,
	authority Authority, plane identityprofile.AccessPlane, at time.Time) (BrowserChangePolicy, error) {
	policy, err := governance.policies.CurrentBrowserPolicy(operation, authority.Principal.OrganizationID, plane, at)
	digest, digestErr := BrowserPolicyDigest(policy)
	if err != nil || operation.Err() != nil || digestErr != nil || digest != policy.Digest || policy.OrganizationID != authority.Principal.OrganizationID || policy.Plane != plane || strengthRank(record.Strength) < strengthRank(policy.MinimumStrength) ||
		record.AuthenticatedAt.After(at) || (policy.MaximumAuthenticationAgeSeconds > 0 && at.Sub(record.AuthenticatedAt) > time.Duration(policy.MaximumAuthenticationAgeSeconds)*time.Second) {
		return BrowserChangePolicy{}, ErrForbidden
	}
	return policy, nil
}

// VerifyChangePolicyDigest applies the currently active policy to an exact
// SHA3-384 command identity. The proposed replacement is never consulted.
func (governance *BrowserGovernance) VerifyChangePolicyDigest(ctx context.Context, record webaccess.SessionRecord,
	authority Authority, plane identityprofile.AccessPlane, commandDigest string, at time.Time) error {
	return governance.verifyChangePolicyDigest(ctx, record, authority, plane, commandDigest, false, at)
}

// VerifyPolicyReplacement applies the current policy and may additionally
// require an exact independent approval when a replacement turns on future
// two-administrator enforcement. The target policy cannot authorize any other
// aspect of its own activation.
func (governance *BrowserGovernance) VerifyPolicyReplacement(ctx context.Context, record webaccess.SessionRecord,
	authority Authority, plane identityprofile.AccessPlane, commandDigest string, requireIndependentApproval bool,
	at time.Time) error {
	return governance.verifyChangePolicyDigest(ctx, record, authority, plane, commandDigest, requireIndependentApproval, at)
}

func (governance *BrowserGovernance) verifyChangePolicyDigest(ctx context.Context, record webaccess.SessionRecord,
	authority Authority, plane identityprofile.AccessPlane, commandDigest string, requireIndependentApproval bool,
	at time.Time) error {
	if governance == nil || ctx == nil || ctx.Err() != nil || !validBrowserSession(record, authority, at) || !sha3Digest(commandDigest) {
		return ErrForbidden
	}
	operation, cancel := context.WithTimeout(ctx, MaximumBrowserGovernanceResolution)
	defer cancel()
	policy, err := governance.currentChangePolicy(operation, record, authority, plane, at)
	if err != nil {
		return ErrForbidden
	}
	digest := policy.Digest
	if !policy.RequireApproval && !requireIndependentApproval {
		return nil
	}
	approval, err := governance.approvals.CurrentBrowserApproval(operation, policy.OrganizationID,
		authority.Principal.Subject, commandDigest, digest, at)
	if err != nil || approval.OrganizationID != policy.OrganizationID || approval.ActorSubject != authority.Principal.Subject || !validSubject(approval.ApproverSubject) || approval.ApproverSubject == approval.ActorSubject ||
		approval.CommandDigest != commandDigest || approval.PolicyDigest != digest || !canonicalTime(approval.ApprovedAt) || !canonicalTime(approval.ExpiresAt) || approval.ApprovedAt.After(at) ||
		!approval.ExpiresAt.After(at) || approval.ExpiresAt.Sub(approval.ApprovedAt) > 5*time.Minute {
		return ErrForbidden
	}
	group, err := governance.grants.RequiredGroup(operation, record.OrganizationID, record.ProviderID, at)
	if err != nil || !boundedText(group, 1, 512) {
		return ErrForbidden
	}
	approverGrant, err := governance.grants.CurrentGrant(operation, policy.OrganizationID, record.ProviderID, approval.ApproverSubject, at)
	if err != nil || operation.Err() != nil || ValidateAdministratorGrant(approverGrant, policy.OrganizationID,
		record.ProviderID, approval.ApproverSubject, group, at) != nil {
		return ErrForbidden
	}
	return nil
}

func ValidatePolicySessionRequirements(policy BrowserChangePolicy, record webaccess.SessionRecord, at time.Time) error {
	if ValidateBrowserChangePolicy(policy) != nil || !canonicalTime(at) ||
		webaccess.ValidateSessionRecord(record, webaccess.SessionPolicy{IdleTTL: webaccess.MaximumIdleTTL, AbsoluteTTL: webaccess.MaximumAbsoluteTTL}) != nil ||
		record.OrganizationID != policy.OrganizationID || strengthRank(record.Strength) < strengthRank(policy.MinimumStrength) ||
		record.AuthenticatedAt.After(at) || at.Sub(record.AuthenticatedAt) > time.Duration(policy.MaximumAuthenticationAgeSeconds)*time.Second {
		return ErrForbidden
	}
	return nil
}

func ValidateAdministratorGrant(grant AdministratorGrant, organizationID, providerID, subject, groupID string, at time.Time) error {
	if !grant.Active || grant.Version == 0 || grant.OrganizationID != organizationID || grant.ProviderID != providerID ||
		grant.Subject != subject || grant.GroupID != groupID || !canonicalTime(grant.ObservedAt) ||
		!canonicalTime(grant.ExpiresAt) || grant.ObservedAt.After(at) || !grant.ExpiresAt.After(at) ||
		grant.ExpiresAt.Sub(grant.ObservedAt) > 30*time.Second {
		return ErrForbidden
	}
	return nil
}

func (governance *BrowserGovernance) DeploymentMode() (webaccess.DeploymentMode, error) {
	if governance == nil || (governance.mode != webaccess.ModeEvaluation && governance.mode != webaccess.ModeProduction) {
		return "", ErrUnavailable
	}
	return governance.mode, nil
}

func (governance *BrowserGovernance) ValidateProviderTestSource(source BrowserGovernanceSource) error {
	if governance == nil {
		return ErrUnavailable
	}
	descriptor, valid := browserGovernanceSourceDescriptor(source)
	if !valid || (governance.mode == webaccess.ModeProduction && descriptor.Class != webaccess.ClassProduction) ||
		(governance.mode == webaccess.ModeEvaluation && descriptor.Class != webaccess.ClassEvaluation) {
		return ErrUnavailable
	}
	if governance.mode == webaccess.ModeProduction {
		if _, duplicate := governance.sources[descriptor.Name]; duplicate {
			return ErrUnavailable
		}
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
