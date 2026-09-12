package postgres

import (
	"context"
	"database/sql"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	ProductionBrowserPolicySourceName   = "production-postgres-provider-change-policy"
	ProductionBrowserApprovalSourceName = "production-postgres-provider-change-approval"
)

type ProductionBrowserPolicySource struct{ store *Store }
type ProductionBrowserApprovalSource struct{ store *Store }

func NewProductionBrowserPolicySource(store *Store) (*ProductionBrowserPolicySource, error) {
	if store == nil {
		return nil, providermanagement.ErrUnavailable
	}
	return &ProductionBrowserPolicySource{store: store}, nil
}

func NewProductionBrowserApprovalSource(store *Store) (*ProductionBrowserApprovalSource, error) {
	if store == nil {
		return nil, providermanagement.ErrUnavailable
	}
	return &ProductionBrowserApprovalSource{store: store}, nil
}

func (*ProductionBrowserPolicySource) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: ProductionBrowserPolicySourceName, Class: webaccess.ClassProduction}
}

func (*ProductionBrowserApprovalSource) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: ProductionBrowserApprovalSourceName, Class: webaccess.ClassProduction}
}

func (source *ProductionBrowserPolicySource) CurrentBrowserPolicy(ctx context.Context, organizationID string,
	plane identityprofile.AccessPlane, at time.Time) (providermanagement.BrowserChangePolicy, error) {
	if source == nil || source.store == nil || !validPolicySourceInput(ctx, organizationID, at) ||
		(plane != identityprofile.PlaneAdministration && plane != identityprofile.PlaneUser) {
		return providermanagement.BrowserChangePolicy{}, providermanagement.ErrForbidden
	}
	var policy providermanagement.BrowserChangePolicy
	var maximumAge int64
	var createdAt time.Time
	err := source.store.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT schema_version,organization_id,access_plane,version,minimum_strength,
			maximum_authentication_age_seconds,require_approval,policy_digest,created_at
			FROM web_provider_change_policies WHERE organization_id=$1 AND access_plane=$2 AND created_at<=$3
			ORDER BY version DESC LIMIT 1`, organizationID, plane, at).Scan(&policy.SchemaVersion, &policy.OrganizationID,
			&policy.Plane, &policy.Version, &policy.MinimumStrength, &maximumAge, &policy.RequireApproval,
			&policy.Digest, &createdAt)
	})
	if err != nil || maximumAge < 0 || maximumAge > 86400 {
		return providermanagement.BrowserChangePolicy{}, providermanagement.ErrForbidden
	}
	policy.MaximumAuthenticationAgeSeconds = uint32(maximumAge)
	createdAt = createdAt.UTC()
	digest, err := providermanagement.BrowserPolicyDigest(policy)
	if err != nil || digest != policy.Digest || createdAt.Nanosecond() != 0 || createdAt.After(at) {
		return providermanagement.BrowserChangePolicy{}, providermanagement.ErrForbidden
	}
	return policy, nil
}

func (source *ProductionBrowserApprovalSource) CurrentBrowserApproval(ctx context.Context, organizationID,
	actorSubject, commandDigest, policyDigest string, at time.Time) (providermanagement.BrowserApproval, error) {
	if source == nil || source.store == nil || !validPolicySourceInput(ctx, organizationID, at) ||
		!validPolicySourceSubject(organizationID, actorSubject) || !sha3ContentDigest(commandDigest) ||
		!sha3ContentDigest(policyDigest) {
		return providermanagement.BrowserApproval{}, providermanagement.ErrForbidden
	}
	var approval providermanagement.BrowserApproval
	err := source.store.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT a.organization_id,a.actor_subject,a.approver_subject,a.command_digest,
			a.policy_digest,a.approved_at,a.expires_at FROM web_provider_change_approvals a
			JOIN web_provider_change_policies p ON p.organization_id=a.organization_id
			  AND p.access_plane=a.access_plane AND p.policy_digest=a.policy_digest
			WHERE a.organization_id=$1 AND a.actor_subject=$2 AND a.command_digest=$3 AND a.policy_digest=$4
			  AND a.approved_at<=$5 AND a.expires_at>$5
			ORDER BY a.approved_at DESC,a.approval_id DESC LIMIT 1`, organizationID, actorSubject,
			commandDigest, policyDigest, at).Scan(&approval.OrganizationID, &approval.ActorSubject,
			&approval.ApproverSubject, &approval.CommandDigest, &approval.PolicyDigest,
			&approval.ApprovedAt, &approval.ExpiresAt)
	})
	if err != nil {
		return providermanagement.BrowserApproval{}, providermanagement.ErrForbidden
	}
	approval.ApprovedAt, approval.ExpiresAt = approval.ApprovedAt.UTC(), approval.ExpiresAt.UTC()
	if approval.OrganizationID != organizationID || approval.ActorSubject != actorSubject ||
		approval.CommandDigest != commandDigest || approval.PolicyDigest != policyDigest ||
		approval.ApprovedAt.After(at) || !approval.ExpiresAt.After(at) ||
		approval.ExpiresAt.Sub(approval.ApprovedAt) > 5*time.Minute {
		return providermanagement.BrowserApproval{}, providermanagement.ErrForbidden
	}
	return approval, nil
}

func validPolicySourceInput(ctx context.Context, organizationID string, at time.Time) bool {
	return ctx != nil && ctx.Err() == nil && validateOrganizationID(organizationID) == nil &&
		!at.IsZero() && at.Location() == time.UTC && at.Nanosecond() == 0
}

func validPolicySourceSubject(organizationID, subject string) bool {
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: organizationID,
		Subject: subject, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}) == nil
}

func sha3ContentDigest(value string) bool {
	algorithm, _, err := contentdigest.Parse(value)
	return err == nil && algorithm == contentdigest.SHA3_384
}

var (
	_ providermanagement.BrowserPolicySource   = (*ProductionBrowserPolicySource)(nil)
	_ providermanagement.BrowserApprovalSource = (*ProductionBrowserApprovalSource)(nil)
)
