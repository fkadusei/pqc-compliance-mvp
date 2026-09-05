package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

// AuthorizeProviderRead converts a browser session body into server-governed
// provider-management authority. The opaque body is digested before storage
// access and never enters the returned authority, logs, receipts, or audit.
func (s *Store) AuthorizeProviderRead(ctx context.Context, session webaccess.OpaqueValue,
	requestedAt time.Time) (providermanagement.Authority, error) {
	key, err := webaccess.DigestOpaque(session, webaccess.PurposeSession)
	if err != nil || requestedAt.IsZero() || requestedAt.Location() != time.UTC || requestedAt.Nanosecond() != 0 {
		return providermanagement.Authority{}, providermanagement.ErrForbidden
	}
	var organizationID string
	if scope, ok := ctx.Value(providerBrowserTxKey{}).(*providerBrowserTx); ok && scope.store == s {
		organizationID = scope.organizationID
	} else {
		organizationID, err = s.Locate(ctx, key)
	}
	if err != nil {
		return providermanagement.Authority{}, providermanagement.ErrForbidden
	}
	var authority providermanagement.Authority
	err = s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		record, err := loadWebSession(ctx, tx, organizationID, key, false)
		if err != nil || record.State != webaccess.SessionActive || len(record.Roles) != 1 ||
			record.Roles[0] != webaccess.RoleOrganizationAdministrator || requestedAt.Before(record.IssuedAt) ||
			!requestedAt.Before(record.IdleExpiresAt) || !requestedAt.Before(record.AbsoluteExpiresAt) {
			return providermanagement.ErrForbidden
		}
		principal := webaccess.GovernedPrincipal{OrganizationID: organizationID, Subject: record.Subject,
			Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: record.RevocationVersion}
		if record.ProviderID != localmanaged.AdapterName {
			authority = providermanagement.Authority{Kind: providermanagement.AuthorityFederatedSession,
				Principal: principal, ActorProviderID: record.ProviderID, ActorSession: key, RequestedAt: requestedAt}
			return requireProviderManagementAdministrator(ctx, tx, authority)
		}
		var accountID string
		var credentialVersion, lifecycleVersion uint64
		err = tx.QueryRowContext(ctx, `SELECT a.account_id,a.credential_version,a.lifecycle_version
			FROM web_production_local_accounts a
			JOIN web_production_local_principals p ON p.organization_id=a.organization_id AND p.account_id=a.account_id
			JOIN web_administrator_group_memberships m ON m.organization_id=p.organization_id AND m.account_id=p.account_id
			JOIN web_administrator_groups g ON g.organization_id=m.organization_id AND g.group_id=m.group_id
			WHERE a.organization_id=$1 AND a.state='ACTIVE' AND p.application_subject=$2
			  AND p.revocation_version=$3 AND m.state='ACTIVE' AND g.group_id=$4 AND g.state='ACTIVE'
			  AND g.source_kind='LOCAL_MEMBERSHIP' AND g.role='organization-admin'`, organizationID, record.Subject,
			record.RevocationVersion, adminauthority.BuiltInGroupID).Scan(&accountID, &credentialVersion, &lifecycleVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return providermanagement.ErrForbidden
		}
		if err != nil {
			return err
		}
		authority = providermanagement.Authority{Kind: providermanagement.AuthorityManagedLocal, Principal: principal,
			ActorAccountID: accountID, ExpectedCredentialVersion: credentialVersion,
			ExpectedLifecycleVersion: lifecycleVersion, RequestedAt: requestedAt}
		return requireProviderManagementAdministrator(ctx, tx, authority)
	})
	if err != nil || providermanagement.ValidateAuthority(authority) != nil {
		return providermanagement.Authority{}, providermanagement.ErrForbidden
	}
	return authority, nil
}
