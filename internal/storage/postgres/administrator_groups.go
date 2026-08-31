package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

const maximumAdministratorAuthorityRecordBytes = 16 << 10

func (s *Store) StageAdministratorGroup(ctx context.Context, request adminauthority.StageGroupRequest) (adminauthority.StageResult, error) {
	if adminauthority.ValidateStageGroupRequest(request) != nil {
		return adminauthority.StageResult{}, adminauthority.ErrInvalidContract
	}
	requestJSON, err := json.Marshal(request)
	if err != nil || len(requestJSON) > maximumAdministratorAuthorityRecordBytes {
		return adminauthority.StageResult{}, adminauthority.ErrInvalidContract
	}
	var result adminauthority.StageResult
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,44044))`, request.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		stored, found, err := loadAdministratorAuthorityReceipt(ctx, tx, request.OrganizationID, request.RequestID, "STAGE_GROUP")
		if err != nil {
			return err
		}
		if found {
			if !jsonEquivalent(stored.request, requestJSON) || json.Unmarshal(stored.outcome, &result) != nil || validateStageResult(result) != nil {
				return adminauthority.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		if err := requireLocalOrganization(ctx, tx, request.OrganizationID); err != nil {
			return err
		}
		if _, err := loadAdministratorGroup(ctx, tx, request.OrganizationID, request.GroupID, false); err == nil {
			return adminauthority.ErrConflict
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}

		membershipVersion := uint64(0)
		var initial *adminauthority.LocalMembership
		if request.Source.Kind == adminauthority.SourceLocalMembership {
			principal, _, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.InitialLocalAccountID, true)
			if err != nil || principal.State != localmanaged.AccountStaged || principal.ApplicationSubject != request.InitialLocalSubject {
				return adminauthority.ErrConflict
			}
			membershipVersion = 1
			member := adminauthority.LocalMembership{SchemaVersion: adminauthority.SchemaVersion, OrganizationID: request.OrganizationID,
				GroupID: request.GroupID, AccountID: principal.AccountID, Subject: principal.ApplicationSubject,
				State: adminauthority.MembershipActive, Version: 1, CreatedAt: request.RequestedAt, UpdatedAt: request.RequestedAt}
			initial = &member
		}
		result.Group = adminauthority.Group{SchemaVersion: adminauthority.SchemaVersion, OrganizationID: request.OrganizationID,
			GroupID: request.GroupID, DisplayName: request.DisplayName, Source: request.Source,
			Role: webaccess.RoleOrganizationAdministrator, State: adminauthority.GroupStaged, Version: 1,
			MembershipVersion: membershipVersion, CreatedAt: request.RequestedAt, UpdatedAt: request.RequestedAt}
		result.InitialMember = initial
		if adminauthority.ValidateGroup(result.Group) != nil {
			return adminauthority.ErrInvalidContract
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_administrator_groups(
			organization_id,group_id,schema_version,display_name,source_kind,provider_id,external_group_id,role,state,
			version,membership_version,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)`,
			request.OrganizationID, request.GroupID, adminauthority.SchemaVersion, request.DisplayName, request.Source.Kind,
			request.Source.ProviderID, nullableString(request.Source.ExternalGroupID), webaccess.RoleOrganizationAdministrator,
			adminauthority.GroupStaged, result.Group.Version, result.Group.MembershipVersion, request.RequestedAt); err != nil {
			return fmt.Errorf("stage administrator group: insert group: %w", err)
		}
		if initial != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO web_administrator_group_memberships(
				organization_id,group_id,account_id,application_subject,schema_version,state,version,created_at,updated_at)
				VALUES($1,$2,$3,$4,$5,$6,1,$7,$7)`, request.OrganizationID, request.GroupID, initial.AccountID,
				initial.Subject, adminauthority.SchemaVersion, adminauthority.MembershipActive, request.RequestedAt); err != nil {
				return fmt.Errorf("stage administrator group: insert member: %w", err)
			}
		}
		if err := insertAdministratorAuthorityReceipt(ctx, tx, request.OrganizationID, request.RequestID, request.GroupID,
			"STAGE_GROUP", requestJSON, result, request.RequestedAt); err != nil {
			return err
		}
		return insertAudit(ctx, tx, request.OrganizationID, "system", request.ActorID, "administrator_group.staged",
			"administrator_group", request.GroupID, map[string]any{"source_kind": request.Source.Kind,
				"provider_id": request.Source.ProviderID, "role": webaccess.RoleOrganizationAdministrator,
				"version": result.Group.Version, "membership_version": result.Group.MembershipVersion})
	})
	if err != nil {
		return adminauthority.StageResult{}, err
	}
	result.Group = result.Group.DefensiveCopy()
	if result.InitialMember != nil {
		value := result.InitialMember.DefensiveCopy()
		result.InitialMember = &value
	}
	return result, nil
}

func (s *Store) ApplyAdministratorMembership(ctx context.Context, request adminauthority.MembershipRequest) (adminauthority.MembershipResult, error) {
	if adminauthority.ValidateMembershipRequest(request) != nil {
		return adminauthority.MembershipResult{}, adminauthority.ErrInvalidContract
	}
	requestJSON, err := json.Marshal(request)
	if err != nil || len(requestJSON) > maximumAdministratorAuthorityRecordBytes {
		return adminauthority.MembershipResult{}, adminauthority.ErrInvalidContract
	}
	action := map[adminauthority.MembershipAction]string{adminauthority.MembershipAdd: "ADD_MEMBER", adminauthority.MembershipRemove: "REMOVE_MEMBER"}[request.Action]
	var result adminauthority.MembershipResult
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,44045))`, request.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		stored, found, err := loadAdministratorAuthorityReceipt(ctx, tx, request.OrganizationID, request.RequestID, action)
		if err != nil {
			return err
		}
		if found {
			if !jsonEquivalent(stored.request, requestJSON) || json.Unmarshal(stored.outcome, &result) != nil || validateMembershipResult(result) != nil {
				return adminauthority.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		group, err := loadAdministratorGroup(ctx, tx, request.OrganizationID, request.GroupID, true)
		if err != nil || group.Source.Kind != adminauthority.SourceLocalMembership || group.State == adminauthority.GroupRetired ||
			group.Version != request.ExpectedGroupVersion || group.MembershipVersion != request.ExpectedMembershipVersion {
			return adminauthority.ErrConflict
		}
		switch group.State {
		case adminauthority.GroupStaged:
			if request.ActorKind != adminauthority.ActorInstaller {
				return adminauthority.ErrConflict
			}
		case adminauthority.GroupActive:
			if request.ActorKind != adminauthority.ActorAdministrator {
				return adminauthority.ErrConflict
			}
			var actorAuthorized bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
				SELECT 1 FROM web_administrator_group_memberships m
				JOIN web_production_local_accounts a ON a.organization_id=m.organization_id AND a.account_id=m.account_id
				JOIN web_production_local_principals p ON p.organization_id=m.organization_id AND p.account_id=m.account_id
				WHERE m.organization_id=$1 AND m.group_id=$2 AND m.state='ACTIVE' AND a.state='ACTIVE'
				  AND p.application_subject=$3
			)`, request.OrganizationID, request.GroupID, request.ActorID).Scan(&actorAuthorized); err != nil || !actorAuthorized {
				return adminauthority.ErrConflict
			}
		default:
			return adminauthority.ErrConflict
		}
		principal, _, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.AccountID, true)
		if err != nil || principal.ApplicationSubject != request.Subject ||
			(principal.State != localmanaged.AccountStaged && principal.State != localmanaged.AccountActive) {
			return adminauthority.ErrConflict
		}
		member, memberFound, err := loadAdministratorMembership(ctx, tx, request.OrganizationID, request.GroupID, request.AccountID, true)
		if err != nil {
			return err
		}
		switch request.Action {
		case adminauthority.MembershipAdd:
			if memberFound && member.State == adminauthority.MembershipActive {
				return adminauthority.ErrConflict
			}
			if memberFound {
				member.State, member.Version, member.UpdatedAt, member.RemovedAt = adminauthority.MembershipActive, member.Version+1, request.RequestedAt, nil
				if _, err := tx.ExecContext(ctx, `UPDATE web_administrator_group_memberships SET state=$4,version=$5,updated_at=$6,removed_at=NULL
					WHERE organization_id=$1 AND group_id=$2 AND account_id=$3`, request.OrganizationID, request.GroupID,
					request.AccountID, adminauthority.MembershipActive, member.Version, request.RequestedAt); err != nil {
					return fmt.Errorf("add administrator group member: restore: %w", err)
				}
			} else {
				member = adminauthority.LocalMembership{SchemaVersion: adminauthority.SchemaVersion, OrganizationID: request.OrganizationID,
					GroupID: request.GroupID, AccountID: request.AccountID, Subject: request.Subject,
					State: adminauthority.MembershipActive, Version: 1, CreatedAt: request.RequestedAt, UpdatedAt: request.RequestedAt}
				if _, err := tx.ExecContext(ctx, `INSERT INTO web_administrator_group_memberships(
					organization_id,group_id,account_id,application_subject,schema_version,state,version,created_at,updated_at)
					VALUES($1,$2,$3,$4,$5,$6,1,$7,$7)`, request.OrganizationID, request.GroupID, request.AccountID,
					request.Subject, adminauthority.SchemaVersion, adminauthority.MembershipActive, request.RequestedAt); err != nil {
					return fmt.Errorf("add administrator group member: insert: %w", err)
				}
			}
		case adminauthority.MembershipRemove:
			if !memberFound || member.State != adminauthority.MembershipActive || member.Subject != request.Subject {
				return adminauthority.ErrConflict
			}
			if group.State == adminauthority.GroupActive {
				rows, err := tx.QueryContext(ctx, `SELECT account_id FROM web_administrator_group_memberships
					WHERE organization_id=$1 AND group_id=$2 AND state='ACTIVE' FOR UPDATE`, request.OrganizationID, request.GroupID)
				if err != nil {
					return err
				}
				active := 0
				for rows.Next() {
					var accountID string
					if rows.Scan(&accountID) != nil {
						rows.Close()
						return adminauthority.ErrUnavailable
					}
					active++
				}
				if err := rows.Err(); err != nil {
					rows.Close()
					return err
				}
				if err := rows.Close(); err != nil {
					return err
				}
				if active <= 1 {
					return adminauthority.ErrConflict
				}
			}
			removedAt := request.RequestedAt
			member.State, member.Version, member.UpdatedAt, member.RemovedAt = adminauthority.MembershipRemoved, member.Version+1, removedAt, &removedAt
			if _, err := tx.ExecContext(ctx, `UPDATE web_administrator_group_memberships SET state=$4,version=$5,updated_at=$6,removed_at=$6
				WHERE organization_id=$1 AND group_id=$2 AND account_id=$3`, request.OrganizationID, request.GroupID,
				request.AccountID, adminauthority.MembershipRemoved, member.Version, request.RequestedAt); err != nil {
				return fmt.Errorf("remove administrator group member: %w", err)
			}
		}
		group.Version++
		group.MembershipVersion++
		group.UpdatedAt = request.RequestedAt
		if _, err := tx.ExecContext(ctx, `UPDATE web_administrator_groups SET version=$3,membership_version=$4,updated_at=$5
			WHERE organization_id=$1 AND group_id=$2`, request.OrganizationID, request.GroupID,
			group.Version, group.MembershipVersion, request.RequestedAt); err != nil {
			return fmt.Errorf("mutate administrator group membership: update group: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE web_production_local_principals SET revocation_version=revocation_version+1
			WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, request.AccountID); err != nil {
			return fmt.Errorf("mutate administrator group membership: revoke principal: %w", err)
		}
		result = adminauthority.MembershipResult{Group: group, Member: member}
		if validateMembershipResult(result) != nil {
			return adminauthority.ErrConflict
		}
		if err := insertAdministratorAuthorityReceipt(ctx, tx, request.OrganizationID, request.RequestID, request.GroupID,
			action, requestJSON, result, request.RequestedAt); err != nil {
			return err
		}
		actorType := "system"
		if request.ActorKind == adminauthority.ActorAdministrator {
			actorType = "user"
		}
		auditAction := map[adminauthority.MembershipAction]string{
			adminauthority.MembershipAdd: "administrator_group.member_added", adminauthority.MembershipRemove: "administrator_group.member_removed"}[request.Action]
		return insertAudit(ctx, tx, request.OrganizationID, actorType, request.ActorID, auditAction,
			"administrator_group", request.GroupID, map[string]any{"action": request.Action, "group_version": group.Version,
				"membership_version": group.MembershipVersion, "member_state": member.State})
	})
	if err != nil {
		return adminauthority.MembershipResult{}, err
	}
	result.Group = result.Group.DefensiveCopy()
	result.Member = result.Member.DefensiveCopy()
	return result, nil
}

// ResolveAdministratorGroupPrincipal is the production role-derivation seam.
// It never trusts roles stored on the account or supplied by an identity
// provider; the active organization group and current membership are required.
func (s *Store) ResolveAdministratorGroupPrincipal(ctx context.Context, organizationID, subject string) (webaccess.GovernedPrincipal, error) {
	if validateOrganizationID(organizationID) != nil || !validAdministratorSubject(subject) {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	var principal webaccess.GovernedPrincipal
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT p.application_subject,p.revocation_version
			FROM web_administrator_groups g
			JOIN web_administrator_group_memberships m ON m.organization_id=g.organization_id AND m.group_id=g.group_id
			JOIN web_production_local_accounts a ON a.organization_id=m.organization_id AND a.account_id=m.account_id
			JOIN web_production_local_principals p ON p.organization_id=m.organization_id AND p.account_id=m.account_id
			WHERE g.organization_id=$1 AND g.group_id=$2 AND g.source_kind=$3 AND g.state=$4
			  AND m.state=$5 AND a.state=$6 AND p.application_subject=$7`, organizationID, adminauthority.BuiltInGroupID,
			adminauthority.SourceLocalMembership, adminauthority.GroupActive, adminauthority.MembershipActive,
			localmanaged.AccountActive, subject).Scan(&principal.Subject, &principal.RevocationVersion)
	})
	if err != nil {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	principal.OrganizationID = organizationID
	principal.Roles = []webaccess.Role{webaccess.RoleOrganizationAdministrator}
	if webaccess.ValidateGovernedPrincipal(principal) != nil {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return principal, nil
}

type administratorAuthorityReceipt struct{ request, outcome []byte }

func loadAdministratorAuthorityReceipt(ctx context.Context, tx *sql.Tx, organizationID, requestID, action string) (administratorAuthorityReceipt, bool, error) {
	var stored administratorAuthorityReceipt
	var storedAction string
	err := tx.QueryRowContext(ctx, `SELECT action,request_json,outcome_json FROM web_administrator_group_receipts
		WHERE organization_id=$1 AND request_id=$2`, organizationID, requestID).Scan(&storedAction, &stored.request, &stored.outcome)
	if errors.Is(err, sql.ErrNoRows) {
		return stored, false, nil
	}
	if err != nil {
		return stored, false, err
	}
	if storedAction != action {
		return stored, false, adminauthority.ErrConflict
	}
	return stored, true, nil
}

func insertAdministratorAuthorityReceipt(ctx context.Context, tx *sql.Tx, organizationID, requestID, groupID, action string,
	requestJSON []byte, outcome any, createdAt time.Time) error {
	outcomeJSON, err := json.Marshal(outcome)
	if err != nil || len(outcomeJSON) > maximumAdministratorAuthorityRecordBytes {
		return adminauthority.ErrInvalidContract
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO web_administrator_group_receipts(
		organization_id,request_id,group_id,schema_version,action,request_json,outcome_json,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, organizationID, requestID, groupID, adminauthority.SchemaVersion,
		action, requestJSON, outcomeJSON, createdAt)
	return err
}

func loadAdministratorGroup(ctx context.Context, tx *sql.Tx, organizationID, groupID string, lock bool) (adminauthority.Group, error) {
	query := `SELECT schema_version,display_name,source_kind,provider_id,coalesce(external_group_id,''),role,state,
		version,membership_version,created_at,updated_at,activated_at,retired_at
		FROM web_administrator_groups WHERE organization_id=$1 AND group_id=$2`
	if lock {
		query += ` FOR UPDATE`
	}
	var group adminauthority.Group
	var sourceKind, role, state string
	var activatedAt, retiredAt sql.NullTime
	err := tx.QueryRowContext(ctx, query, organizationID, groupID).Scan(&group.SchemaVersion, &group.DisplayName, &sourceKind,
		&group.Source.ProviderID, &group.Source.ExternalGroupID, &role, &state, &group.Version, &group.MembershipVersion,
		&group.CreatedAt, &group.UpdatedAt, &activatedAt, &retiredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return group, ErrNotFound
	}
	if err != nil {
		return group, err
	}
	group.OrganizationID, group.GroupID = organizationID, groupID
	group.Source.Kind, group.Role, group.State = adminauthority.SourceKind(sourceKind), webaccess.Role(role), adminauthority.GroupState(state)
	group.CreatedAt, group.UpdatedAt = group.CreatedAt.UTC(), group.UpdatedAt.UTC()
	if activatedAt.Valid {
		value := activatedAt.Time.UTC()
		group.ActivatedAt = &value
	}
	if retiredAt.Valid {
		value := retiredAt.Time.UTC()
		group.RetiredAt = &value
	}
	if adminauthority.ValidateGroup(group) != nil {
		return group, adminauthority.ErrConflict
	}
	return group, nil
}

func loadAdministratorMembership(ctx context.Context, tx *sql.Tx, organizationID, groupID, accountID string, lock bool) (adminauthority.LocalMembership, bool, error) {
	query := `SELECT schema_version,application_subject,state,version,created_at,updated_at,removed_at
		FROM web_administrator_group_memberships WHERE organization_id=$1 AND group_id=$2 AND account_id=$3`
	if lock {
		query += ` FOR UPDATE`
	}
	var member adminauthority.LocalMembership
	var state string
	var removedAt sql.NullTime
	err := tx.QueryRowContext(ctx, query, organizationID, groupID, accountID).Scan(&member.SchemaVersion, &member.Subject,
		&state, &member.Version, &member.CreatedAt, &member.UpdatedAt, &removedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return member, false, nil
	}
	if err != nil {
		return member, false, err
	}
	member.OrganizationID, member.GroupID, member.AccountID = organizationID, groupID, accountID
	member.State = adminauthority.MembershipState(state)
	member.CreatedAt, member.UpdatedAt = member.CreatedAt.UTC(), member.UpdatedAt.UTC()
	if removedAt.Valid {
		value := removedAt.Time.UTC()
		member.RemovedAt = &value
	}
	if adminauthority.ValidateLocalMembership(member) != nil {
		return member, false, adminauthority.ErrConflict
	}
	return member, true, nil
}

func validateStageResult(result adminauthority.StageResult) error {
	if adminauthority.ValidateGroup(result.Group) != nil {
		return adminauthority.ErrInvalidContract
	}
	if result.Group.Source.Kind == adminauthority.SourceLocalMembership {
		if result.InitialMember == nil || adminauthority.ValidateLocalMembership(*result.InitialMember) != nil ||
			result.InitialMember.OrganizationID != result.Group.OrganizationID || result.InitialMember.GroupID != result.Group.GroupID {
			return adminauthority.ErrInvalidContract
		}
	} else if result.InitialMember != nil {
		return adminauthority.ErrInvalidContract
	}
	return nil
}

func validateMembershipResult(result adminauthority.MembershipResult) error {
	if adminauthority.ValidateGroup(result.Group) != nil || adminauthority.ValidateLocalMembership(result.Member) != nil ||
		result.Group.OrganizationID != result.Member.OrganizationID || result.Group.GroupID != result.Member.GroupID ||
		result.Group.Source.Kind != adminauthority.SourceLocalMembership {
		return adminauthority.ErrInvalidContract
	}
	return nil
}

func validAdministratorSubject(subject string) bool {
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: "validation-org", Subject: subject,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}) == nil
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}
