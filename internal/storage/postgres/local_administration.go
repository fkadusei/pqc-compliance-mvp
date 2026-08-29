package postgres

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

type retryableLocalAdministratorConflict struct{ cause error }

func (err retryableLocalAdministratorConflict) Error() string {
	return "local administrator mutation: concurrent commit"
}
func (err retryableLocalAdministratorConflict) Unwrap() error    { return err.cause }
func (err retryableLocalAdministratorConflict) SQLState() string { return "40001" }

func (s *Store) ListAdministrators(ctx context.Context, organizationID string, limit int) ([]localpassword.AccountStatus, error) {
	if webaccess.ValidateOrganizationID(organizationID) != nil || limit < 1 || limit > 100 {
		return nil, webaccess.ErrInvalidContract
	}
	var values []localpassword.AccountStatus
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT a.organization_id,a.account_id,a.username,p.application_subject,a.state,
			a.credential_version,a.lifecycle_version,p.revocation_version FROM web_local_accounts a JOIN web_local_principals p
			ON p.organization_id=a.organization_id AND p.account_id=a.account_id WHERE a.organization_id=$1
			AND p.roles_json='["organization-admin"]'::jsonb
			ORDER BY a.account_id LIMIT $2`, organizationID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var status localpassword.AccountStatus
			if err := rows.Scan(&status.OrganizationID, &status.AccountID, &status.Username, &status.ApplicationSubject,
				&status.State, &status.CredentialVersion, &status.LifecycleVersion, &status.RevocationVersion); err != nil {
				return err
			}
			if localpassword.ValidateAccountStatus(status) != nil {
				return webaccess.ErrInvalidContract
			}
			values = append(values, status)
		}
		return rows.Err()
	})
	return values, err
}

func (s *Store) ApplyAdministratorMutation(ctx context.Context, request localpassword.AdministratorMutationRequest) (localpassword.AdministratorMutationResult, error) {
	if localpassword.ValidateAdministratorMutationRequest(request) != nil {
		return localpassword.AdministratorMutationResult{}, webaccess.ErrInvalidContract
	}
	requestJSON, err := json.Marshal(request)
	if err != nil || len(requestJSON) > 16<<10 {
		return localpassword.AdministratorMutationResult{}, webaccess.ErrInvalidContract
	}
	var result localpassword.AdministratorMutationResult
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,31031))`,
			request.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		var storedRequest, storedOutcome []byte
		err := tx.QueryRowContext(ctx, `SELECT request_json,outcome_json FROM web_local_administrator_mutations
			WHERE organization_id=$1 AND request_id=$2`, request.OrganizationID, request.RequestID).Scan(&storedRequest, &storedOutcome)
		if err == nil {
			if !jsonEquivalent(storedRequest, requestJSON) || json.Unmarshal(storedOutcome, &result.Status) != nil ||
				localpassword.ValidateAccountStatus(result.Status) != nil {
				return webaccess.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := requireLocalOrganization(ctx, tx, request.OrganizationID); err != nil {
			return err
		}
		var activeAccounts []string
		if request.Action != localpassword.AdministratorAdd {
			activeAccounts, err = lockActiveLocalAdministrators(ctx, tx, request.OrganizationID)
			if err != nil {
				return err
			}
		}
		actor, err := loadLocalPrincipalByAccount(ctx, tx, request.OrganizationID, request.ActorAccountID, true)
		if err != nil || actor.State != localpassword.AccountActive || actor.ApplicationSubject != request.ActorSubject ||
			actor.CredentialVersion != request.ExpectedActorCredentialVersion || actor.LifecycleVersion != request.ExpectedActorLifecycleVersion ||
			actor.RevocationVersion != request.ExpectedActorRevocationVersion || len(actor.Roles) != 1 ||
			actor.Roles[0] != webaccess.RoleOrganizationAdministrator {
			return webaccess.ErrConflict
		}
		switch request.Action {
		case localpassword.AdministratorAdd:
			result.Status, err = addLocalAdministrator(ctx, tx, request)
		case localpassword.AdministratorDisable, localpassword.AdministratorRemove:
			result.Status, err = mutateLocalAdministrator(ctx, tx, request, activeAccounts)
		default:
			err = webaccess.ErrInvalidContract
		}
		if err != nil {
			return err
		}
		outcomeJSON, err := json.Marshal(result.Status)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_local_administrator_mutations(
			organization_id,request_id,schema_version,action,actor_account_id,actor_subject,target_account_id,request_json,outcome_json,created_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, request.OrganizationID, request.RequestID, request.SchemaVersion,
			request.Action, request.ActorAccountID, request.ActorSubject, request.TargetAccountID, requestJSON, outcomeJSON, request.RequestedAt); err != nil {
			if hasSQLState(err, "23505") {
				return retryableLocalAdministratorConflict{cause: err}
			}
			return fmt.Errorf("local administrator mutation: insert receipt: %w", err)
		}
		return nil
	})
	if err != nil {
		return localpassword.AdministratorMutationResult{}, err
	}
	return result, nil
}

func addLocalAdministrator(ctx context.Context, tx *sql.Tx, request localpassword.AdministratorMutationRequest) (localpassword.AccountStatus, error) {
	roles, _ := json.Marshal([]webaccess.Role{webaccess.RoleOrganizationAdministrator})
	accountResult, err := tx.ExecContext(ctx, `INSERT INTO web_local_accounts(
		organization_id,account_id,schema_version,username,state,activation_profile,activation_purpose,activation_digest,
		activation_expires_at,created_at,updated_at,lifecycle_version
	) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10,1) ON CONFLICT DO NOTHING`, request.OrganizationID,
		request.TargetAccountID, localpassword.SchemaVersion, request.TargetUsername, localpassword.AccountPendingActivation,
		request.ActivationDigest.ProfileVersion, request.ActivationDigest.Purpose, request.ActivationDigest.Value,
		request.ActivationExpiresAt, request.RequestedAt)
	if err != nil {
		return localpassword.AccountStatus{}, fmt.Errorf("add local administrator: insert account: %w", err)
	}
	rows, _ := accountResult.RowsAffected()
	if rows != 1 {
		return localpassword.AccountStatus{}, webaccess.ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO web_local_principals(
		organization_id,account_id,application_subject,roles_json,revocation_version,created_at
	) VALUES($1,$2,$3,$4,1,$5)`, request.OrganizationID, request.TargetAccountID, request.TargetSubject, roles, request.RequestedAt); err != nil {
		if hasSQLState(err, "23505") {
			return localpassword.AccountStatus{}, webaccess.ErrConflict
		}
		return localpassword.AccountStatus{}, fmt.Errorf("add local administrator: insert principal: %w", err)
	}
	status := localpassword.AccountStatus{OrganizationID: request.OrganizationID, AccountID: request.TargetAccountID,
		Username: request.TargetUsername, ApplicationSubject: request.TargetSubject, State: localpassword.AccountPendingActivation,
		CredentialVersion: 0, LifecycleVersion: 1, RevocationVersion: 1}
	if err := insertAudit(ctx, tx, request.OrganizationID, "user", request.ActorSubject, "local_identity.administrator_added",
		"local_identity", request.TargetAccountID, map[string]any{"state": status.State, "username": status.Username,
			"application_subject": status.ApplicationSubject, "activation_expires_at": request.ActivationExpiresAt}); err != nil {
		return localpassword.AccountStatus{}, err
	}
	return status, nil
}

func mutateLocalAdministrator(ctx context.Context, tx *sql.Tx, request localpassword.AdministratorMutationRequest,
	activeAccounts []string) (localpassword.AccountStatus, error) {
	target, err := loadLocalPrincipalByAccount(ctx, tx, request.OrganizationID, request.TargetAccountID, true)
	if err != nil || len(target.Roles) != 1 || target.Roles[0] != webaccess.RoleOrganizationAdministrator ||
		target.LifecycleVersion != request.ExpectedTargetLifecycleVersion || target.State == localpassword.AccountRemoved {
		return localpassword.AccountStatus{}, webaccess.ErrConflict
	}
	remaining := len(activeAccounts)
	if target.State == localpassword.AccountActive {
		remaining--
	}
	if remaining < 1 {
		return localpassword.AccountStatus{}, fmt.Errorf("local administrator mutation: final active administrator: %w", webaccess.ErrConflict)
	}
	nextState := localpassword.AccountDisabled
	auditAction := "local_identity.administrator_disabled"
	if request.Action == localpassword.AdministratorDisable && target.State != localpassword.AccountActive && target.State != localpassword.AccountRecoveryPending {
		return localpassword.AccountStatus{}, webaccess.ErrConflict
	}
	if request.Action == localpassword.AdministratorRemove {
		if target.State != localpassword.AccountActive && target.State != localpassword.AccountDisabled && target.State != localpassword.AccountRecoveryPending {
			return localpassword.AccountStatus{}, webaccess.ErrConflict
		}
		nextState = localpassword.AccountRemoved
		auditAction = "local_identity.administrator_removed"
	}
	query := `UPDATE web_local_accounts SET state=$3,credential_version=credential_version+1,lifecycle_version=lifecycle_version+1,
		activation_profile=NULL,activation_purpose=NULL,activation_digest=NULL,activation_expires_at=NULL,
		recovery_profile=NULL,recovery_purpose=NULL,recovery_digest=NULL,recovery_expires_at=NULL,recovery_failures=0,
		login_failures=0,login_window_started_at=NULL,blocked_until=NULL,updated_at=$4`
	if request.Action == localpassword.AdministratorRemove {
		query += `,verifier_profile=NULL,verifier_salt=NULL,verifier_digest=NULL,verifier_memory_kib=NULL,verifier_iterations=NULL,
			verifier_parallelism=NULL,verifier_key_bytes=NULL,removed_at=$4`
	}
	query += ` WHERE organization_id=$1 AND account_id=$2 AND lifecycle_version=$5`
	updated, err := tx.ExecContext(ctx, query, request.OrganizationID, request.TargetAccountID, nextState,
		request.RequestedAt, request.ExpectedTargetLifecycleVersion)
	if err != nil {
		return localpassword.AccountStatus{}, err
	}
	if err := requireOneRow(updated, "local administrator mutation"); err != nil {
		return localpassword.AccountStatus{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE web_local_principals SET revocation_version=revocation_version+1
		WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, request.TargetAccountID); err != nil {
		return localpassword.AccountStatus{}, err
	}
	target.State = nextState
	target.CredentialVersion++
	target.LifecycleVersion++
	target.RevocationVersion++
	status := localpassword.AccountStatus{OrganizationID: target.OrganizationID, AccountID: target.AccountID, Username: target.Username,
		ApplicationSubject: target.ApplicationSubject, State: target.State, CredentialVersion: target.CredentialVersion,
		LifecycleVersion: target.LifecycleVersion, RevocationVersion: target.RevocationVersion}
	if err := insertAudit(ctx, tx, request.OrganizationID, "user", request.ActorSubject, auditAction, "local_identity",
		request.TargetAccountID, map[string]any{"state": status.State, "credential_version": status.CredentialVersion,
			"lifecycle_version": status.LifecycleVersion, "revocation_version": status.RevocationVersion}); err != nil {
		return localpassword.AccountStatus{}, err
	}
	return status, nil
}

func jsonEquivalent(left, right []byte) bool {
	var leftValue, rightValue any
	if json.Unmarshal(left, &leftValue) != nil || json.Unmarshal(right, &rightValue) != nil {
		return false
	}
	leftCanonical, _ := json.Marshal(leftValue)
	rightCanonical, _ := json.Marshal(rightValue)
	return bytes.Equal(leftCanonical, rightCanonical)
}
