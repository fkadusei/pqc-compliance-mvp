package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/manageduser"
	"github.com/example/pqcscan/internal/webaccess"
)

type safeManagedUserActivationRequest struct {
	SchemaVersion  string    `json:"schema_version"`
	RequestID      string    `json:"request_id"`
	OrganizationID string    `json:"organization_id"`
	InvitationID   string    `json:"invitation_id"`
	RequestedAt    time.Time `json:"requested_at"`
}

type safeManagedUserRevokeRequest struct {
	SchemaVersion                  string    `json:"schema_version"`
	RequestID                      string    `json:"request_id"`
	OrganizationID                 string    `json:"organization_id"`
	InvitationID                   string    `json:"invitation_id"`
	ExpectedInvitationVersion      uint64    `json:"expected_invitation_version"`
	ActorAccountID                 string    `json:"actor_account_id"`
	ActorSubject                   string    `json:"actor_subject"`
	ExpectedActorCredentialVersion uint64    `json:"expected_actor_credential_version"`
	ExpectedActorLifecycleVersion  uint64    `json:"expected_actor_lifecycle_version"`
	ExpectedActorRevocationVersion uint64    `json:"expected_actor_revocation_version"`
	RequestedAt                    time.Time `json:"requested_at"`
}

func (s *Store) LookupManagedUserProvision(ctx context.Context, request manageduser.ProvisionRequest) (manageduser.Invitation, bool, error) {
	if manageduser.ValidateProvisionRequest(request) != nil {
		return manageduser.Invitation{}, false, manageduser.ErrInvalidContract
	}
	var result manageduser.Invitation
	found := false
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		stored, err := loadManagedUserInvitationByRequest(ctx, tx, request.OrganizationID, request.RequestID, false)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil || !invitationMatchesProvision(stored, request) {
			return manageduser.ErrConflict
		}
		result, found = stored, true
		return nil
	})
	return result.DefensiveCopy(), found, err
}

func (s *Store) ProvisionManagedUser(ctx context.Context, command manageduser.ProvisionCommand) (manageduser.Invitation, bool, error) {
	if manageduser.ValidateProvisionCommand(command) != nil {
		return manageduser.Invitation{}, false, manageduser.ErrInvalidContract
	}
	request := command.Request
	result := invitationFromProvision(request)
	replayed := false
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,57057))`,
			request.OrganizationID+"\nmanaged-user-provision"); err != nil {
			return err
		}
		stored, err := loadManagedUserInvitationByRequest(ctx, tx, request.OrganizationID, request.RequestID, true)
		if err == nil {
			if !invitationMatchesProvision(stored, request) {
				return manageduser.ErrConflict
			}
			result, replayed = stored, true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := requireLocalOrganization(ctx, tx, request.OrganizationID); err != nil {
			return err
		}
		if err := requireActiveManagedLocalIdentity(ctx, tx, request.OrganizationID); err != nil {
			return manageduser.ErrConflict
		}
		actor, _, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.ActorAccountID, true)
		if err == nil {
			err = applyActiveManagedGroupAuthority(ctx, tx, &actor)
		}
		if err != nil || actor.State != localmanaged.AccountActive || actor.ApplicationSubject != request.ActorSubject ||
			actor.CredentialVersion != request.ExpectedActorCredentialVersion ||
			actor.LifecycleVersion != request.ExpectedActorLifecycleVersion ||
			actor.RevocationVersion != request.ExpectedActorRevocationVersion || len(actor.Roles) != 1 ||
			actor.Roles[0] != webaccess.RoleOrganizationAdministrator {
			return manageduser.ErrConflict
		}
		if err := expireConflictingManagedUserInvitations(ctx, tx, request); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
			SELECT 1 FROM web_production_local_accounts a WHERE a.organization_id=$1 AND (a.account_id=$2 OR a.username=$3)
			UNION ALL SELECT 1 FROM web_production_local_principals p WHERE p.organization_id=$1 AND p.application_subject=$4
		)`, request.OrganizationID, request.AccountID, request.Username, request.ApplicationSubject).Scan(&exists); err != nil || exists {
			if err != nil {
				return err
			}
			return manageduser.ErrConflict
		}
		rolesJSON, _ := json.Marshal(request.Roles)
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_production_local_user_invitations(
			organization_id,invitation_id,provision_request_id,schema_version,actor_account_id,actor_subject,
			expected_actor_credential_version,expected_actor_lifecycle_version,expected_actor_revocation_version,
			account_id,username,application_subject,roles_json,digest_profile,digest_purpose,digest_value,
			state,version,expires_at,created_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,1,$18,$19)`,
			request.OrganizationID, request.InvitationID, request.RequestID, manageduser.SchemaVersion,
			request.ActorAccountID, request.ActorSubject, request.ExpectedActorCredentialVersion,
			request.ExpectedActorLifecycleVersion, request.ExpectedActorRevocationVersion, request.AccountID,
			request.Username, request.ApplicationSubject, rolesJSON, command.Capability.ProfileVersion,
			command.Capability.Purpose, command.Capability.Value, manageduser.InvitationActive, request.ExpiresAt,
			request.RequestedAt); err != nil {
			return fmt.Errorf("provision managed user: insert invitation: %w", err)
		}
		return insertAudit(ctx, tx, request.OrganizationID, "user", request.ActorSubject,
			"production_local_user.invited", "production_local_user", request.AccountID,
			map[string]any{"invitation_id": request.InvitationID, "roles": request.Roles,
				"expires_at": request.ExpiresAt, "state": manageduser.InvitationActive})
	})
	if err != nil {
		return manageduser.Invitation{}, false, err
	}
	return result.DefensiveCopy(), replayed, nil
}

func (s *Store) ResolveManagedUserInvitation(ctx context.Context, organizationID, invitationID string) (manageduser.Invitation, error) {
	if webaccess.ValidateOrganizationID(organizationID) != nil || localmanaged.ValidateAccountID(invitationID) != nil {
		return manageduser.Invitation{}, manageduser.ErrInvalidContract
	}
	var result manageduser.Invitation
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var err error
		result, err = loadManagedUserInvitation(ctx, tx, organizationID, invitationID, false)
		return err
	})
	if err != nil {
		return manageduser.Invitation{}, err
	}
	return result.DefensiveCopy(), nil
}

func (s *Store) LookupManagedUserActivation(ctx context.Context, request manageduser.ActivationRequest) (manageduser.ActivationResult, bool, error) {
	if manageduser.ValidateActivationRequest(request) != nil {
		return manageduser.ActivationResult{}, false, manageduser.ErrInvalidContract
	}
	requestJSON, _ := json.Marshal(safeManagedActivationRequest(request))
	var result manageduser.ActivationResult
	found := false
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var storedRequest, storedOutcome []byte
		err := tx.QueryRowContext(ctx, `SELECT request_json,outcome_json FROM web_production_local_user_activation_receipts
			WHERE organization_id=$1 AND request_id=$2`, request.OrganizationID, request.RequestID).
			Scan(&storedRequest, &storedOutcome)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil || !jsonEquivalent(storedRequest, requestJSON) || json.Unmarshal(storedOutcome, &result.Principal) != nil ||
			localmanaged.ValidatePrincipal(result.Principal) != nil || result.Principal.State != localmanaged.AccountActive {
			return manageduser.ErrConflict
		}
		result.Replayed, found = true, true
		return nil
	})
	return result, found, err
}

func (s *Store) ActivateManagedUser(ctx context.Context, request manageduser.ActivationRequest,
	verifier localmanaged.VerifierRecord) (manageduser.ActivationResult, error) {
	if manageduser.ValidateActivationRequest(request) != nil || localmanaged.ValidateVerifierRecord(verifier) != nil {
		return manageduser.ActivationResult{}, manageduser.ErrInvalidContract
	}
	requestJSON, _ := json.Marshal(safeManagedActivationRequest(request))
	var result manageduser.ActivationResult
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,57058))`,
			request.OrganizationID+"\n"+request.InvitationID); err != nil {
			return err
		}
		var storedRequest, storedOutcome []byte
		err := tx.QueryRowContext(ctx, `SELECT request_json,outcome_json FROM web_production_local_user_activation_receipts
			WHERE organization_id=$1 AND request_id=$2`, request.OrganizationID, request.RequestID).
			Scan(&storedRequest, &storedOutcome)
		if err == nil {
			if !jsonEquivalent(storedRequest, requestJSON) || json.Unmarshal(storedOutcome, &result.Principal) != nil ||
				localmanaged.ValidatePrincipal(result.Principal) != nil {
				return manageduser.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		invitation, digest, err := loadManagedUserInvitationForActivation(ctx, tx, request.OrganizationID,
			request.InvitationID)
		if err != nil || invitation.State != manageduser.InvitationActive || request.RequestedAt.Before(invitation.CreatedAt) ||
			!request.RequestedAt.Before(invitation.ExpiresAt) || !webaccess.MatchCorrelation(request.Capability, digest) {
			return manageduser.ErrConflict
		}
		if err := requireActiveManagedLocalIdentity(ctx, tx, request.OrganizationID); err != nil {
			return manageduser.ErrConflict
		}
		rolesJSON, _ := json.Marshal(invitation.Roles)
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_production_local_accounts(
			organization_id,account_id,schema_version,username,state,verifier_profile,password_policy_version,
			blocklist_profile_version,blocklist_version,blocklist_content_digest,verifier_salt,verifier_digest,
			verifier_memory_kib,verifier_iterations,verifier_parallelism,verifier_key_bytes,credential_version,
			lifecycle_version,staged_at,activated_at,updated_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,1,1,$17,$18,$18)`,
			invitation.OrganizationID, invitation.AccountID, localmanaged.SchemaVersion, invitation.Username,
			localmanaged.AccountActive, verifier.ProfileVersion, verifier.PasswordPolicyVersion,
			verifier.BlocklistProfileVersion, verifier.BlocklistVersion, verifier.BlocklistContentDigest,
			verifier.Salt, verifier.Digest, verifier.MemoryKiB, verifier.Iterations, verifier.Parallelism,
			verifier.KeyBytes, invitation.CreatedAt, request.RequestedAt); err != nil {
			return fmt.Errorf("activate managed user: insert account: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_production_local_principals(
			organization_id,account_id,application_subject,roles_json,revocation_version,created_at)
			VALUES($1,$2,$3,$4,1,$5)`, invitation.OrganizationID, invitation.AccountID,
			invitation.ApplicationSubject, rolesJSON, request.RequestedAt); err != nil {
			return fmt.Errorf("activate managed user: insert principal: %w", err)
		}
		updated, err := tx.ExecContext(ctx, `UPDATE web_production_local_user_invitations
			SET state=$3,version=2,closed_at=$4 WHERE organization_id=$1 AND invitation_id=$2 AND state=$5 AND version=1`,
			request.OrganizationID, request.InvitationID, manageduser.InvitationConsumed, request.RequestedAt,
			manageduser.InvitationActive)
		if err != nil || exactRows(updated) != nil {
			return manageduser.ErrConflict
		}
		result.Principal = localmanaged.Principal{OrganizationID: invitation.OrganizationID, AccountID: invitation.AccountID,
			Username: invitation.Username, ApplicationSubject: invitation.ApplicationSubject,
			Roles: append([]webaccess.Role(nil), invitation.Roles...), RevocationVersion: 1, CredentialVersion: 1,
			LifecycleVersion: 1, State: localmanaged.AccountActive}
		if localmanaged.ValidatePrincipal(result.Principal) != nil {
			return manageduser.ErrConflict
		}
		outcomeJSON, _ := json.Marshal(result.Principal)
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_production_local_user_activation_receipts(
			organization_id,request_id,invitation_id,account_id,schema_version,request_json,outcome_json,activated_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, request.OrganizationID, request.RequestID, request.InvitationID,
			invitation.AccountID, manageduser.SchemaVersion, requestJSON, outcomeJSON, request.RequestedAt); err != nil {
			return fmt.Errorf("activate managed user: insert receipt: %w", err)
		}
		return insertAudit(ctx, tx, invitation.OrganizationID, "system", "managed-local-user-activation",
			"production_local_user.activated", "production_local_user", invitation.AccountID,
			map[string]any{"invitation_id": invitation.InvitationID, "roles": invitation.Roles,
				"state": localmanaged.AccountActive, "credential_version": 1, "lifecycle_version": 1,
				"revocation_version": 1})
	})
	return result, err
}

func (s *Store) RevokeManagedUserInvitation(ctx context.Context, request manageduser.RevokeRequest) (manageduser.RevokeResult, error) {
	if manageduser.ValidateRevokeRequest(request) != nil {
		return manageduser.RevokeResult{}, manageduser.ErrInvalidContract
	}
	safe := safeManagedUserRevokeRequest{SchemaVersion: request.SchemaVersion, RequestID: request.RequestID,
		OrganizationID: request.OrganizationID, InvitationID: request.InvitationID,
		ExpectedInvitationVersion: request.ExpectedInvitationVersion, ActorAccountID: request.ActorAccountID,
		ActorSubject: request.ActorSubject, ExpectedActorCredentialVersion: request.ExpectedActorCredentialVersion,
		ExpectedActorLifecycleVersion:  request.ExpectedActorLifecycleVersion,
		ExpectedActorRevocationVersion: request.ExpectedActorRevocationVersion, RequestedAt: request.RequestedAt}
	requestJSON, _ := json.Marshal(safe)
	var result manageduser.RevokeResult
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,57058))`,
			request.OrganizationID+"\n"+request.InvitationID); err != nil {
			return err
		}
		var storedRequest, storedOutcome []byte
		err := tx.QueryRowContext(ctx, `SELECT request_json,outcome_json FROM web_production_local_user_invitation_receipts
			WHERE organization_id=$1 AND request_id=$2`, request.OrganizationID, request.RequestID).
			Scan(&storedRequest, &storedOutcome)
		if err == nil {
			if !jsonEquivalent(storedRequest, requestJSON) || json.Unmarshal(storedOutcome, &result.Invitation) != nil ||
				manageduser.ValidateInvitation(result.Invitation) != nil ||
				(result.Invitation.State != manageduser.InvitationRevoked && result.Invitation.State != manageduser.InvitationExpired) {
				return manageduser.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := requireActiveManagedLocalIdentity(ctx, tx, request.OrganizationID); err != nil {
			return manageduser.ErrConflict
		}
		actor, _, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.ActorAccountID, true)
		if err == nil {
			err = applyActiveManagedGroupAuthority(ctx, tx, &actor)
		}
		if err != nil || actor.State != localmanaged.AccountActive || actor.ApplicationSubject != request.ActorSubject ||
			actor.CredentialVersion != request.ExpectedActorCredentialVersion ||
			actor.LifecycleVersion != request.ExpectedActorLifecycleVersion ||
			actor.RevocationVersion != request.ExpectedActorRevocationVersion || len(actor.Roles) != 1 ||
			actor.Roles[0] != webaccess.RoleOrganizationAdministrator {
			return manageduser.ErrConflict
		}
		invitation, err := loadManagedUserInvitation(ctx, tx, request.OrganizationID, request.InvitationID, true)
		if err != nil || invitation.State != manageduser.InvitationActive ||
			invitation.Version != request.ExpectedInvitationVersion || request.RequestedAt.Before(invitation.CreatedAt) {
			return manageduser.ErrConflict
		}
		nextState := manageduser.InvitationRevoked
		if !request.RequestedAt.Before(invitation.ExpiresAt) {
			nextState = manageduser.InvitationExpired
		}
		updated, err := tx.ExecContext(ctx, `UPDATE web_production_local_user_invitations
			SET state=$3,version=2,closed_at=$4 WHERE organization_id=$1 AND invitation_id=$2 AND state=$5 AND version=$6`,
			request.OrganizationID, request.InvitationID, nextState, request.RequestedAt,
			manageduser.InvitationActive, request.ExpectedInvitationVersion)
		if err != nil || exactRows(updated) != nil {
			return manageduser.ErrConflict
		}
		closedAt := request.RequestedAt
		invitation.State, invitation.Version, invitation.ClosedAt = nextState, 2, &closedAt
		result.Invitation = invitation.DefensiveCopy()
		outcomeJSON, _ := json.Marshal(result.Invitation)
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_production_local_user_invitation_receipts(
			organization_id,request_id,invitation_id,schema_version,action,request_json,outcome_json,created_at)
			VALUES($1,$2,$3,$4,'REVOKE',$5,$6,$7)`, request.OrganizationID, request.RequestID,
			request.InvitationID, manageduser.SchemaVersion, requestJSON, outcomeJSON, request.RequestedAt); err != nil {
			return fmt.Errorf("revoke managed user invitation: insert receipt: %w", err)
		}
		return insertAudit(ctx, tx, request.OrganizationID, "user", request.ActorSubject,
			"production_local_user.invitation_revoked", "production_local_user", invitation.AccountID,
			map[string]any{"invitation_id": invitation.InvitationID, "state": nextState, "version": 2})
	})
	return result, err
}

func safeManagedActivationRequest(request manageduser.ActivationRequest) safeManagedUserActivationRequest {
	return safeManagedUserActivationRequest{SchemaVersion: request.SchemaVersion, RequestID: request.RequestID,
		OrganizationID: request.OrganizationID, InvitationID: request.InvitationID, RequestedAt: request.RequestedAt}
}

func invitationFromProvision(request manageduser.ProvisionRequest) manageduser.Invitation {
	return manageduser.Invitation{SchemaVersion: manageduser.SchemaVersion, OrganizationID: request.OrganizationID,
		InvitationID: request.InvitationID, ProvisionRequestID: request.RequestID, ActorAccountID: request.ActorAccountID,
		ActorSubject: request.ActorSubject, ExpectedActorCredentialVersion: request.ExpectedActorCredentialVersion,
		ExpectedActorLifecycleVersion:  request.ExpectedActorLifecycleVersion,
		ExpectedActorRevocationVersion: request.ExpectedActorRevocationVersion, AccountID: request.AccountID,
		Username: request.Username, ApplicationSubject: request.ApplicationSubject,
		Roles: append([]webaccess.Role(nil), request.Roles...), State: manageduser.InvitationActive, Version: 1,
		ExpiresAt: request.ExpiresAt, CreatedAt: request.RequestedAt}
}

func invitationMatchesProvision(invitation manageduser.Invitation, request manageduser.ProvisionRequest) bool {
	want := invitationFromProvision(request)
	return invitation.SchemaVersion == want.SchemaVersion && invitation.OrganizationID == want.OrganizationID &&
		invitation.InvitationID == want.InvitationID && invitation.ProvisionRequestID == want.ProvisionRequestID &&
		invitation.ActorAccountID == want.ActorAccountID && invitation.ActorSubject == want.ActorSubject &&
		invitation.ExpectedActorCredentialVersion == want.ExpectedActorCredentialVersion &&
		invitation.ExpectedActorLifecycleVersion == want.ExpectedActorLifecycleVersion &&
		invitation.ExpectedActorRevocationVersion == want.ExpectedActorRevocationVersion &&
		invitation.AccountID == want.AccountID && invitation.Username == want.Username &&
		invitation.ApplicationSubject == want.ApplicationSubject && localRolesEqual(invitation.Roles, want.Roles) &&
		invitation.ExpiresAt.Equal(want.ExpiresAt) && invitation.CreatedAt.Equal(want.CreatedAt)
}

func expireConflictingManagedUserInvitations(ctx context.Context, tx *sql.Tx, request manageduser.ProvisionRequest) error {
	rows, err := tx.QueryContext(ctx, `SELECT invitation_id,expires_at FROM web_production_local_user_invitations
		WHERE organization_id=$1 AND state='ACTIVE' AND (account_id=$2 OR username=$3 OR application_subject=$4)
		ORDER BY invitation_id FOR UPDATE`, request.OrganizationID, request.AccountID, request.Username, request.ApplicationSubject)
	if err != nil {
		return err
	}
	type conflict struct {
		id      string
		expires time.Time
	}
	var conflicts []conflict
	for rows.Next() {
		var value conflict
		if err := rows.Scan(&value.id, &value.expires); err != nil {
			rows.Close()
			return err
		}
		conflicts = append(conflicts, value)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, conflict := range conflicts {
		if request.RequestedAt.Before(conflict.expires) {
			return manageduser.ErrConflict
		}
		updated, err := tx.ExecContext(ctx, `UPDATE web_production_local_user_invitations
			SET state=$3,version=2,closed_at=$4 WHERE organization_id=$1 AND invitation_id=$2 AND state=$5 AND version=1`,
			request.OrganizationID, conflict.id, manageduser.InvitationExpired, request.RequestedAt,
			manageduser.InvitationActive)
		if err != nil || exactRows(updated) != nil {
			return manageduser.ErrConflict
		}
		if err := insertAudit(ctx, tx, request.OrganizationID, "user", request.ActorSubject,
			"production_local_user.invitation_expired", "production_local_user_invitation", conflict.id,
			map[string]any{"state": manageduser.InvitationExpired, "version": 2,
				"replacement_invitation_id": request.InvitationID}); err != nil {
			return err
		}
	}
	return nil
}

func requireActiveManagedLocalIdentity(ctx context.Context, tx *sql.Tx, organizationID string) error {
	var profile identityprofile.PrimaryIdentityProfile
	var state string
	err := tx.QueryRowContext(ctx, `SELECT identity_profile,state FROM web_staged_identity_configurations
		WHERE organization_id=$1 ORDER BY provider_config_version DESC LIMIT 1`, organizationID).Scan(&profile, &state)
	if err != nil || profile != identityprofile.IdentityLocalManaged || state != string(identityprofile.ActivationProductionActive) {
		return manageduser.ErrConflict
	}
	return nil
}

func loadManagedUserInvitationByRequest(ctx context.Context, tx *sql.Tx, organizationID, requestID string,
	lock bool) (manageduser.Invitation, error) {
	query := `SELECT invitation_id FROM web_production_local_user_invitations WHERE organization_id=$1 AND provision_request_id=$2`
	if lock {
		query += ` FOR UPDATE`
	}
	var invitationID string
	if err := tx.QueryRowContext(ctx, query, organizationID, requestID).Scan(&invitationID); err != nil {
		return manageduser.Invitation{}, err
	}
	return loadManagedUserInvitation(ctx, tx, organizationID, invitationID, false)
}

func loadManagedUserInvitation(ctx context.Context, tx *sql.Tx, organizationID, invitationID string,
	lock bool) (manageduser.Invitation, error) {
	query := `SELECT schema_version,provision_request_id,actor_account_id,actor_subject,
		expected_actor_credential_version,expected_actor_lifecycle_version,expected_actor_revocation_version,
		account_id,username,application_subject,roles_json,state,version,expires_at,closed_at,created_at
		FROM web_production_local_user_invitations WHERE organization_id=$1 AND invitation_id=$2`
	if lock {
		query += ` FOR UPDATE`
	}
	var result manageduser.Invitation
	var rolesJSON []byte
	var state string
	var closedAt sql.NullTime
	err := tx.QueryRowContext(ctx, query, organizationID, invitationID).Scan(&result.SchemaVersion,
		&result.ProvisionRequestID, &result.ActorAccountID, &result.ActorSubject,
		&result.ExpectedActorCredentialVersion, &result.ExpectedActorLifecycleVersion,
		&result.ExpectedActorRevocationVersion, &result.AccountID, &result.Username,
		&result.ApplicationSubject, &rolesJSON, &state, &result.Version, &result.ExpiresAt,
		&closedAt, &result.CreatedAt)
	if err != nil {
		return manageduser.Invitation{}, err
	}
	result.OrganizationID, result.InvitationID, result.State = organizationID, invitationID, manageduser.InvitationState(state)
	result.ExpiresAt, result.CreatedAt = result.ExpiresAt.UTC(), result.CreatedAt.UTC()
	if closedAt.Valid {
		value := closedAt.Time.UTC()
		result.ClosedAt = &value
	}
	if json.Unmarshal(rolesJSON, &result.Roles) != nil || manageduser.ValidateInvitation(result) != nil {
		return manageduser.Invitation{}, manageduser.ErrConflict
	}
	return result, nil
}

func loadManagedUserInvitationForActivation(ctx context.Context, tx *sql.Tx, organizationID,
	invitationID string) (manageduser.Invitation, webaccess.CorrelationDigest, error) {
	invitation, err := loadManagedUserInvitation(ctx, tx, organizationID, invitationID, true)
	if err != nil {
		return manageduser.Invitation{}, webaccess.CorrelationDigest{}, err
	}
	var profile, purpose, value string
	if err := tx.QueryRowContext(ctx, `SELECT digest_profile,digest_purpose,digest_value
		FROM web_production_local_user_invitations WHERE organization_id=$1 AND invitation_id=$2`,
		organizationID, invitationID).Scan(&profile, &purpose, &value); err != nil {
		return manageduser.Invitation{}, webaccess.CorrelationDigest{}, err
	}
	digest := webaccess.CorrelationDigest{ProfileVersion: profile, Purpose: webaccess.CorrelationPurpose(purpose), Value: value}
	if webaccess.ValidateCorrelationDigest(digest) != nil || digest.Purpose != webaccess.PurposeLocalUserActivation {
		return manageduser.Invitation{}, webaccess.CorrelationDigest{}, manageduser.ErrConflict
	}
	return invitation, digest, nil
}
