package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	localAccountFailureLimit = 5
	localSourceFailureLimit  = 20
	localFailureWindow       = 15 * time.Minute
	localBlockedDuration     = 5 * time.Minute
)

func (s *Store) Provision(ctx context.Context, request localpassword.ProvisionRequest) (localpassword.Principal, error) {
	if localpassword.ValidateProvisionRequest(request) != nil || validateOrganizationID(request.OrganizationID) != nil {
		return localpassword.Principal{}, webaccess.ErrInvalidContract
	}
	roles, err := json.Marshal(request.Roles)
	if err != nil {
		return localpassword.Principal{}, webaccess.ErrInvalidContract
	}
	principal := localpassword.Principal{OrganizationID: request.OrganizationID, AccountID: request.AccountID, Username: request.Username,
		ApplicationSubject: request.ApplicationSubject, Roles: append([]webaccess.Role(nil), request.Roles...), RevocationVersion: 1,
		CredentialVersion: 0, LifecycleVersion: 1, State: localpassword.AccountPendingActivation}
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if err := requireLocalOrganization(ctx, tx, request.OrganizationID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO web_local_accounts(
			organization_id,account_id,schema_version,username,state,activation_profile,activation_purpose,activation_digest,
			activation_expires_at,created_at,updated_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10) ON CONFLICT DO NOTHING`, request.OrganizationID, request.AccountID,
			localpassword.SchemaVersion, request.Username, localpassword.AccountPendingActivation, request.ActivationDigest.ProfileVersion,
			request.ActivationDigest.Purpose, request.ActivationDigest.Value, request.ActivationExpiresAt, request.RequestedAt)
		if err != nil {
			return fmt.Errorf("provision local identity: insert account: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("provision local identity: inspect insert: %w", err)
		}
		if rows == 0 {
			var existingUsername, existingState, existingSubject, existingDigest string
			var existingRoles []byte
			var existingExpiry time.Time
			err := tx.QueryRowContext(ctx, `SELECT a.username,a.state,a.activation_digest,a.activation_expires_at,p.application_subject,p.roles_json
				FROM web_local_accounts a JOIN web_local_principals p ON p.organization_id=a.organization_id AND p.account_id=a.account_id
				WHERE a.organization_id=$1 AND a.account_id=$2 FOR UPDATE OF a`, request.OrganizationID, request.AccountID).
				Scan(&existingUsername, &existingState, &existingDigest, &existingExpiry, &existingSubject, &existingRoles)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("provision local identity: account identity conflicts with governed state: %w", ErrConflict)
			}
			if err != nil {
				return fmt.Errorf("provision local identity: inspect existing account: %w", err)
			}
			var parsedRoles []webaccess.Role
			if json.Unmarshal(existingRoles, &parsedRoles) != nil || existingUsername != request.Username || existingState != string(localpassword.AccountPendingActivation) ||
				existingSubject != request.ApplicationSubject || !localRolesEqual(parsedRoles, request.Roles) {
				return fmt.Errorf("provision local identity: account conflicts with governed state: %w", ErrConflict)
			}
			if existingDigest == request.ActivationDigest.Value && existingExpiry.UTC().Equal(request.ActivationExpiresAt) {
				return nil
			}
			if _, err := tx.ExecContext(ctx, `UPDATE web_local_accounts SET activation_profile=$3,activation_purpose=$4,activation_digest=$5,
				activation_expires_at=$6,activation_failures=0,updated_at=$7 WHERE organization_id=$1 AND account_id=$2 AND state=$8`,
				request.OrganizationID, request.AccountID, request.ActivationDigest.ProfileVersion, request.ActivationDigest.Purpose,
				request.ActivationDigest.Value, request.ActivationExpiresAt, request.RequestedAt, localpassword.AccountPendingActivation); err != nil {
				return fmt.Errorf("provision local identity: reissue activation: %w", err)
			}
			return insertAudit(ctx, tx, request.OrganizationID, "system", "pqcscan-db", "local_identity.activation_reissued", "local_identity", request.AccountID,
				map[string]any{"activation_expires_at": request.ActivationExpiresAt, "state": localpassword.AccountPendingActivation})
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_local_principals(
			organization_id,account_id,application_subject,roles_json,revocation_version,created_at
		) VALUES($1,$2,$3,$4,1,$5)`, request.OrganizationID, request.AccountID, request.ApplicationSubject, roles, request.RequestedAt); err != nil {
			return fmt.Errorf("provision local identity: insert principal: %w", err)
		}
		return insertAudit(ctx, tx, request.OrganizationID, "system", "pqcscan-db", "local_identity.provisioned", "local_identity", request.AccountID,
			map[string]any{"username": request.Username, "application_subject": request.ApplicationSubject, "roles": request.Roles,
				"activation_expires_at": request.ActivationExpiresAt, "state": localpassword.AccountPendingActivation})
	})
	if err != nil {
		return localpassword.Principal{}, err
	}
	return principal.DefensiveCopy(), nil
}

func localRolesEqual(left, right []webaccess.Role) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func (s *Store) Activate(ctx context.Context, request localpassword.ActivationRequest, verifier localpassword.VerifierRecord) (localpassword.Principal, error) {
	if validateOrganizationID(request.OrganizationID) != nil || localpassword.ValidateVerifierRecord(verifier) != nil ||
		request.SchemaVersion != localpassword.SchemaVersion || request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return localpassword.Principal{}, webaccess.ErrUnauthenticated
	}
	digest, err := webaccess.DigestOpaque(request.Activation, webaccess.PurposeLocalActivation)
	if err != nil {
		return localpassword.Principal{}, webaccess.ErrUnauthenticated
	}
	var principal localpassword.Principal
	var authenticationError error
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		loaded, activationDigest, activationExpires, failures, err := loadLocalPrincipalByUsername(ctx, tx, request.OrganizationID, request.Username, true)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				authenticationError = webaccess.ErrUnauthenticated
				return nil
			}
			return err
		}
		principal = loaded
		matched := webaccess.MatchCorrelation(request.Activation, webaccess.CorrelationDigest{ProfileVersion: digest.ProfileVersion,
			Purpose: webaccess.PurposeLocalActivation, Value: activationDigest})
		if principal.State != localpassword.AccountPendingActivation || failures >= 10 || !request.RequestedAt.Before(activationExpires) || !matched {
			if principal.State == localpassword.AccountPendingActivation && failures < 10 {
				if _, err := tx.ExecContext(ctx, `UPDATE web_local_accounts SET activation_failures=activation_failures+1,updated_at=$3
					WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, principal.AccountID, request.RequestedAt); err != nil {
					return fmt.Errorf("activate local identity: record failure: %w", err)
				}
			}
			authenticationError = webaccess.ErrUnauthenticated
			return nil
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_local_accounts SET state=$3,verifier_profile=$4,verifier_salt=$5,verifier_digest=$6,
			verifier_memory_kib=$7,verifier_iterations=$8,verifier_parallelism=$9,verifier_key_bytes=$10,credential_version=1,
			activation_profile=NULL,activation_purpose=NULL,activation_digest=NULL,activation_expires_at=NULL,activation_failures=0,
			login_failures=0,login_window_started_at=NULL,blocked_until=NULL,activated_at=$11,updated_at=$11,lifecycle_version=lifecycle_version+1
			WHERE organization_id=$1 AND account_id=$2 AND state=$12`, request.OrganizationID, principal.AccountID, localpassword.AccountActive,
			verifier.ProfileVersion, verifier.Salt, verifier.Digest, verifier.MemoryKiB, verifier.Iterations, verifier.Parallelism,
			verifier.KeyBytes, request.RequestedAt, localpassword.AccountPendingActivation)
		if err != nil {
			return fmt.Errorf("activate local identity: update account: %w", err)
		}
		if err := requireOneRow(result, "activate local identity"); err != nil {
			return err
		}
		principal.State, principal.CredentialVersion, principal.LifecycleVersion = localpassword.AccountActive, 1, principal.LifecycleVersion+1
		return insertAudit(ctx, tx, request.OrganizationID, "user", principal.ApplicationSubject, "local_identity.activated", "local_identity", principal.AccountID,
			map[string]any{"verifier_profile": verifier.ProfileVersion, "credential_version": 1, "state": localpassword.AccountActive})
	})
	if err != nil {
		return localpassword.Principal{}, err
	}
	if authenticationError != nil {
		return localpassword.Principal{}, authenticationError
	}
	return principal.DefensiveCopy(), nil
}

func (s *Store) Authenticate(ctx context.Context, request localpassword.AuthenticationRequest, dummy localpassword.VerifierRecord,
	verify func(localpassword.VerifierRecord) bool) (localpassword.Principal, error) {
	if validateOrganizationID(request.OrganizationID) != nil || localpassword.ValidateSourceDigest(request.SourceDigest) != nil ||
		localpassword.ValidateVerifierRecord(dummy) != nil || verify == nil || request.SchemaVersion != localpassword.SchemaVersion ||
		request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return localpassword.Principal{}, webaccess.ErrUnauthenticated
	}
	var principal localpassword.Principal
	var authenticationError error
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if err := requireLocalOrganization(ctx, tx, request.OrganizationID); err != nil {
			_ = verify(dummy)
			authenticationError = webaccess.ErrUnauthenticated
			return nil
		}
		source, err := lockLocalSource(ctx, tx, request.OrganizationID, request.SourceDigest, request.RequestedAt)
		if err != nil {
			return err
		}
		if source.blocked(request.RequestedAt) {
			_ = verify(dummy)
			authenticationError = webaccess.ErrUnauthenticated
			return nil
		}
		loaded, record, failures, windowStarted, blockedUntil, err := loadActiveLocalPrincipalForAuthentication(ctx, tx, request.OrganizationID, request.Username)
		exists := err == nil
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		candidate := dummy
		if exists {
			principal = loaded
			candidate = record
		}
		verified := verify(candidate)
		accountBlocked := blockedUntil.Valid && request.RequestedAt.Before(blockedUntil.Time)
		if !exists || principal.State != localpassword.AccountActive || accountBlocked || !verified {
			if exists {
				if err := recordLocalAccountFailure(ctx, tx, request.OrganizationID, principal.AccountID, failures, windowStarted, request.RequestedAt); err != nil {
					return err
				}
			}
			if err := recordLocalSourceFailure(ctx, tx, request.OrganizationID, request.SourceDigest, source, request.RequestedAt); err != nil {
				return err
			}
			authenticationError = webaccess.ErrUnauthenticated
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE web_local_accounts SET login_failures=0,login_window_started_at=NULL,blocked_until=NULL,updated_at=$3
			WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, principal.AccountID, request.RequestedAt); err != nil {
			return fmt.Errorf("authenticate local identity: reset account failures: %w", err)
		}
		return nil
	})
	if err != nil {
		return localpassword.Principal{}, err
	}
	if authenticationError != nil {
		return localpassword.Principal{}, authenticationError
	}
	return principal.DefensiveCopy(), nil
}

func (s *Store) BeginRecovery(ctx context.Context, request localpassword.RecoveryProvisionRequest) (localpassword.Principal, error) {
	if localpassword.ValidateRecoveryProvisionRequest(request) != nil {
		return localpassword.Principal{}, webaccess.ErrInvalidContract
	}
	var principal localpassword.Principal
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		loaded, err := loadLocalPrincipalByAccount(ctx, tx, request.OrganizationID, request.AccountID, true)
		if err != nil {
			return err
		}
		principal = loaded
		if principal.LifecycleVersion != request.ExpectedLifecycleVersion ||
			(principal.State != localpassword.AccountActive && principal.State != localpassword.AccountDisabled && principal.State != localpassword.AccountRecoveryPending) {
			return ErrConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_local_accounts SET state=$3,recovery_profile=$4,recovery_purpose=$5,
			recovery_digest=$6,recovery_expires_at=$7,recovery_failures=0,lifecycle_version=lifecycle_version+1,
			login_failures=0,login_window_started_at=NULL,blocked_until=NULL,updated_at=$8
			WHERE organization_id=$1 AND account_id=$2 AND lifecycle_version=$9`, request.OrganizationID, request.AccountID,
			localpassword.AccountRecoveryPending, request.RecoveryDigest.ProfileVersion, request.RecoveryDigest.Purpose,
			request.RecoveryDigest.Value, request.RecoveryExpiresAt, request.RequestedAt, request.ExpectedLifecycleVersion)
		if err != nil {
			return fmt.Errorf("begin local recovery: update account: %w", err)
		}
		if err := requireOneRow(result, "begin local recovery"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE web_local_principals SET revocation_version=revocation_version+1
			WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, request.AccountID); err != nil {
			return fmt.Errorf("begin local recovery: revoke principal: %w", err)
		}
		principal.State = localpassword.AccountRecoveryPending
		principal.LifecycleVersion++
		principal.RevocationVersion++
		return insertAudit(ctx, tx, request.OrganizationID, "system", "pqcscan-db", "local_identity.recovery_started", "local_identity", request.AccountID,
			map[string]any{"recovery_expires_at": request.RecoveryExpiresAt, "lifecycle_version": principal.LifecycleVersion,
				"credential_version": principal.CredentialVersion, "revocation_version": principal.RevocationVersion, "state": principal.State})
	})
	if err != nil {
		return localpassword.Principal{}, err
	}
	return principal.DefensiveCopy(), nil
}

func (s *Store) CompleteRecovery(ctx context.Context, request localpassword.RecoveryRequest, verifier localpassword.VerifierRecord) (localpassword.Principal, error) {
	if webaccess.ValidateOrganizationID(request.OrganizationID) != nil || localpassword.ValidateVerifierRecord(verifier) != nil ||
		request.SchemaVersion != localpassword.SchemaVersion || request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return localpassword.Principal{}, webaccess.ErrUnauthenticated
	}
	digest, err := webaccess.DigestOpaque(request.Recovery, webaccess.PurposeLocalRecovery)
	if err != nil {
		return localpassword.Principal{}, webaccess.ErrUnauthenticated
	}
	var principal localpassword.Principal
	var authenticationError error
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var recoveryDigest string
		var recoveryExpires time.Time
		var failures int
		var roles []byte
		err := tx.QueryRowContext(ctx, `SELECT a.account_id,a.state,a.credential_version,a.lifecycle_version,a.recovery_digest,a.recovery_expires_at,a.recovery_failures,
			p.application_subject,p.roles_json,p.revocation_version FROM web_local_accounts a JOIN web_local_principals p
			ON p.organization_id=a.organization_id AND p.account_id=a.account_id WHERE a.organization_id=$1 AND a.username=$2 FOR UPDATE OF a,p`,
			request.OrganizationID, request.Username).Scan(&principal.AccountID, &principal.State, &principal.CredentialVersion,
			&principal.LifecycleVersion, &recoveryDigest, &recoveryExpires, &failures, &principal.ApplicationSubject, &roles, &principal.RevocationVersion)
		if errors.Is(err, sql.ErrNoRows) {
			authenticationError = webaccess.ErrUnauthenticated
			return nil
		}
		if err != nil {
			return err
		}
		principal.OrganizationID, principal.Username = request.OrganizationID, request.Username
		if json.Unmarshal(roles, &principal.Roles) != nil || localpassword.ValidatePrincipal(principal) != nil {
			return webaccess.ErrUnauthenticated
		}
		matched := webaccess.MatchCorrelation(request.Recovery, webaccess.CorrelationDigest{ProfileVersion: digest.ProfileVersion,
			Purpose: webaccess.PurposeLocalRecovery, Value: recoveryDigest})
		if principal.State != localpassword.AccountRecoveryPending || failures >= 10 || !request.RequestedAt.Before(recoveryExpires) || !matched {
			if principal.State == localpassword.AccountRecoveryPending && failures < 10 {
				_, err = tx.ExecContext(ctx, `UPDATE web_local_accounts SET recovery_failures=recovery_failures+1,updated_at=$3
					WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, principal.AccountID, request.RequestedAt)
				if err != nil {
					return err
				}
			}
			authenticationError = webaccess.ErrUnauthenticated
			return nil
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_local_accounts SET state=$3,verifier_profile=$4,verifier_salt=$5,verifier_digest=$6,
			verifier_memory_kib=$7,verifier_iterations=$8,verifier_parallelism=$9,verifier_key_bytes=$10,
			credential_version=credential_version+1,lifecycle_version=lifecycle_version+1,recovery_profile=NULL,recovery_purpose=NULL,
			recovery_digest=NULL,recovery_expires_at=NULL,recovery_failures=0,login_failures=0,login_window_started_at=NULL,
			blocked_until=NULL,updated_at=$11 WHERE organization_id=$1 AND account_id=$2 AND state=$12`, request.OrganizationID,
			principal.AccountID, localpassword.AccountActive, verifier.ProfileVersion, verifier.Salt, verifier.Digest, verifier.MemoryKiB,
			verifier.Iterations, verifier.Parallelism, verifier.KeyBytes, request.RequestedAt, localpassword.AccountRecoveryPending)
		if err != nil {
			return fmt.Errorf("complete local recovery: update verifier: %w", err)
		}
		if err := requireOneRow(result, "complete local recovery"); err != nil {
			return err
		}
		principal.State = localpassword.AccountActive
		principal.CredentialVersion++
		principal.LifecycleVersion++
		return insertAudit(ctx, tx, request.OrganizationID, "user", principal.ApplicationSubject, "local_identity.recovered", "local_identity", principal.AccountID,
			map[string]any{"verifier_profile": verifier.ProfileVersion, "credential_version": principal.CredentialVersion,
				"lifecycle_version": principal.LifecycleVersion, "revocation_version": principal.RevocationVersion, "state": principal.State})
	})
	if err != nil {
		return localpassword.Principal{}, err
	}
	if authenticationError != nil {
		return localpassword.Principal{}, authenticationError
	}
	return principal.DefensiveCopy(), nil
}

func (s *Store) ChangePassword(ctx context.Context, request localpassword.PasswordChangeRequest, dummy, next localpassword.VerifierRecord,
	verifyCurrent, newMatchesCurrent func(localpassword.VerifierRecord) bool) (localpassword.Principal, error) {
	if webaccess.ValidateOrganizationID(request.OrganizationID) != nil || localpassword.ValidateSourceDigest(request.SourceDigest) != nil ||
		localpassword.ValidateVerifierRecord(dummy) != nil || localpassword.ValidateVerifierRecord(next) != nil || verifyCurrent == nil || newMatchesCurrent == nil ||
		request.SchemaVersion != localpassword.SchemaVersion || request.ExpectedCredentialVersion == 0 || request.ExpectedLifecycleVersion == 0 ||
		request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return localpassword.Principal{}, webaccess.ErrUnauthenticated
	}
	var principal localpassword.Principal
	var authenticationError error
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		source, err := lockLocalSource(ctx, tx, request.OrganizationID, request.SourceDigest, request.RequestedAt)
		if err != nil {
			return err
		}
		if source.blocked(request.RequestedAt) {
			_ = verifyCurrent(dummy)
			authenticationError = webaccess.ErrUnauthenticated
			return nil
		}
		loaded, current, failures, window, blocked, err := loadActiveLocalPrincipalForAuthentication(ctx, tx, request.OrganizationID, request.Username)
		exists := err == nil
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		candidate := dummy
		if exists {
			principal, candidate = loaded, current
		}
		verified := verifyCurrent(candidate)
		samePassword := newMatchesCurrent(candidate)
		accountBlocked := blocked.Valid && request.RequestedAt.Before(blocked.Time)
		if !exists || principal.AccountID != request.AccountID || principal.ApplicationSubject != request.ApplicationSubject ||
			principal.State != localpassword.AccountActive || principal.CredentialVersion != request.ExpectedCredentialVersion ||
			principal.LifecycleVersion != request.ExpectedLifecycleVersion || accountBlocked || !verified || samePassword {
			if exists && (!verified || accountBlocked) {
				if err := recordLocalAccountFailure(ctx, tx, request.OrganizationID, principal.AccountID, failures, window, request.RequestedAt); err != nil {
					return err
				}
			}
			if err := recordLocalSourceFailure(ctx, tx, request.OrganizationID, request.SourceDigest, source, request.RequestedAt); err != nil {
				return err
			}
			authenticationError = webaccess.ErrUnauthenticated
			return nil
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_local_accounts SET verifier_profile=$3,verifier_salt=$4,verifier_digest=$5,
			verifier_memory_kib=$6,verifier_iterations=$7,verifier_parallelism=$8,verifier_key_bytes=$9,
			credential_version=credential_version+1,lifecycle_version=lifecycle_version+1,login_failures=0,
			login_window_started_at=NULL,blocked_until=NULL,updated_at=$10 WHERE organization_id=$1 AND account_id=$2
			AND state=$11 AND credential_version=$12 AND lifecycle_version=$13`, request.OrganizationID, principal.AccountID,
			next.ProfileVersion, next.Salt, next.Digest, next.MemoryKiB, next.Iterations, next.Parallelism, next.KeyBytes,
			request.RequestedAt, localpassword.AccountActive, request.ExpectedCredentialVersion, request.ExpectedLifecycleVersion)
		if err != nil {
			return fmt.Errorf("change local password: update verifier: %w", err)
		}
		if err := requireOneRow(result, "change local password"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE web_local_principals SET revocation_version=revocation_version+1
			WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, principal.AccountID); err != nil {
			return fmt.Errorf("change local password: revoke principal: %w", err)
		}
		principal.CredentialVersion++
		principal.LifecycleVersion++
		principal.RevocationVersion++
		return insertAudit(ctx, tx, request.OrganizationID, "user", principal.ApplicationSubject, "local_identity.password_changed", "local_identity", principal.AccountID,
			map[string]any{"verifier_profile": next.ProfileVersion, "credential_version": principal.CredentialVersion,
				"lifecycle_version": principal.LifecycleVersion, "revocation_version": principal.RevocationVersion})
	})
	if err != nil {
		return localpassword.Principal{}, err
	}
	if authenticationError != nil {
		return localpassword.Principal{}, authenticationError
	}
	return principal.DefensiveCopy(), nil
}

func (s *Store) ApplyLifecycle(ctx context.Context, request localpassword.LifecycleRequest) (localpassword.Principal, error) {
	if localpassword.ValidateLifecycleRequest(request) != nil {
		return localpassword.Principal{}, webaccess.ErrInvalidContract
	}
	var principal localpassword.Principal
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		activeAccounts, err := lockActiveLocalAdministrators(ctx, tx, request.OrganizationID)
		if err != nil {
			return err
		}
		loaded, err := loadLocalPrincipalByAccount(ctx, tx, request.OrganizationID, request.AccountID, true)
		if err != nil {
			return err
		}
		principal = loaded
		if len(principal.Roles) != 1 || principal.Roles[0] != webaccess.RoleOrganizationAdministrator ||
			principal.LifecycleVersion != request.ExpectedLifecycleVersion || principal.State == localpassword.AccountRemoved {
			return ErrConflict
		}
		if request.Action == localpassword.LifecycleDisable &&
			(principal.State != localpassword.AccountActive && principal.State != localpassword.AccountRecoveryPending) {
			return ErrConflict
		}
		if request.Action == localpassword.LifecycleRemove &&
			(principal.State != localpassword.AccountActive && principal.State != localpassword.AccountDisabled && principal.State != localpassword.AccountRecoveryPending) {
			return ErrConflict
		}
		remainingActive := len(activeAccounts)
		if principal.State == localpassword.AccountActive {
			remainingActive--
		}
		if remainingActive < 1 {
			return fmt.Errorf("local identity lifecycle: final active administrator: %w", ErrConflict)
		}
		nextState := localpassword.AccountDisabled
		action := "local_identity.disabled"
		if request.Action == localpassword.LifecycleRemove {
			nextState, action = localpassword.AccountRemoved, "local_identity.removed"
		}
		query := `UPDATE web_local_accounts SET state=$3,credential_version=credential_version+1,lifecycle_version=lifecycle_version+1,
			activation_profile=NULL,activation_purpose=NULL,activation_digest=NULL,activation_expires_at=NULL,
			recovery_profile=NULL,recovery_purpose=NULL,recovery_digest=NULL,recovery_expires_at=NULL,recovery_failures=0,
			login_failures=0,login_window_started_at=NULL,blocked_until=NULL,updated_at=$4`
		if request.Action == localpassword.LifecycleRemove {
			query += `,verifier_profile=NULL,verifier_salt=NULL,verifier_digest=NULL,verifier_memory_kib=NULL,verifier_iterations=NULL,
				verifier_parallelism=NULL,verifier_key_bytes=NULL,removed_at=$4`
		}
		query += ` WHERE organization_id=$1 AND account_id=$2 AND lifecycle_version=$5`
		result, err := tx.ExecContext(ctx, query, request.OrganizationID, request.AccountID, nextState, request.RequestedAt, request.ExpectedLifecycleVersion)
		if err != nil {
			return fmt.Errorf("local identity lifecycle: update account: %w", err)
		}
		if err := requireOneRow(result, "local identity lifecycle"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE web_local_principals SET revocation_version=revocation_version+1
			WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, request.AccountID); err != nil {
			return fmt.Errorf("local identity lifecycle: revoke principal: %w", err)
		}
		principal.State = nextState
		principal.CredentialVersion++
		principal.LifecycleVersion++
		principal.RevocationVersion++
		return insertAudit(ctx, tx, request.OrganizationID, "system", request.ActorID, action, "local_identity", request.AccountID,
			map[string]any{"state": nextState, "credential_version": principal.CredentialVersion,
				"lifecycle_version": principal.LifecycleVersion, "revocation_version": principal.RevocationVersion})
	})
	if err != nil {
		return localpassword.Principal{}, err
	}
	return principal.DefensiveCopy(), nil
}

func (s *Store) AccountStatus(ctx context.Context, organizationID, accountID string) (localpassword.AccountStatus, error) {
	if webaccess.ValidateOrganizationID(organizationID) != nil || strings.TrimSpace(accountID) == "" {
		return localpassword.AccountStatus{}, webaccess.ErrInvalidContract
	}
	var status localpassword.AccountStatus
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT a.organization_id,a.account_id,a.username,p.application_subject,a.state,
			a.credential_version,a.lifecycle_version,p.revocation_version FROM web_local_accounts a JOIN web_local_principals p
			ON p.organization_id=a.organization_id AND p.account_id=a.account_id WHERE a.organization_id=$1 AND a.account_id=$2`,
			organizationID, accountID).Scan(&status.OrganizationID, &status.AccountID, &status.Username, &status.ApplicationSubject,
			&status.State, &status.CredentialVersion, &status.LifecycleVersion, &status.RevocationVersion)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return localpassword.AccountStatus{}, webaccess.ErrNotFound
	}
	if err != nil || localpassword.ValidateAccountStatus(status) != nil {
		return localpassword.AccountStatus{}, err
	}
	return status, nil
}

func (s *Store) ResolveSession(ctx context.Context, organizationID, subject string) (webaccess.GovernedPrincipal, error) {
	if validateOrganizationID(organizationID) != nil || len(subject) < 1 || len(subject) > 256 || strings.TrimSpace(subject) != subject || strings.ContainsAny(subject, "\x00\r\n\t ") {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	var principal webaccess.GovernedPrincipal
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var roles []byte
		err := tx.QueryRowContext(ctx, `SELECT p.application_subject,p.roles_json,p.revocation_version
			FROM web_local_principals p JOIN web_local_accounts a ON a.organization_id=p.organization_id AND a.account_id=p.account_id
			WHERE p.organization_id=$1 AND p.application_subject=$2 AND a.state=$3`, organizationID, subject, localpassword.AccountActive).
			Scan(&principal.Subject, &roles, &principal.RevocationVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return webaccess.ErrUnauthenticated
		}
		if err != nil {
			return err
		}
		principal.OrganizationID = organizationID
		if err := json.Unmarshal(roles, &principal.Roles); err != nil || webaccess.ValidateGovernedPrincipal(principal) != nil {
			return webaccess.ErrUnauthenticated
		}
		return nil
	})
	if err != nil {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return principal, nil
}

func (s *Store) ValidateSession(ctx context.Context, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) error {
	if webaccess.ValidateCustodyAuthority(authority) != nil || authority.ProviderID != localpassword.AdapterName ||
		reference.Adapter != localpassword.AdapterName || !strings.HasPrefix(reference.Value, "local-account:") || reference.Version == 0 {
		return webaccess.ErrUnauthenticated
	}
	accountID := strings.TrimPrefix(reference.Value, "local-account:")
	if accountID == "" {
		return webaccess.ErrUnauthenticated
	}
	err := s.withTenantTx(ctx, authority.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var exists int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM web_local_accounts WHERE organization_id=$1 AND account_id=$2 AND state=$3 AND credential_version=$4`,
			authority.OrganizationID, accountID, localpassword.AccountActive, reference.Version).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return webaccess.ErrUnauthenticated
		}
		return err
	})
	if err != nil {
		return webaccess.ErrUnauthenticated
	}
	return nil
}

func loadLocalPrincipalByAccount(ctx context.Context, tx *sql.Tx, organizationID, accountID string, lock bool) (localpassword.Principal, error) {
	query := `SELECT a.account_id,a.username,a.state,a.credential_version,a.lifecycle_version,p.application_subject,p.roles_json,p.revocation_version
		FROM web_local_accounts a JOIN web_local_principals p ON p.organization_id=a.organization_id AND p.account_id=a.account_id
		WHERE a.organization_id=$1 AND a.account_id=$2`
	if lock {
		query += ` FOR UPDATE OF a,p`
	}
	var principal localpassword.Principal
	var roles []byte
	err := tx.QueryRowContext(ctx, query, organizationID, accountID).Scan(&principal.AccountID, &principal.Username, &principal.State,
		&principal.CredentialVersion, &principal.LifecycleVersion, &principal.ApplicationSubject, &roles, &principal.RevocationVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return localpassword.Principal{}, ErrNotFound
	}
	if err != nil {
		return localpassword.Principal{}, err
	}
	principal.OrganizationID = organizationID
	if json.Unmarshal(roles, &principal.Roles) != nil || localpassword.ValidatePrincipal(principal) != nil {
		return localpassword.Principal{}, webaccess.ErrUnauthenticated
	}
	return principal, nil
}

func lockActiveLocalAdministrators(ctx context.Context, tx *sql.Tx, organizationID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT a.account_id FROM web_local_accounts a JOIN web_local_principals p
		ON p.organization_id=a.organization_id AND p.account_id=a.account_id
		WHERE a.organization_id=$1 AND a.state=$2 AND p.roles_json='["organization-admin"]'::jsonb
		ORDER BY a.account_id FOR UPDATE OF a,p`, organizationID, localpassword.AccountActive)
	if err != nil {
		return nil, fmt.Errorf("local identity lifecycle: lock active administrators: %w", err)
	}
	defer rows.Close()
	var accounts []string
	for rows.Next() {
		var accountID string
		if err := rows.Scan(&accountID); err != nil {
			return nil, err
		}
		accounts = append(accounts, accountID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return accounts, nil
}

type localSourceState struct {
	failures      int
	windowStarted time.Time
	blockedUntil  sql.NullTime
}

func (state localSourceState) blocked(now time.Time) bool {
	return state.blockedUntil.Valid && now.Before(state.blockedUntil.Time)
}

func lockLocalSource(ctx context.Context, tx *sql.Tx, organizationID, digest string, now time.Time) (localSourceState, error) {
	if _, err := tx.ExecContext(ctx, `INSERT INTO web_local_login_sources(organization_id,source_digest,failures,window_started_at,updated_at)
		VALUES($1,$2,0,$3,$3) ON CONFLICT DO NOTHING`, organizationID, digest, now); err != nil {
		return localSourceState{}, fmt.Errorf("authenticate local identity: initialize source throttle: %w", err)
	}
	var state localSourceState
	if err := tx.QueryRowContext(ctx, `SELECT failures,window_started_at,blocked_until FROM web_local_login_sources
		WHERE organization_id=$1 AND source_digest=$2 FOR UPDATE`, organizationID, digest).
		Scan(&state.failures, &state.windowStarted, &state.blockedUntil); err != nil {
		return localSourceState{}, fmt.Errorf("authenticate local identity: lock source throttle: %w", err)
	}
	if now.Sub(state.windowStarted) >= localFailureWindow {
		state.failures, state.windowStarted, state.blockedUntil = 0, now, sql.NullTime{}
		if _, err := tx.ExecContext(ctx, `UPDATE web_local_login_sources SET failures=0,window_started_at=$3,blocked_until=NULL,updated_at=$3
			WHERE organization_id=$1 AND source_digest=$2`, organizationID, digest, now); err != nil {
			return localSourceState{}, err
		}
	}
	return state, nil
}

func recordLocalSourceFailure(ctx context.Context, tx *sql.Tx, organizationID, digest string, state localSourceState, now time.Time) error {
	failures := state.failures + 1
	window := state.windowStarted
	if now.Sub(window) >= localFailureWindow {
		failures, window = 1, now
	}
	var blocked any
	if failures >= localSourceFailureLimit {
		failures, blocked = localSourceFailureLimit, now.Add(localBlockedDuration)
	}
	_, err := tx.ExecContext(ctx, `UPDATE web_local_login_sources SET failures=$3,window_started_at=$4,blocked_until=$5,updated_at=$6
		WHERE organization_id=$1 AND source_digest=$2`, organizationID, digest, failures, window, blocked, now)
	return err
}

func recordLocalAccountFailure(ctx context.Context, tx *sql.Tx, organizationID, accountID string, failures int, window sql.NullTime, now time.Time) error {
	windowStart := now
	if window.Valid && now.Sub(window.Time) < localFailureWindow {
		windowStart = window.Time
	} else {
		failures = 0
	}
	failures++
	var blocked any
	if failures >= localAccountFailureLimit {
		failures, blocked = localAccountFailureLimit, now.Add(localBlockedDuration)
	}
	_, err := tx.ExecContext(ctx, `UPDATE web_local_accounts SET login_failures=$3,login_window_started_at=$4,blocked_until=$5,updated_at=$6
		WHERE organization_id=$1 AND account_id=$2`, organizationID, accountID, failures, windowStart, blocked, now)
	return err
}

func loadLocalPrincipalByUsername(ctx context.Context, tx *sql.Tx, organizationID, username string, lock bool) (localpassword.Principal, string, time.Time, int, error) {
	query := `SELECT a.account_id,a.state,a.credential_version,a.lifecycle_version,a.activation_digest,a.activation_expires_at,a.activation_failures,
		p.application_subject,p.roles_json,p.revocation_version FROM web_local_accounts a JOIN web_local_principals p
		ON p.organization_id=a.organization_id AND p.account_id=a.account_id WHERE a.organization_id=$1 AND a.username=$2`
	if lock {
		query += ` FOR UPDATE OF a`
	}
	var principal localpassword.Principal
	var roles []byte
	var digest sql.NullString
	var expires sql.NullTime
	var failures int
	err := tx.QueryRowContext(ctx, query, organizationID, username).Scan(&principal.AccountID, &principal.State, &principal.CredentialVersion, &principal.LifecycleVersion,
		&digest, &expires, &failures, &principal.ApplicationSubject, &roles, &principal.RevocationVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return localpassword.Principal{}, "", time.Time{}, 0, ErrNotFound
	}
	if err != nil {
		return localpassword.Principal{}, "", time.Time{}, 0, err
	}
	principal.OrganizationID, principal.Username = organizationID, username
	if !digest.Valid || !expires.Valid || json.Unmarshal(roles, &principal.Roles) != nil || localpassword.ValidatePrincipal(principal) != nil {
		return localpassword.Principal{}, "", time.Time{}, 0, webaccess.ErrUnauthenticated
	}
	return principal, digest.String, expires.Time.UTC(), failures, nil
}

func loadActiveLocalPrincipalForAuthentication(ctx context.Context, tx *sql.Tx, organizationID, username string) (localpassword.Principal, localpassword.VerifierRecord, int, sql.NullTime, sql.NullTime, error) {
	var principal localpassword.Principal
	var record localpassword.VerifierRecord
	var roles []byte
	var window, blocked sql.NullTime
	var failures int
	err := tx.QueryRowContext(ctx, `SELECT a.account_id,a.state,a.credential_version,a.lifecycle_version,a.verifier_profile,a.verifier_salt,a.verifier_digest,
		a.verifier_memory_kib,a.verifier_iterations,a.verifier_parallelism,a.verifier_key_bytes,a.login_failures,a.login_window_started_at,a.blocked_until,
		p.application_subject,p.roles_json,p.revocation_version FROM web_local_accounts a JOIN web_local_principals p
		ON p.organization_id=a.organization_id AND p.account_id=a.account_id WHERE a.organization_id=$1 AND a.username=$2 FOR UPDATE OF a`,
		organizationID, username).Scan(&principal.AccountID, &principal.State, &principal.CredentialVersion, &principal.LifecycleVersion, &record.ProfileVersion, &record.Salt, &record.Digest,
		&record.MemoryKiB, &record.Iterations, &record.Parallelism, &record.KeyBytes, &failures, &window, &blocked,
		&principal.ApplicationSubject, &roles, &principal.RevocationVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return localpassword.Principal{}, localpassword.VerifierRecord{}, 0, sql.NullTime{}, sql.NullTime{}, ErrNotFound
	}
	if err != nil {
		return localpassword.Principal{}, localpassword.VerifierRecord{}, 0, sql.NullTime{}, sql.NullTime{}, err
	}
	principal.OrganizationID, principal.Username = organizationID, username
	if json.Unmarshal(roles, &principal.Roles) != nil || localpassword.ValidatePrincipal(principal) != nil || localpassword.ValidateVerifierRecord(record) != nil {
		return localpassword.Principal{}, localpassword.VerifierRecord{}, 0, sql.NullTime{}, sql.NullTime{}, webaccess.ErrUnauthenticated
	}
	return principal, record, failures, window, blocked, nil
}

func requireLocalOrganization(ctx context.Context, tx *sql.Tx, organizationID string) error {
	var exists int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM organizations WHERE id=$1`, organizationID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return webaccess.ErrUnauthenticated
	}
	return err
}
