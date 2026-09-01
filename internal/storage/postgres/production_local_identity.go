package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

type retryableManagedLifecycleConflict struct{ cause error }

func (err retryableManagedLifecycleConflict) Error() string {
	return "production local lifecycle: concurrent commit"
}
func (err retryableManagedLifecycleConflict) Unwrap() error    { return err.cause }
func (err retryableManagedLifecycleConflict) SQLState() string { return "40001" }

const (
	managedAccountFailureLimit = 5
	managedSourceFailureLimit  = 20
	managedFailureWindow       = 15 * time.Minute
	managedBlockedDuration     = 5 * time.Minute
)

func (s *Store) StageManagedAccount(ctx context.Context, request localmanaged.StageAccountRequest, verifier localmanaged.VerifierRecord) (localmanaged.Principal, error) {
	if localmanaged.ValidateStageAccountRequest(request) != nil || localmanaged.ValidateVerifierRecord(verifier) != nil || validateOrganizationID(request.OrganizationID) != nil {
		return localmanaged.Principal{}, localmanaged.ErrInvalidContract
	}
	roles, err := json.Marshal(request.Roles)
	if err != nil {
		return localmanaged.Principal{}, localmanaged.ErrInvalidContract
	}
	principal := localmanaged.Principal{OrganizationID: request.OrganizationID, AccountID: request.AccountID, Username: request.Username,
		ApplicationSubject: request.ApplicationSubject, Roles: append([]webaccess.Role(nil), request.Roles...), RevocationVersion: 1,
		CredentialVersion: 1, LifecycleVersion: 1, State: localmanaged.AccountStaged}
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if err := requireLocalOrganization(ctx, tx, request.OrganizationID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO web_production_local_accounts(
			organization_id,account_id,schema_version,username,state,verifier_profile,password_policy_version,blocklist_profile_version,
			blocklist_version,blocklist_content_digest,verifier_salt,verifier_digest,verifier_memory_kib,verifier_iterations,
			verifier_parallelism,verifier_key_bytes,credential_version,lifecycle_version,staged_at,updated_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,1,1,$17,$17) ON CONFLICT DO NOTHING`,
			request.OrganizationID, request.AccountID, localmanaged.SchemaVersion, request.Username, localmanaged.AccountStaged,
			verifier.ProfileVersion, verifier.PasswordPolicyVersion, verifier.BlocklistProfileVersion, verifier.BlocklistVersion,
			verifier.BlocklistContentDigest, verifier.Salt, verifier.Digest, verifier.MemoryKiB, verifier.Iterations,
			verifier.Parallelism, verifier.KeyBytes, request.RequestedAt)
		if err != nil {
			return fmt.Errorf("stage production local account: insert: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("stage production local account: inspect insert: %w", err)
		}
		if rows == 0 {
			loaded, record, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.AccountID, true)
			if err != nil || loaded.Username != request.Username || loaded.ApplicationSubject != request.ApplicationSubject ||
				loaded.State != localmanaged.AccountStaged || !localRolesEqual(loaded.Roles, request.Roles) || !managedVerifierEqual(record, verifier) {
				return fmt.Errorf("stage production local account: changed replay: %w", ErrConflict)
			}
			principal = loaded
			return nil
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_production_local_principals(
			organization_id,account_id,application_subject,roles_json,revocation_version,created_at) VALUES($1,$2,$3,$4,1,$5)`,
			request.OrganizationID, request.AccountID, request.ApplicationSubject, roles, request.RequestedAt); err != nil {
			return fmt.Errorf("stage production local account: insert principal: %w", err)
		}
		return insertAudit(ctx, tx, request.OrganizationID, "system", "installer", "production_local_identity.staged",
			"production_local_identity", request.AccountID, map[string]any{"username": request.Username,
				"application_subject": request.ApplicationSubject, "roles": request.Roles, "state": localmanaged.AccountStaged,
				"verifier_profile": verifier.ProfileVersion, "password_policy_version": verifier.PasswordPolicyVersion,
				"blocklist_version": verifier.BlocklistVersion, "blocklist_content_digest": verifier.BlocklistContentDigest})
	})
	if err != nil {
		return localmanaged.Principal{}, err
	}
	return principal.DefensiveCopy(), nil
}

func (s *Store) AuthenticateManagedAccount(ctx context.Context, request localmanaged.AuthenticationRequest, dummy localmanaged.VerifierRecord,
	verify func(context.Context, localmanaged.VerifierRecord) (bool, error)) (localmanaged.Principal, error) {
	if validateOrganizationID(request.OrganizationID) != nil || localmanaged.ValidateSourceDigest(request.SourceDigest) != nil ||
		localmanaged.ValidateVerifierRecord(dummy) != nil || verify == nil || request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return localmanaged.Principal{}, webaccess.ErrUnauthenticated
	}
	var principal localmanaged.Principal
	var denied bool
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if err := requireLocalOrganization(ctx, tx, request.OrganizationID); err != nil {
			if _, verifyErr := verify(ctx, dummy); verifyErr != nil {
				return verifyErr
			}
			denied = true
			return nil
		}
		sourceFailures, sourceWindow, sourceBlocked, err := lockManagedSource(ctx, tx, request.OrganizationID, request.SourceDigest, request.RequestedAt)
		if err != nil {
			return err
		}
		if sourceBlocked.Valid && request.RequestedAt.Before(sourceBlocked.Time) {
			if _, verifyErr := verify(ctx, dummy); verifyErr != nil {
				return verifyErr
			}
			denied = true
			return nil
		}
		loaded, record, accountFailures, accountWindow, accountBlocked, err := loadManagedPrincipalForAuthentication(ctx, tx, request.OrganizationID, request.Username)
		exists := err == nil
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		candidate := dummy
		if exists {
			principal, candidate = loaded, record
		}
		verified, verifyErr := verify(ctx, candidate)
		if verifyErr != nil {
			return verifyErr
		}
		if !exists || principal.State != localmanaged.AccountActive || (accountBlocked.Valid && request.RequestedAt.Before(accountBlocked.Time)) || !verified {
			if exists {
				if err := updateManagedFailure(ctx, tx, "web_production_local_accounts", "account_id", request.OrganizationID,
					principal.AccountID, accountFailures, accountWindow, managedAccountFailureLimit, request.RequestedAt); err != nil {
					return err
				}
			}
			if err := updateManagedFailure(ctx, tx, "web_production_local_login_sources", "source_digest", request.OrganizationID,
				request.SourceDigest, sourceFailures, sourceWindow, managedSourceFailureLimit, request.RequestedAt); err != nil {
				return err
			}
			denied = true
			return nil
		}
		if err := applyActiveManagedGroupAuthority(ctx, tx, &principal); err != nil {
			denied = true
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE web_production_local_accounts SET login_failures=0,login_window_started_at=NULL,
			blocked_until=NULL,updated_at=$3 WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, principal.AccountID, request.RequestedAt); err != nil {
			return fmt.Errorf("authenticate production local account: reset throttle: %w", err)
		}
		return insertAudit(ctx, tx, request.OrganizationID, "user", principal.ApplicationSubject, "production_local_identity.authenticated",
			"production_local_identity", principal.AccountID, map[string]any{"credential_version": principal.CredentialVersion})
	})
	if err != nil {
		return localmanaged.Principal{}, err
	}
	if denied {
		return localmanaged.Principal{}, webaccess.ErrUnauthenticated
	}
	return principal.DefensiveCopy(), nil
}

func (s *Store) ProveStagedManagedAccount(ctx context.Context, request localmanaged.StagedAuthenticationRequest, dummy localmanaged.VerifierRecord,
	verify func(context.Context, localmanaged.VerifierRecord) (bool, error)) (localmanaged.Principal, error) {
	if localmanaged.ValidateStagedAuthenticationRequest(request) != nil || localmanaged.ValidateVerifierRecord(dummy) != nil || verify == nil {
		return localmanaged.Principal{}, webaccess.ErrUnauthenticated
	}
	var principal localmanaged.Principal
	denied := false
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if err := requireLocalOrganization(ctx, tx, request.OrganizationID); err != nil {
			if _, verifyErr := verify(ctx, dummy); verifyErr != nil {
				return verifyErr
			}
			denied = true
			return nil
		}
		sourceFailures, sourceWindow, sourceBlocked, err := lockManagedSource(ctx, tx, request.OrganizationID, request.SourceDigest, request.RequestedAt)
		if err != nil {
			return err
		}
		if sourceBlocked.Valid && request.RequestedAt.Before(sourceBlocked.Time) {
			if _, verifyErr := verify(ctx, dummy); verifyErr != nil {
				return verifyErr
			}
			denied = true
			return nil
		}
		loaded, record, accountFailures, accountWindow, accountBlocked, err := loadManagedPrincipalForAuthentication(ctx, tx, request.OrganizationID, request.Username)
		exists := err == nil
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		candidate := dummy
		if exists {
			principal, candidate = loaded, record
		}
		verified, verifyErr := verify(ctx, candidate)
		if verifyErr != nil {
			return verifyErr
		}
		if !exists || principal.State != localmanaged.AccountStaged || principal.AccountID != request.AccountID ||
			principal.CredentialVersion != request.ExpectedCredentialVersion || principal.LifecycleVersion != request.ExpectedLifecycleVersion ||
			principal.RevocationVersion != request.ExpectedRevocationVersion ||
			(accountBlocked.Valid && request.RequestedAt.Before(accountBlocked.Time)) || !verified {
			if exists {
				if err := updateManagedFailure(ctx, tx, "web_production_local_accounts", "account_id", request.OrganizationID,
					principal.AccountID, accountFailures, accountWindow, managedAccountFailureLimit, request.RequestedAt); err != nil {
					return err
				}
			}
			if err := updateManagedFailure(ctx, tx, "web_production_local_login_sources", "source_digest", request.OrganizationID,
				request.SourceDigest, sourceFailures, sourceWindow, managedSourceFailureLimit, request.RequestedAt); err != nil {
				return err
			}
			denied = true
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE web_production_local_accounts SET login_failures=0,login_window_started_at=NULL,
			blocked_until=NULL,updated_at=$3 WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, principal.AccountID, request.RequestedAt); err != nil {
			return fmt.Errorf("prove staged production local account: reset throttle: %w", err)
		}
		return insertAudit(ctx, tx, request.OrganizationID, "user", principal.ApplicationSubject,
			"production_local_identity.staged_authentication_proven", "production_local_identity", principal.AccountID,
			map[string]any{"credential_version": principal.CredentialVersion, "lifecycle_version": principal.LifecycleVersion,
				"revocation_version": principal.RevocationVersion, "session_issued": false})
	})
	if err != nil {
		return localmanaged.Principal{}, err
	}
	if denied {
		return localmanaged.Principal{}, webaccess.ErrUnauthenticated
	}
	return principal.DefensiveCopy(), nil
}

func (s *Store) ResolveManagedSession(ctx context.Context, organizationID, subject string) (webaccess.GovernedPrincipal, error) {
	var principal localmanaged.Principal
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		loaded, _, err := loadManagedPrincipalBySubject(ctx, tx, organizationID, subject)
		principal = loaded
		if err != nil {
			return err
		}
		return applyActiveManagedGroupAuthority(ctx, tx, &principal)
	})
	if err != nil || principal.State != localmanaged.AccountActive {
		return webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return webaccess.GovernedPrincipal{OrganizationID: organizationID, Subject: principal.ApplicationSubject,
		Roles: append([]webaccess.Role(nil), principal.Roles...), RevocationVersion: principal.RevocationVersion}, nil
}

func (s *Store) ResolveManagedRecoveryActor(ctx context.Context, organizationID, subject string) (localmanaged.Principal, error) {
	if validateOrganizationID(organizationID) != nil || subject == "" {
		return localmanaged.Principal{}, webaccess.ErrInvalidContract
	}
	var principal localmanaged.Principal
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		loaded, _, err := loadManagedPrincipalBySubject(ctx, tx, organizationID, subject)
		principal = loaded
		if err != nil {
			return err
		}
		return applyActiveManagedGroupAuthority(ctx, tx, &principal)
	})
	if err != nil || localmanaged.ValidatePrincipal(principal) != nil {
		return localmanaged.Principal{}, webaccess.ErrUnauthenticated
	}
	return principal.DefensiveCopy(), nil
}

func (s *Store) ValidateManagedSession(ctx context.Context, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) error {
	accountID := strings.TrimPrefix(reference.Value, "production-local-account:")
	if accountID == reference.Value || localmanaged.ValidateAccountID(accountID) != nil || authority.OrganizationID == "" {
		return webaccess.ErrUnauthenticated
	}
	return s.withTenantTx(ctx, authority.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var state string
		var version uint64
		if err := tx.QueryRowContext(ctx, `SELECT state,credential_version FROM web_production_local_accounts WHERE organization_id=$1 AND account_id=$2`, authority.OrganizationID, accountID).Scan(&state, &version); err != nil {
			return webaccess.ErrUnauthenticated
		}
		if state != string(localmanaged.AccountActive) || version != reference.Version {
			return webaccess.ErrUnauthenticated
		}
		return nil
	})
}

func loadManagedPrincipalByAccount(ctx context.Context, tx *sql.Tx, organizationID, accountID string, lock bool) (localmanaged.Principal, localmanaged.VerifierRecord, error) {
	query := `SELECT a.account_id,a.username,a.state,a.credential_version,a.lifecycle_version,p.application_subject,p.roles_json,p.revocation_version,
		a.schema_version,a.verifier_profile,a.password_policy_version,a.blocklist_profile_version,a.blocklist_version,a.blocklist_content_digest,
		a.verifier_salt,a.verifier_digest,a.verifier_memory_kib,a.verifier_iterations,a.verifier_parallelism,a.verifier_key_bytes
		FROM web_production_local_accounts a JOIN web_production_local_principals p ON p.organization_id=a.organization_id AND p.account_id=a.account_id
		WHERE a.organization_id=$1 AND a.account_id=$2`
	if lock {
		query += ` FOR UPDATE OF a`
	}
	return scanManagedPrincipal(tx.QueryRowContext(ctx, query, organizationID, accountID), organizationID, accountID)
}

func loadManagedPrincipalBySubject(ctx context.Context, tx *sql.Tx, organizationID, subject string) (localmanaged.Principal, localmanaged.VerifierRecord, error) {
	query := `SELECT a.account_id,a.username,a.state,a.credential_version,a.lifecycle_version,p.application_subject,p.roles_json,p.revocation_version,
		a.schema_version,a.verifier_profile,a.password_policy_version,a.blocklist_profile_version,a.blocklist_version,a.blocklist_content_digest,
		a.verifier_salt,a.verifier_digest,a.verifier_memory_kib,a.verifier_iterations,a.verifier_parallelism,a.verifier_key_bytes
		FROM web_production_local_accounts a JOIN web_production_local_principals p ON p.organization_id=a.organization_id AND p.account_id=a.account_id
		WHERE a.organization_id=$1 AND p.application_subject=$2`
	return scanManagedPrincipal(tx.QueryRowContext(ctx, query, organizationID, subject), organizationID, "")
}

func loadManagedPrincipalForAuthentication(ctx context.Context, tx *sql.Tx, organizationID, username string) (localmanaged.Principal, localmanaged.VerifierRecord, int, sql.NullTime, sql.NullTime, error) {
	var accountID string
	if err := tx.QueryRowContext(ctx, `SELECT account_id FROM web_production_local_accounts WHERE organization_id=$1 AND username=$2 FOR UPDATE`, organizationID, username).Scan(&accountID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return localmanaged.Principal{}, localmanaged.VerifierRecord{}, 0, sql.NullTime{}, sql.NullTime{}, ErrNotFound
		}
		return localmanaged.Principal{}, localmanaged.VerifierRecord{}, 0, sql.NullTime{}, sql.NullTime{}, err
	}
	principal, record, err := loadManagedPrincipalByAccount(ctx, tx, organizationID, accountID, false)
	if err != nil {
		return localmanaged.Principal{}, localmanaged.VerifierRecord{}, 0, sql.NullTime{}, sql.NullTime{}, err
	}
	var failures int
	var window, blocked sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT login_failures,login_window_started_at,blocked_until FROM web_production_local_accounts WHERE organization_id=$1 AND account_id=$2`, organizationID, accountID).Scan(&failures, &window, &blocked); err != nil {
		return localmanaged.Principal{}, localmanaged.VerifierRecord{}, 0, sql.NullTime{}, sql.NullTime{}, err
	}
	return principal, record, failures, window, blocked, nil
}

func scanManagedPrincipal(row rowScanner, organizationID, expectedAccountID string) (localmanaged.Principal, localmanaged.VerifierRecord, error) {
	var principal localmanaged.Principal
	var record localmanaged.VerifierRecord
	var roles []byte
	var state string
	if err := row.Scan(&principal.AccountID, &principal.Username, &state, &principal.CredentialVersion, &principal.LifecycleVersion, &principal.ApplicationSubject, &roles, &principal.RevocationVersion,
		&record.SchemaVersion, &record.ProfileVersion, &record.PasswordPolicyVersion, &record.BlocklistProfileVersion, &record.BlocklistVersion, &record.BlocklistContentDigest,
		&record.Salt, &record.Digest, &record.MemoryKiB, &record.Iterations, &record.Parallelism, &record.KeyBytes); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return principal, record, ErrNotFound
		}
		return principal, record, err
	}
	principal.OrganizationID, principal.State = organizationID, localmanaged.AccountState(state)
	if expectedAccountID != "" && principal.AccountID != expectedAccountID {
		return principal, record, ErrConflict
	}
	if json.Unmarshal(roles, &principal.Roles) != nil || localmanaged.ValidatePrincipal(principal) != nil || localmanaged.ValidateVerifierRecord(record) != nil {
		return principal, record, ErrConflict
	}
	return principal, record, nil
}

func lockManagedSource(ctx context.Context, tx *sql.Tx, organizationID, digest string, now time.Time) (int, sql.NullTime, sql.NullTime, error) {
	_, err := tx.ExecContext(ctx, `INSERT INTO web_production_local_login_sources(organization_id,source_digest,failures,window_started_at,updated_at)
		VALUES($1,$2,0,$3,$3) ON CONFLICT DO NOTHING`, organizationID, digest, now)
	if err != nil {
		return 0, sql.NullTime{}, sql.NullTime{}, err
	}
	var failures int
	var window time.Time
	var blocked sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT failures,window_started_at,blocked_until FROM web_production_local_login_sources WHERE organization_id=$1 AND source_digest=$2 FOR UPDATE`, organizationID, digest).Scan(&failures, &window, &blocked); err != nil {
		return 0, sql.NullTime{}, sql.NullTime{}, err
	}
	return failures, sql.NullTime{Time: window, Valid: true}, blocked, nil
}

func updateManagedFailure(ctx context.Context, tx *sql.Tx, table, keyColumn, organizationID, key string, failures int, window sql.NullTime, limit int, now time.Time) error {
	if table != "web_production_local_accounts" && table != "web_production_local_login_sources" {
		return ErrConflict
	}
	if keyColumn != "account_id" && keyColumn != "source_digest" {
		return ErrConflict
	}
	if !window.Valid || now.Sub(window.Time) >= managedFailureWindow {
		failures, window = 0, sql.NullTime{Time: now, Valid: true}
	}
	failures++
	var blocked any
	if failures >= limit {
		failures, blocked = limit, now.Add(managedBlockedDuration)
	}
	query := fmt.Sprintf(`UPDATE %s SET %s=$3,window_started_at=$4,blocked_until=$5,updated_at=$6 WHERE organization_id=$1 AND %s=$2`, table,
		map[string]string{"web_production_local_accounts": "login_failures", "web_production_local_login_sources": "failures"}[table], keyColumn)
	if table == "web_production_local_accounts" {
		query = fmt.Sprintf(`UPDATE %s SET login_failures=$3,login_window_started_at=$4,blocked_until=$5,updated_at=$6 WHERE organization_id=$1 AND %s=$2`, table, keyColumn)
	}
	_, err := tx.ExecContext(ctx, query, organizationID, key, failures, window.Time, blocked, now)
	return err
}

func managedVerifierEqual(left, right localmanaged.VerifierRecord) bool {
	return left.SchemaVersion == right.SchemaVersion && left.ProfileVersion == right.ProfileVersion && left.PasswordPolicyVersion == right.PasswordPolicyVersion &&
		left.BlocklistProfileVersion == right.BlocklistProfileVersion && left.BlocklistVersion == right.BlocklistVersion && left.BlocklistContentDigest == right.BlocklistContentDigest &&
		string(left.Salt) == string(right.Salt) && string(left.Digest) == string(right.Digest) && left.MemoryKiB == right.MemoryKiB &&
		left.Iterations == right.Iterations && left.Parallelism == right.Parallelism && left.KeyBytes == right.KeyBytes
}

func (s *Store) ApplyManagedLifecycle(ctx context.Context, request localmanaged.LifecycleRequest) (localmanaged.LifecycleResult, error) {
	if localmanaged.ValidateLifecycleRequest(request) != nil {
		return localmanaged.LifecycleResult{}, localmanaged.ErrInvalidContract
	}
	requestJSON, err := json.Marshal(request)
	if err != nil || len(requestJSON) > 16<<10 {
		return localmanaged.LifecycleResult{}, localmanaged.ErrInvalidContract
	}
	var result localmanaged.LifecycleResult
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,35035))`,
			request.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		var storedRequest, storedOutcome []byte
		err := tx.QueryRowContext(ctx, `SELECT request_json,outcome_json FROM web_production_local_lifecycle_receipts
			WHERE organization_id=$1 AND request_id=$2`, request.OrganizationID, request.RequestID).Scan(&storedRequest, &storedOutcome)
		if err == nil {
			if !jsonEquivalent(storedRequest, requestJSON) || json.Unmarshal(storedOutcome, &result.Principal) != nil ||
				localmanaged.ValidatePrincipal(result.Principal) != nil {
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
		activeAdministrators, err := lockActiveManagedAdministrators(ctx, tx, request.OrganizationID)
		if err != nil {
			return err
		}
		actor, _, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.ActorAccountID, true)
		if err == nil {
			err = applyActiveManagedGroupAuthority(ctx, tx, &actor)
		}
		if err != nil || actor.State != localmanaged.AccountActive || actor.ApplicationSubject != request.ActorSubject ||
			actor.CredentialVersion != request.ExpectedActorCredentialVersion || actor.LifecycleVersion != request.ExpectedActorLifecycleVersion ||
			actor.RevocationVersion != request.ExpectedActorRevocationVersion || len(actor.Roles) != 1 ||
			actor.Roles[0] != webaccess.RoleOrganizationAdministrator {
			return webaccess.ErrConflict
		}
		target, _, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.TargetAccountID, true)
		if err == nil {
			err = applyActiveManagedGroupAuthority(ctx, tx, &target)
		}
		if err != nil || target.ApplicationSubject == actor.ApplicationSubject ||
			target.LifecycleVersion != request.ExpectedTargetLifecycleVersion {
			return webaccess.ErrConflict
		}
		if target.State != localmanaged.AccountActive && (request.Action != localmanaged.LifecycleRemove || target.State != localmanaged.AccountDisabled) {
			return webaccess.ErrConflict
		}
		if hasManagedRole(target.Roles, webaccess.RoleOrganizationAdministrator) && target.State == localmanaged.AccountActive && len(activeAdministrators) <= 1 {
			return fmt.Errorf("production local lifecycle: final active administrator: %w", webaccess.ErrConflict)
		}
		nextState, auditAction := localmanaged.AccountDisabled, "production_local_identity.disabled"
		query := `UPDATE web_production_local_accounts SET state=$3,credential_version=credential_version+1,
			lifecycle_version=lifecycle_version+1,login_failures=0,login_window_started_at=NULL,blocked_until=NULL,updated_at=$4`
		if request.Action == localmanaged.LifecycleRemove {
			nextState, auditAction = localmanaged.AccountRemoved, "production_local_identity.removed"
			query += `,verifier_profile=NULL,password_policy_version=NULL,blocklist_profile_version=NULL,blocklist_version=NULL,
				blocklist_content_digest=NULL,verifier_salt=NULL,verifier_digest=NULL,verifier_memory_kib=NULL,
				verifier_iterations=NULL,verifier_parallelism=NULL,verifier_key_bytes=NULL,removed_at=$4`
		}
		query += ` WHERE organization_id=$1 AND account_id=$2 AND lifecycle_version=$5`
		updated, err := tx.ExecContext(ctx, query, request.OrganizationID, request.TargetAccountID, nextState,
			request.RequestedAt, request.ExpectedTargetLifecycleVersion)
		if err != nil {
			return err
		}
		if err := requireOneRow(updated, "production local lifecycle"); err != nil {
			return err
		}
		principalUpdate, err := tx.ExecContext(ctx, `UPDATE web_production_local_principals SET revocation_version=revocation_version+1
			WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, request.TargetAccountID)
		if err != nil {
			return err
		}
		if err := requireOneRow(principalUpdate, "production local lifecycle principal revocation"); err != nil {
			return err
		}
		target.State, target.CredentialVersion, target.LifecycleVersion, target.RevocationVersion =
			nextState, target.CredentialVersion+1, target.LifecycleVersion+1, target.RevocationVersion+1
		result.Principal = target.DefensiveCopy()
		outcomeJSON, err := json.Marshal(result.Principal)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_production_local_lifecycle_receipts(
			organization_id,request_id,schema_version,action,actor_account_id,actor_subject,target_account_id,
			request_json,outcome_json,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, request.OrganizationID,
			request.RequestID, request.SchemaVersion, request.Action, request.ActorAccountID, request.ActorSubject,
			request.TargetAccountID, requestJSON, outcomeJSON, request.RequestedAt); err != nil {
			if hasSQLState(err, "23505") {
				return retryableManagedLifecycleConflict{cause: err}
			}
			return err
		}
		return insertAudit(ctx, tx, request.OrganizationID, "user", request.ActorSubject, auditAction,
			"production_local_identity", request.TargetAccountID, map[string]any{"state": nextState,
				"credential_version": target.CredentialVersion, "lifecycle_version": target.LifecycleVersion,
				"revocation_version": target.RevocationVersion})
	})
	if err != nil {
		return localmanaged.LifecycleResult{}, err
	}
	return result, nil
}

func lockActiveManagedAdministrators(ctx context.Context, tx *sql.Tx, organizationID string) ([]string, error) {
	var productionActive bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM web_staged_identity_configurations
		WHERE organization_id=$1 AND state='PRODUCTION_ACTIVE')`, organizationID).Scan(&productionActive); err != nil {
		return nil, err
	}
	if productionActive {
		rows, err := tx.QueryContext(ctx, `SELECT a.account_id FROM web_administrator_groups g
			JOIN web_administrator_group_memberships m ON m.organization_id=g.organization_id AND m.group_id=g.group_id
			JOIN web_production_local_accounts a ON a.organization_id=m.organization_id AND a.account_id=m.account_id
			WHERE g.organization_id=$1 AND g.state='ACTIVE' AND m.state='ACTIVE' AND a.state='ACTIVE'
			ORDER BY a.account_id FOR UPDATE OF a,m`, organizationID)
		if err != nil {
			return nil, err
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
		return accounts, rows.Err()
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.account_id FROM web_production_local_accounts a
		JOIN web_production_local_principals p ON p.organization_id=a.organization_id AND p.account_id=a.account_id
		WHERE a.organization_id=$1 AND a.state='ACTIVE' AND p.roles_json @> '["organization-admin"]'::jsonb
		ORDER BY a.account_id FOR UPDATE OF a,p`, organizationID)
	if err != nil {
		return nil, err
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
	return accounts, rows.Err()
}

func applyActiveManagedGroupAuthority(ctx context.Context, tx *sql.Tx, principal *localmanaged.Principal) error {
	if principal == nil {
		return webaccess.ErrUnauthenticated
	}
	var productionActive bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM web_staged_identity_configurations
		WHERE organization_id=$1 AND state='PRODUCTION_ACTIVE')`, principal.OrganizationID).Scan(&productionActive); err != nil {
		return err
	}
	if !productionActive {
		return nil
	}
	var authorized bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM web_administrator_groups g
		JOIN web_administrator_group_memberships m ON m.organization_id=g.organization_id AND m.group_id=g.group_id
		WHERE g.organization_id=$1 AND g.state='ACTIVE' AND m.state='ACTIVE' AND m.account_id=$2
		  AND m.application_subject=$3
	)`, principal.OrganizationID, principal.AccountID, principal.ApplicationSubject).Scan(&authorized); err != nil {
		return err
	}
	if !authorized {
		if hasManagedRole(principal.Roles, webaccess.RoleOrganizationAdministrator) ||
			hasManagedRole(principal.Roles, webaccess.RolePlatformOperator) {
			return webaccess.ErrUnauthenticated
		}
		var ordinaryUser bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
			SELECT 1 FROM web_production_local_user_activation_receipts
			WHERE organization_id=$1 AND account_id=$2
		)`, principal.OrganizationID, principal.AccountID).Scan(&ordinaryUser); err != nil {
			return err
		}
		if !ordinaryUser {
			return webaccess.ErrUnauthenticated
		}
		return nil
	}
	principal.Roles = []webaccess.Role{webaccess.RoleOrganizationAdministrator}
	return nil
}

func hasManagedRole(roles []webaccess.Role, want webaccess.Role) bool {
	for _, role := range roles {
		if role == want {
			return true
		}
	}
	return false
}

func (s *Store) ChangeManagedPassword(ctx context.Context, request localmanaged.PasswordChangeRequest,
	dummy, next localmanaged.VerifierRecord, verifyCurrent, verifyNew func(context.Context, localmanaged.VerifierRecord) (bool, error)) (localmanaged.LifecycleResult, error) {
	if localmanaged.ValidatePasswordChangeRequest(request) != nil || localmanaged.ValidateVerifierRecord(dummy) != nil ||
		localmanaged.ValidateVerifierRecord(next) != nil || verifyCurrent == nil || verifyNew == nil {
		return localmanaged.LifecycleResult{}, localmanaged.ErrInvalidContract
	}
	requestJSON, err := json.Marshal(request)
	if err != nil || len(requestJSON) > 16<<10 {
		return localmanaged.LifecycleResult{}, localmanaged.ErrInvalidContract
	}
	var result localmanaged.LifecycleResult
	var denied bool
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,36036))`, request.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		var storedRequest, storedOutcome []byte
		err := tx.QueryRowContext(ctx, `SELECT request_json,outcome_json FROM web_production_local_credential_receipts
			WHERE organization_id=$1 AND request_id=$2`, request.OrganizationID, request.RequestID).Scan(&storedRequest, &storedOutcome)
		if err == nil {
			if !jsonEquivalent(storedRequest, requestJSON) || json.Unmarshal(storedOutcome, &result.Principal) != nil ||
				localmanaged.ValidatePrincipal(result.Principal) != nil {
				return webaccess.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var priorRequestID string
		err = tx.QueryRowContext(ctx, `SELECT request_id FROM web_production_local_credential_receipts
			WHERE organization_id=$1 AND intent_digest=$2`, request.OrganizationID, request.IntentDigest.Value).Scan(&priorRequestID)
		if err == nil || !errors.Is(err, sql.ErrNoRows) {
			return webaccess.ErrConflict
		}
		if err := requireLocalOrganization(ctx, tx, request.OrganizationID); err != nil {
			return err
		}
		sourceFailures, sourceWindow, sourceBlocked, err := lockManagedSource(ctx, tx, request.OrganizationID, request.SourceDigest, request.RequestedAt)
		if err != nil {
			return err
		}
		principal, current, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.AccountID, true)
		if err != nil {
			if _, verifyErr := verifyCurrent(ctx, dummy); verifyErr != nil {
				return verifyErr
			}
			denied = true
			return nil
		}
		var failures int
		var window, blocked sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT login_failures,login_window_started_at,blocked_until
			FROM web_production_local_accounts WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, request.AccountID).
			Scan(&failures, &window, &blocked); err != nil {
			return err
		}
		if principal.State != localmanaged.AccountActive || principal.Username != request.Username ||
			principal.ApplicationSubject != request.ApplicationSubject || principal.CredentialVersion != request.ExpectedCredentialVersion ||
			principal.LifecycleVersion != request.ExpectedLifecycleVersion || principal.RevocationVersion != request.ExpectedRevocationVersion ||
			(sourceBlocked.Valid && request.RequestedAt.Before(sourceBlocked.Time)) || (blocked.Valid && request.RequestedAt.Before(blocked.Time)) {
			if _, verifyErr := verifyCurrent(ctx, dummy); verifyErr != nil {
				return verifyErr
			}
			denied = true
			return nil
		}
		verified, verifyErr := verifyCurrent(ctx, current)
		if verifyErr != nil {
			return verifyErr
		}
		if !verified {
			if err := updateManagedFailure(ctx, tx, "web_production_local_accounts", "account_id", request.OrganizationID,
				request.AccountID, failures, window, managedAccountFailureLimit, request.RequestedAt); err != nil {
				return err
			}
			if err := updateManagedFailure(ctx, tx, "web_production_local_login_sources", "source_digest", request.OrganizationID,
				request.SourceDigest, sourceFailures, sourceWindow, managedSourceFailureLimit, request.RequestedAt); err != nil {
				return err
			}
			denied = true
			return nil
		}
		reused, verifyErr := verifyNew(ctx, current)
		if verifyErr != nil {
			return verifyErr
		}
		if reused {
			return localmanaged.ErrPasswordReused
		}
		updated, err := tx.ExecContext(ctx, `UPDATE web_production_local_accounts SET verifier_profile=$3,password_policy_version=$4,
			blocklist_profile_version=$5,blocklist_version=$6,blocklist_content_digest=$7,verifier_salt=$8,verifier_digest=$9,
			verifier_memory_kib=$10,verifier_iterations=$11,verifier_parallelism=$12,verifier_key_bytes=$13,
			credential_version=credential_version+1,lifecycle_version=lifecycle_version+1,login_failures=0,
			login_window_started_at=NULL,blocked_until=NULL,updated_at=$14 WHERE organization_id=$1 AND account_id=$2 AND
			credential_version=$15 AND lifecycle_version=$16`, request.OrganizationID, request.AccountID, next.ProfileVersion,
			next.PasswordPolicyVersion, next.BlocklistProfileVersion, next.BlocklistVersion, next.BlocklistContentDigest,
			next.Salt, next.Digest, next.MemoryKiB, next.Iterations, next.Parallelism, next.KeyBytes, request.RequestedAt,
			request.ExpectedCredentialVersion, request.ExpectedLifecycleVersion)
		if err != nil {
			return err
		}
		if err := requireOneRow(updated, "production local password change"); err != nil {
			return err
		}
		principalUpdate, err := tx.ExecContext(ctx, `UPDATE web_production_local_principals SET revocation_version=revocation_version+1
			WHERE organization_id=$1 AND account_id=$2 AND revocation_version=$3`, request.OrganizationID, request.AccountID,
			request.ExpectedRevocationVersion)
		if err != nil {
			return err
		}
		if err := requireOneRow(principalUpdate, "production local password principal revocation"); err != nil {
			return err
		}
		principal.CredentialVersion++
		principal.LifecycleVersion++
		principal.RevocationVersion++
		result.Principal = principal.DefensiveCopy()
		outcomeJSON, _ := json.Marshal(result.Principal)
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_production_local_credential_receipts(
			organization_id,request_id,schema_version,action,account_id,application_subject,intent_profile,intent_purpose,
			intent_digest,request_json,outcome_json,created_at) VALUES($1,$2,$3,'PASSWORD_CHANGE',$4,$5,$6,$7,$8,$9,$10,$11)`,
			request.OrganizationID, request.RequestID, request.SchemaVersion, request.AccountID, request.ApplicationSubject,
			request.IntentDigest.ProfileVersion, request.IntentDigest.Purpose, request.IntentDigest.Value, requestJSON, outcomeJSON,
			request.RequestedAt); err != nil {
			if hasSQLState(err, "23505") {
				return webaccess.ErrConflict
			}
			return err
		}
		return insertAudit(ctx, tx, request.OrganizationID, "user", request.ApplicationSubject,
			"production_local_identity.password_changed", "production_local_identity", request.AccountID,
			map[string]any{"credential_version": principal.CredentialVersion, "lifecycle_version": principal.LifecycleVersion,
				"revocation_version": principal.RevocationVersion, "verifier_profile": next.ProfileVersion,
				"password_policy_version": next.PasswordPolicyVersion, "blocklist_version": next.BlocklistVersion})
	})
	if err != nil {
		return localmanaged.LifecycleResult{}, err
	}
	if denied {
		return localmanaged.LifecycleResult{}, webaccess.ErrUnauthenticated
	}
	return result, nil
}

func (s *Store) LookupManagedPasswordChange(ctx context.Context, request localmanaged.PasswordChangeRequest) (localmanaged.LifecycleResult, bool, error) {
	if localmanaged.ValidatePasswordChangeRequest(request) != nil {
		return localmanaged.LifecycleResult{}, false, localmanaged.ErrInvalidContract
	}
	requestJSON, err := json.Marshal(request)
	if err != nil || len(requestJSON) > 16<<10 {
		return localmanaged.LifecycleResult{}, false, localmanaged.ErrInvalidContract
	}
	var result localmanaged.LifecycleResult
	found := false
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var storedRequest, storedOutcome []byte
		err := tx.QueryRowContext(ctx, `SELECT request_json,outcome_json FROM web_production_local_credential_receipts
			WHERE organization_id=$1 AND request_id=$2`, request.OrganizationID, request.RequestID).Scan(&storedRequest, &storedOutcome)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !jsonEquivalent(storedRequest, requestJSON) || json.Unmarshal(storedOutcome, &result.Principal) != nil ||
			localmanaged.ValidatePrincipal(result.Principal) != nil {
			return webaccess.ErrConflict
		}
		result.Replayed, found = true, true
		return nil
	})
	return result, found, err
}

func (s *Store) BeginManagedRecovery(ctx context.Context, request localmanaged.RecoveryProvisionRequest) (localmanaged.LifecycleResult, error) {
	if localmanaged.ValidateRecoveryProvisionRequest(request) != nil {
		return localmanaged.LifecycleResult{}, localmanaged.ErrInvalidContract
	}
	requestJSON, _ := json.Marshal(request)
	var result localmanaged.LifecycleResult
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,37037))`, request.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		if replay, found, err := loadManagedRecoveryReceipt(ctx, tx, request.OrganizationID, request.RequestID, requestJSON); err != nil {
			return err
		} else if found {
			result, result.Replayed = replay, true
			return nil
		}
		activeAdministrators, err := lockActiveManagedAdministrators(ctx, tx, request.OrganizationID)
		if err != nil {
			return err
		}
		actor, _, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.ActorAccountID, true)
		if err == nil {
			err = applyActiveManagedGroupAuthority(ctx, tx, &actor)
		}
		if err != nil || actor.State != localmanaged.AccountActive || actor.ApplicationSubject != request.ActorSubject ||
			actor.CredentialVersion != request.ExpectedActorCredentialVersion || actor.LifecycleVersion != request.ExpectedActorLifecycleVersion ||
			actor.RevocationVersion != request.ExpectedActorRevocationVersion || len(actor.Roles) != 1 ||
			actor.Roles[0] != webaccess.RoleOrganizationAdministrator {
			return webaccess.ErrConflict
		}
		target, _, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.TargetAccountID, true)
		if err == nil {
			err = applyActiveManagedGroupAuthority(ctx, tx, &target)
		}
		if err != nil || target.LifecycleVersion != request.ExpectedTargetLifecycleVersion ||
			(target.State != localmanaged.AccountActive && target.State != localmanaged.AccountDisabled) {
			return webaccess.ErrConflict
		}
		if target.State == localmanaged.AccountActive && hasManagedRole(target.Roles, webaccess.RoleOrganizationAdministrator) && len(activeAdministrators) <= 1 {
			return fmt.Errorf("production local recovery: final active administrator: %w", webaccess.ErrConflict)
		}
		updated, err := tx.ExecContext(ctx, `UPDATE web_production_local_accounts SET state=$3,recovery_profile=$4,
			recovery_purpose=$5,recovery_digest=$6,recovery_expires_at=$7,recovery_failures=0,recovery_return_state=$8,
			credential_version=credential_version+1,lifecycle_version=lifecycle_version+1,login_failures=0,
			login_window_started_at=NULL,blocked_until=NULL,updated_at=$9 WHERE organization_id=$1 AND account_id=$2 AND lifecycle_version=$10`,
			request.OrganizationID, request.TargetAccountID, localmanaged.AccountRecoveryPending, request.RecoveryDigest.ProfileVersion,
			request.RecoveryDigest.Purpose, request.RecoveryDigest.Value, request.RecoveryExpiresAt, target.State,
			request.RequestedAt, request.ExpectedTargetLifecycleVersion)
		if err != nil {
			return err
		}
		if err := requireOneRow(updated, "production local recovery begin"); err != nil {
			return err
		}
		principalUpdate, err := tx.ExecContext(ctx, `UPDATE web_production_local_principals SET revocation_version=revocation_version+1
			WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, request.TargetAccountID)
		if err != nil {
			return err
		}
		if err := requireOneRow(principalUpdate, "production local recovery begin revocation"); err != nil {
			return err
		}
		target.State, target.CredentialVersion, target.LifecycleVersion, target.RevocationVersion =
			localmanaged.AccountRecoveryPending, target.CredentialVersion+1, target.LifecycleVersion+1, target.RevocationVersion+1
		result.Principal = target.DefensiveCopy()
		if err := insertManagedRecoveryReceipt(ctx, tx, request.OrganizationID, request.RequestID, "RECOVERY_BEGIN",
			request.ActorAccountID, request.ActorSubject, request.TargetAccountID, requestJSON, result.Principal, request.RequestedAt); err != nil {
			return err
		}
		return insertAudit(ctx, tx, request.OrganizationID, "user", request.ActorSubject, "production_local_identity.recovery_begun",
			"production_local_identity", request.TargetAccountID, map[string]any{"state": target.State,
				"credential_version": target.CredentialVersion, "lifecycle_version": target.LifecycleVersion,
				"revocation_version": target.RevocationVersion, "recovery_expires_at": request.RecoveryExpiresAt})
	})
	return result, err
}

func (s *Store) LookupManagedRecoveryCompletion(ctx context.Context, request localmanaged.RecoveryCompletionRequest) (localmanaged.LifecycleResult, bool, error) {
	if localmanaged.ValidateRecoveryCompletionRequest(request) != nil {
		return localmanaged.LifecycleResult{}, false, localmanaged.ErrInvalidContract
	}
	requestJSON, _ := json.Marshal(request)
	var result localmanaged.LifecycleResult
	found := false
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		replay, present, err := loadManagedRecoveryReceipt(ctx, tx, request.OrganizationID, request.RequestID, requestJSON)
		if err == nil && present {
			result, result.Replayed, found = replay, true, true
		}
		return err
	})
	return result, found, err
}

func (s *Store) CompleteManagedRecovery(ctx context.Context, request localmanaged.RecoveryCompletionRequest, next localmanaged.VerifierRecord,
	verifyNew func(context.Context, localmanaged.VerifierRecord) (bool, error)) (localmanaged.LifecycleResult, error) {
	if localmanaged.ValidateRecoveryCompletionRequest(request) != nil || localmanaged.ValidateVerifierRecord(next) != nil || verifyNew == nil {
		return localmanaged.LifecycleResult{}, webaccess.ErrUnauthenticated
	}
	requestJSON, _ := json.Marshal(request)
	var result localmanaged.LifecycleResult
	var denied bool
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,37038))`, request.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		if replay, found, err := loadManagedRecoveryReceipt(ctx, tx, request.OrganizationID, request.RequestID, requestJSON); err != nil {
			return err
		} else if found {
			result, result.Replayed = replay, true
			return nil
		}
		principal, current, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.AccountID, true)
		if err != nil {
			denied = true
			return nil
		}
		var profile, purpose, storedDigest, returnState string
		var expires time.Time
		var failures int
		if err := tx.QueryRowContext(ctx, `SELECT recovery_profile,recovery_purpose,recovery_digest,recovery_expires_at,
			recovery_failures,recovery_return_state FROM web_production_local_accounts WHERE organization_id=$1 AND account_id=$2`,
			request.OrganizationID, request.AccountID).Scan(&profile, &purpose, &storedDigest, &expires, &failures, &returnState); err != nil {
			denied = true
			return nil
		}
		matched := webaccess.MatchCorrelation(request.Recovery, webaccess.CorrelationDigest{ProfileVersion: profile,
			Purpose: webaccess.CorrelationPurpose(purpose), Value: storedDigest})
		if principal.State != localmanaged.AccountRecoveryPending || principal.Username != request.Username ||
			principal.CredentialVersion != request.ExpectedCredentialVersion || principal.LifecycleVersion != request.ExpectedLifecycleVersion ||
			principal.RevocationVersion != request.ExpectedRevocationVersion || failures >= 10 || !request.RequestedAt.Before(expires) || !matched {
			if principal.State == localmanaged.AccountRecoveryPending && failures < 10 {
				if _, updateErr := tx.ExecContext(ctx, `UPDATE web_production_local_accounts SET recovery_failures=recovery_failures+1,updated_at=$3
					WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, request.AccountID, request.RequestedAt); updateErr != nil {
					return updateErr
				}
			}
			denied = true
			return nil
		}
		reused, err := verifyNew(ctx, current)
		if err != nil {
			return err
		}
		if reused {
			return localmanaged.ErrPasswordReused
		}
		nextState := localmanaged.AccountState(returnState)
		if nextState != localmanaged.AccountActive && nextState != localmanaged.AccountDisabled {
			return webaccess.ErrConflict
		}
		updated, err := tx.ExecContext(ctx, `UPDATE web_production_local_accounts SET state=$3,verifier_profile=$4,
			password_policy_version=$5,blocklist_profile_version=$6,blocklist_version=$7,blocklist_content_digest=$8,
			verifier_salt=$9,verifier_digest=$10,verifier_memory_kib=$11,verifier_iterations=$12,verifier_parallelism=$13,
			verifier_key_bytes=$14,recovery_profile=NULL,recovery_purpose=NULL,recovery_digest=NULL,recovery_expires_at=NULL,
			recovery_failures=0,recovery_return_state=NULL,credential_version=credential_version+1,lifecycle_version=lifecycle_version+1,
			updated_at=$15 WHERE organization_id=$1 AND account_id=$2 AND lifecycle_version=$16`, request.OrganizationID,
			request.AccountID, nextState, next.ProfileVersion, next.PasswordPolicyVersion, next.BlocklistProfileVersion,
			next.BlocklistVersion, next.BlocklistContentDigest, next.Salt, next.Digest, next.MemoryKiB, next.Iterations,
			next.Parallelism, next.KeyBytes, request.RequestedAt, request.ExpectedLifecycleVersion)
		if err != nil {
			return err
		}
		if err := requireOneRow(updated, "production local recovery complete"); err != nil {
			return err
		}
		principalUpdate, err := tx.ExecContext(ctx, `UPDATE web_production_local_principals SET revocation_version=revocation_version+1
			WHERE organization_id=$1 AND account_id=$2 AND revocation_version=$3`, request.OrganizationID, request.AccountID,
			request.ExpectedRevocationVersion)
		if err != nil {
			return err
		}
		if err := requireOneRow(principalUpdate, "production local recovery complete revocation"); err != nil {
			return err
		}
		principal.State, principal.CredentialVersion, principal.LifecycleVersion, principal.RevocationVersion =
			nextState, principal.CredentialVersion+1, principal.LifecycleVersion+1, principal.RevocationVersion+1
		result.Principal = principal.DefensiveCopy()
		if err := insertManagedRecoveryReceipt(ctx, tx, request.OrganizationID, request.RequestID, "RECOVERY_COMPLETE",
			"", "", request.AccountID, requestJSON, result.Principal, request.RequestedAt); err != nil {
			return err
		}
		return insertAudit(ctx, tx, request.OrganizationID, "system", "production-local-recovery",
			"production_local_identity.recovery_completed", "production_local_identity", request.AccountID,
			map[string]any{"state": nextState, "credential_version": principal.CredentialVersion,
				"lifecycle_version": principal.LifecycleVersion, "revocation_version": principal.RevocationVersion,
				"verifier_profile": next.ProfileVersion, "blocklist_version": next.BlocklistVersion})
	})
	if err != nil {
		return localmanaged.LifecycleResult{}, err
	}
	if denied {
		return localmanaged.LifecycleResult{}, webaccess.ErrUnauthenticated
	}
	return result, nil
}

func loadManagedRecoveryReceipt(ctx context.Context, tx *sql.Tx, organizationID, requestID string, requestJSON []byte) (localmanaged.LifecycleResult, bool, error) {
	var storedRequest, storedOutcome []byte
	err := tx.QueryRowContext(ctx, `SELECT request_json,outcome_json FROM web_production_local_recovery_receipts
		WHERE organization_id=$1 AND request_id=$2`, organizationID, requestID).Scan(&storedRequest, &storedOutcome)
	if errors.Is(err, sql.ErrNoRows) {
		return localmanaged.LifecycleResult{}, false, nil
	}
	var result localmanaged.LifecycleResult
	if err != nil || !jsonEquivalent(storedRequest, requestJSON) || json.Unmarshal(storedOutcome, &result.Principal) != nil ||
		localmanaged.ValidatePrincipal(result.Principal) != nil {
		return localmanaged.LifecycleResult{}, false, webaccess.ErrConflict
	}
	return result, true, nil
}

func insertManagedRecoveryReceipt(ctx context.Context, tx *sql.Tx, organizationID, requestID, action,
	actorAccountID, actorSubject, targetAccountID string, requestJSON []byte, outcome localmanaged.Principal, createdAt time.Time) error {
	outcomeJSON, _ := json.Marshal(outcome)
	var actorAccount, actor any
	if actorAccountID != "" {
		actorAccount, actor = actorAccountID, actorSubject
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO web_production_local_recovery_receipts(
		organization_id,request_id,schema_version,action,actor_account_id,actor_subject,target_account_id,
		request_json,outcome_json,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, organizationID,
		requestID, localmanaged.SchemaVersion, action, actorAccount, actor, targetAccountID, requestJSON, outcomeJSON, createdAt)
	if hasSQLState(err, "23505") {
		return webaccess.ErrConflict
	}
	return err
}

func (s *Store) ManagedRecoveryStatus(ctx context.Context, request localmanaged.RecoveryStatusRequest) (localmanaged.RecoveryActivationStatus, error) {
	if validateOrganizationID(request.OrganizationID) != nil || localmanaged.ValidateAccountID(request.AccountID) != nil || localmanaged.ValidateAccountID(request.RequestID) != nil || localmanaged.ValidateSourceDigest(request.CapabilityDigest) != nil {
		return localmanaged.RecoveryConflict, localmanaged.ErrInvalidContract
	}
	status := localmanaged.RecoveryNotActive
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var target, state, digest string
		err := tx.QueryRowContext(ctx, `SELECT r.target_account_id,a.state,coalesce(a.recovery_digest,'') FROM web_production_local_recovery_receipts r
			JOIN web_production_local_accounts a ON a.organization_id=r.organization_id AND a.account_id=r.target_account_id
			WHERE r.organization_id=$1 AND r.request_id=$2 AND r.action='RECOVERY_BEGIN'`, request.OrganizationID, request.RequestID).Scan(&target, &state, &digest)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if target != request.AccountID {
			status = localmanaged.RecoveryConflict
			return nil
		}
		if state == string(localmanaged.AccountRecoveryPending) {
			if digest == request.CapabilityDigest {
				status = localmanaged.RecoveryExact
			} else {
				status = localmanaged.RecoveryConflict
			}
		}
		return nil
	})
	return status, err
}

func (s *Store) CancelManagedRecovery(ctx context.Context, request localmanaged.RecoveryCancellationRequest) error {
	if request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return localmanaged.ErrInvalidContract
	}
	return s.withTenantTx(ctx, request.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var state, digest, returnState string
		var credential, lifecycle, revocation uint64
		err := tx.QueryRowContext(ctx, `SELECT a.state,coalesce(a.recovery_digest,''),coalesce(a.recovery_return_state,''),a.credential_version,a.lifecycle_version,p.revocation_version
			FROM web_production_local_accounts a JOIN web_production_local_principals p ON p.organization_id=a.organization_id AND p.account_id=a.account_id
			WHERE a.organization_id=$1 AND a.account_id=$2 FOR UPDATE OF a,p`, request.OrganizationID, request.AccountID).Scan(&state, &digest, &returnState, &credential, &lifecycle, &revocation)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if state != string(localmanaged.AccountRecoveryPending) {
			return nil
		}
		if digest != request.CapabilityDigest || (returnState != string(localmanaged.AccountActive) && returnState != string(localmanaged.AccountDisabled)) {
			return webaccess.ErrConflict
		}
		res, err := tx.ExecContext(ctx, `UPDATE web_production_local_accounts SET state=$3,recovery_profile=NULL,recovery_purpose=NULL,recovery_digest=NULL,
			recovery_expires_at=NULL,recovery_failures=0,recovery_return_state=NULL,credential_version=credential_version+1,lifecycle_version=lifecycle_version+1,updated_at=$4
			WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, request.AccountID, returnState, request.RequestedAt)
		if err != nil {
			return err
		}
		if err = requireOneRow(res, "cancel managed recovery"); err != nil {
			return err
		}
		res, err = tx.ExecContext(ctx, `UPDATE web_production_local_principals SET revocation_version=revocation_version+1 WHERE organization_id=$1 AND account_id=$2`, request.OrganizationID, request.AccountID)
		if err != nil {
			return err
		}
		if err = requireOneRow(res, "cancel managed recovery revocation"); err != nil {
			return err
		}
		return insertAudit(ctx, tx, request.OrganizationID, "system", "recovery-reconciler", "production_local_identity.recovery_cancelled", "production_local_identity", request.AccountID, map[string]any{"state": returnState, "credential_version": credential + 1, "lifecycle_version": lifecycle + 1, "revocation_version": revocation + 1})
	})
}
