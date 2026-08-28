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
		CredentialVersion: 0, State: localpassword.AccountPendingActivation}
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
			login_failures=0,login_window_started_at=NULL,blocked_until=NULL,activated_at=$11,updated_at=$11
			WHERE organization_id=$1 AND account_id=$2 AND state=$12`, request.OrganizationID, principal.AccountID, localpassword.AccountActive,
			verifier.ProfileVersion, verifier.Salt, verifier.Digest, verifier.MemoryKiB, verifier.Iterations, verifier.Parallelism,
			verifier.KeyBytes, request.RequestedAt, localpassword.AccountPendingActivation)
		if err != nil {
			return fmt.Errorf("activate local identity: update account: %w", err)
		}
		if err := requireOneRow(result, "activate local identity"); err != nil {
			return err
		}
		principal.State, principal.CredentialVersion = localpassword.AccountActive, 1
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
	query := `SELECT a.account_id,a.state,a.credential_version,a.activation_digest,a.activation_expires_at,a.activation_failures,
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
	err := tx.QueryRowContext(ctx, query, organizationID, username).Scan(&principal.AccountID, &principal.State, &principal.CredentialVersion,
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
	err := tx.QueryRowContext(ctx, `SELECT a.account_id,a.state,a.credential_version,a.verifier_profile,a.verifier_salt,a.verifier_digest,
		a.verifier_memory_kib,a.verifier_iterations,a.verifier_parallelism,a.verifier_key_bytes,a.login_failures,a.login_window_started_at,a.blocked_until,
		p.application_subject,p.roles_json,p.revocation_version FROM web_local_accounts a JOIN web_local_principals p
		ON p.organization_id=a.organization_id AND p.account_id=a.account_id WHERE a.organization_id=$1 AND a.username=$2 FOR UPDATE OF a`,
		organizationID, username).Scan(&principal.AccountID, &principal.State, &principal.CredentialVersion, &record.ProfileVersion, &record.Salt, &record.Digest,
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
