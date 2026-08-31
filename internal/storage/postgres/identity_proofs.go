package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityproof"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

type safeLocalProofRequest struct {
	SchemaVersion                     string    `json:"schema_version"`
	RequestID                         string    `json:"request_id"`
	ProofSetID                        string    `json:"proof_set_id"`
	OrganizationID                    string    `json:"organization_id"`
	ProviderID                        string    `json:"provider_id"`
	ProviderConfigVersion             uint64    `json:"provider_config_version"`
	ProviderConfigDigest              string    `json:"provider_config_digest"`
	GroupID                           string    `json:"group_id"`
	ExpectedGroupVersion              uint64    `json:"expected_group_version"`
	ExpectedMembershipVersion         uint64    `json:"expected_membership_version"`
	AccountID                         string    `json:"account_id"`
	Subject                           string    `json:"subject"`
	ExpectedCredentialVersion         uint64    `json:"expected_credential_version"`
	ExpectedLifecycleVersion          uint64    `json:"expected_lifecycle_version"`
	ExpectedRevocationVersion         uint64    `json:"expected_revocation_version"`
	RecoveryAccountID                 string    `json:"recovery_account_id"`
	RecoverySubject                   string    `json:"recovery_subject"`
	ExpectedRecoveryCredentialVersion uint64    `json:"expected_recovery_credential_version"`
	ExpectedRecoveryLifecycleVersion  uint64    `json:"expected_recovery_lifecycle_version"`
	ExpectedRecoveryRevocationVersion uint64    `json:"expected_recovery_revocation_version"`
	MFA                               string    `json:"mfa_profile"`
	Assurance                         string    `json:"assurance_policy"`
	RequestedAt                       time.Time `json:"requested_at"`
	ExpiresAt                         time.Time `json:"expires_at"`
}

type safeConfigurationRequest struct {
	SchemaVersion         string    `json:"schema_version"`
	RequestID             string    `json:"request_id"`
	OrganizationID        string    `json:"organization_id"`
	IdentityProfile       string    `json:"identity_profile"`
	ProviderID            string    `json:"provider_id"`
	ProviderConfigVersion uint64    `json:"provider_config_version"`
	ProviderConfigDigest  string    `json:"provider_config_digest"`
	MFA                   string    `json:"mfa_profile"`
	Assurance             string    `json:"assurance_policy"`
	ActorID               string    `json:"actor_id"`
	RequestedAt           time.Time `json:"requested_at"`
}

type safeProofRevocationRequest struct {
	SchemaVersion  string    `json:"schema_version"`
	RequestID      string    `json:"request_id"`
	OrganizationID string    `json:"organization_id"`
	ProofSetID     string    `json:"proof_set_id"`
	Reason         string    `json:"reason"`
	RequestedAt    time.Time `json:"requested_at"`
}

func (s *Store) StageIdentityConfiguration(ctx context.Context, request identityproof.StageConfigurationRequest) (identityproof.ConfigurationResult, error) {
	if identityproof.ValidateStageConfigurationRequest(request) != nil {
		return identityproof.ConfigurationResult{}, identityproof.ErrInvalidContract
	}
	requestJSON, err := json.Marshal(safeConfigurationRequest{SchemaVersion: request.SchemaVersion, RequestID: request.RequestID,
		OrganizationID: request.OrganizationID, IdentityProfile: string(request.IdentityProfile), ProviderID: request.ProviderID,
		ProviderConfigVersion: request.ProviderConfigVersion, ProviderConfigDigest: request.ProviderConfigDigest,
		MFA: string(request.MFA), Assurance: string(request.Assurance), ActorID: request.ActorID, RequestedAt: request.RequestedAt})
	if err != nil || len(requestJSON) > 4096 {
		return identityproof.ConfigurationResult{}, identityproof.ErrInvalidContract
	}
	result := identityproof.ConfigurationResult{Configuration: identityproof.Configuration{SchemaVersion: identityproof.SchemaVersion,
		OrganizationID: request.OrganizationID, IdentityProfile: request.IdentityProfile, ProviderID: request.ProviderID,
		ProviderConfigVersion: request.ProviderConfigVersion, ProviderConfigDigest: request.ProviderConfigDigest,
		MFA: request.MFA, Assurance: request.Assurance, State: identityprofile.ActivationIdentityStaged, CreatedAt: request.RequestedAt}}
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,50050))`, request.OrganizationID+"\nidentity-configuration"); err != nil {
			return err
		}
		var existingRequest []byte
		var existingVersion uint64
		err := tx.QueryRowContext(ctx, `SELECT request_json FROM web_staged_identity_configurations
			WHERE organization_id=$1 AND request_id=$2`, request.OrganizationID, request.RequestID).Scan(&existingRequest)
		if err == nil {
			if !jsonEquivalent(existingRequest, requestJSON) {
				return identityproof.ErrConflict
			}
			if err := tx.QueryRowContext(ctx, `SELECT provider_config_version FROM web_staged_identity_configurations
				WHERE organization_id=$1 AND request_id=$2`, request.OrganizationID, request.RequestID).Scan(&existingVersion); err != nil {
				return err
			}
			loaded, err := loadStagedIdentityConfigurationVersion(ctx, tx, request.OrganizationID, existingVersion, false)
			if err != nil {
				return err
			}
			result.Configuration, result.Replayed = loaded, true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := requireLocalOrganization(ctx, tx, request.OrganizationID); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT provider_config_version FROM web_staged_identity_configurations
			WHERE organization_id=$1 ORDER BY provider_config_version`, request.OrganizationID)
		if err != nil {
			return err
		}
		var latest uint64
		for rows.Next() {
			if err := rows.Scan(&latest); err != nil {
				rows.Close()
				return err
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if request.ProviderConfigVersion != latest+1 {
			return identityproof.ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_staged_identity_configurations(
			organization_id,schema_version,request_id,identity_profile,provider_id,provider_config_version,
			provider_config_digest,mfa_profile,assurance_policy,state,request_json,created_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, request.OrganizationID, identityproof.SchemaVersion,
			request.RequestID, request.IdentityProfile, request.ProviderID, request.ProviderConfigVersion,
			request.ProviderConfigDigest, request.MFA, request.Assurance, identityprofile.ActivationIdentityStaged,
			requestJSON, request.RequestedAt); err != nil {
			return fmt.Errorf("stage identity configuration: insert: %w", err)
		}
		return insertAudit(ctx, tx, request.OrganizationID, "system", request.ActorID,
			"production_identity.configuration_staged", "identity_configuration", request.ProviderID,
			map[string]any{"identity_profile": request.IdentityProfile, "provider_id": request.ProviderID,
				"provider_config_version": request.ProviderConfigVersion, "provider_config_digest": request.ProviderConfigDigest,
				"mfa_profile": request.MFA, "assurance_policy": request.Assurance})
	})
	return result, err
}

func (s *Store) ResolveStagedIdentityConfiguration(ctx context.Context, expectation identityproof.ConfigurationExpectation) (identityproof.Configuration, error) {
	if webaccess.ValidateOrganizationID(expectation.OrganizationID) != nil {
		return identityproof.Configuration{}, identityproof.ErrInvalidContract
	}
	var configuration identityproof.Configuration
	err := s.withTenantTx(ctx, expectation.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		loaded, err := loadStagedIdentityConfigurationVersion(ctx, tx, expectation.OrganizationID,
			expectation.ProviderConfigVersion, true)
		if err != nil {
			return err
		}
		if loaded.IdentityProfile != expectation.IdentityProfile || loaded.ProviderID != expectation.ProviderID ||
			loaded.ProviderConfigVersion != expectation.ProviderConfigVersion || loaded.ProviderConfigDigest != expectation.ProviderConfigDigest ||
			loaded.MFA != expectation.MFA || loaded.Assurance != expectation.Assurance {
			return identityproof.ErrConflict
		}
		configuration = loaded
		return nil
	})
	return configuration, err
}

func (s *Store) ResolveStagedAdministratorProof(ctx context.Context, request identityproof.AuthorityRequest) (identityproof.AuthorityState, error) {
	if identityproof.ValidateAuthorityRequest(request) != nil {
		return identityproof.AuthorityState{}, identityproof.ErrInvalidContract
	}
	var state identityproof.AuthorityState
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		group, err := loadAdministratorGroup(ctx, tx, request.OrganizationID, request.GroupID, false)
		if err != nil {
			return err
		}
		member, found, err := loadAdministratorMembership(ctx, tx, request.OrganizationID, request.GroupID, request.AccountID, false)
		if err != nil || !found {
			return identityproof.ErrConflict
		}
		eligible, err := countStagedRecoveryEligibleMembers(ctx, tx, request.OrganizationID, request.GroupID, false)
		if err != nil {
			return err
		}
		state = identityproof.AuthorityState{Group: group, Member: member, RecoveryEligibleMembers: eligible}
		return identityproof.ValidateAuthorityState(request, state)
	})
	if err != nil {
		return identityproof.AuthorityState{}, err
	}
	state.Group = state.Group.DefensiveCopy()
	state.Member = state.Member.DefensiveCopy()
	return state, nil
}

func (s *Store) RecordIdentityProofSet(ctx context.Context, request identityproof.LocalManagedRequest, set identityproof.Set) (identityproof.Result, error) {
	if identityproof.ValidateLocalManagedRequest(request) != nil || identityproof.ValidateSet(set) != nil || !identityProofMatchesRequest(set, request) {
		return identityproof.Result{}, identityproof.ErrInvalidContract
	}
	safe := safeIdentityProofRequest(request)
	requestJSON, err := json.Marshal(safe)
	if err != nil || len(requestJSON) > 16<<10 {
		return identityproof.Result{}, identityproof.ErrInvalidContract
	}
	result := identityproof.Result{Set: set.DefensiveCopy()}
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,47047))`, request.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		var existingSetID string
		var existingRequest []byte
		err := tx.QueryRowContext(ctx, `SELECT proof_set_id,request_json FROM web_identity_proof_sets
			WHERE organization_id=$1 AND request_id=$2`, request.OrganizationID, request.RequestID).Scan(&existingSetID, &existingRequest)
		if err == nil {
			if existingSetID != request.ProofSetID || !jsonEquivalent(existingRequest, requestJSON) {
				return identityproof.ErrConflict
			}
			loaded, err := loadIdentityProofSet(ctx, tx, request.OrganizationID, existingSetID)
			if err != nil || identityproof.ValidateSet(loaded) != nil || !proofSetsEqual(loaded, set) {
				return identityproof.ErrConflict
			}
			result.Set, result.Replayed = loaded, true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := revalidateProofAuthority(ctx, tx, request, set, true); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_identity_proof_sets(
			organization_id,proof_set_id,request_id,schema_version,identity_profile,provider_id,provider_config_version,
			provider_config_digest,group_id,group_version,membership_version,account_id,application_subject,
			credential_version,lifecycle_version,revocation_version,authentication_strength,mfa_profile,assurance_policy,
			recovery_profile,recovery_account_id,recovery_application_subject,recovery_credential_version,
			recovery_lifecycle_version,recovery_revocation_version,issued_at,expires_at,request_json)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28)`,
			set.OrganizationID, set.ProofSetID, set.RequestID, set.SchemaVersion, set.IdentityProfile, set.ProviderID,
			set.ProviderConfigVersion, set.ProviderConfigDigest, set.GroupID, set.GroupVersion, set.MembershipVersion,
			set.AccountID, set.Subject, set.CredentialVersion, set.LifecycleVersion, set.RevocationVersion, set.Strength,
			set.MFA, set.Assurance, set.Recovery, set.RecoveryAccountID, set.RecoverySubject,
			set.RecoveryCredentialVersion, set.RecoveryLifecycleVersion, set.RecoveryRevocationVersion,
			set.IssuedAt, set.ExpiresAt, requestJSON); err != nil {
			return fmt.Errorf("record identity proof set: insert: %w", err)
		}
		for _, receipt := range set.Receipts {
			if _, err := tx.ExecContext(ctx, `INSERT INTO web_identity_proof_receipts(
				organization_id,proof_set_id,proof_kind,observed_at,expires_at) VALUES($1,$2,$3,$4,$5)`,
				set.OrganizationID, set.ProofSetID, receipt.Kind, receipt.ObservedAt, receipt.ExpiresAt); err != nil {
				return fmt.Errorf("record identity proof set: insert receipt: %w", err)
			}
		}
		return insertAudit(ctx, tx, set.OrganizationID, "system", "identity-proof-service", "production_identity.proof_set_issued",
			"identity_proof_set", set.ProofSetID, map[string]any{"provider_id": set.ProviderID,
				"provider_config_version": set.ProviderConfigVersion, "group_id": set.GroupID, "group_version": set.GroupVersion,
				"membership_version": set.MembershipVersion, "assurance_policy": set.Assurance, "expires_at": set.ExpiresAt})
	})
	if err != nil {
		return identityproof.Result{}, err
	}
	result.Set = result.Set.DefensiveCopy()
	return result, nil
}

func (s *Store) LoadIdentityProofSet(ctx context.Context, organizationID, proofSetID string, now time.Time) (identityproof.Set, error) {
	if webaccess.ValidateOrganizationID(organizationID) != nil || proofSetID == "" || now.IsZero() || now.Location() != time.UTC {
		return identityproof.Set{}, identityproof.ErrInvalidContract
	}
	var set identityproof.Set
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var revoked bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM web_identity_proof_revocations
			WHERE organization_id=$1 AND proof_set_id=$2)`, organizationID, proofSetID).Scan(&revoked); err != nil {
			return err
		}
		if revoked {
			return identityproof.ErrConflict
		}
		loaded, err := loadIdentityProofSet(ctx, tx, organizationID, proofSetID)
		if err != nil {
			return err
		}
		if now.Before(loaded.IssuedAt) || !now.Before(loaded.ExpiresAt) {
			return identityproof.ErrConflict
		}
		if err := revalidateProofAuthority(ctx, tx, localProofRequestFromSet(loaded), loaded, false); err != nil {
			return err
		}
		set = loaded
		return nil
	})
	if err != nil {
		return identityproof.Set{}, err
	}
	return set.DefensiveCopy(), nil
}

func (s *Store) RevokeIdentityProofSet(ctx context.Context, request identityproof.RevocationRequest) (identityproof.RevocationResult, error) {
	if identityproof.ValidateRevocationRequest(request) != nil {
		return identityproof.RevocationResult{}, identityproof.ErrInvalidContract
	}
	requestJSON, _ := json.Marshal(safeProofRevocationRequest{SchemaVersion: request.SchemaVersion, RequestID: request.RequestID,
		OrganizationID: request.OrganizationID, ProofSetID: request.ProofSetID, Reason: string(request.Reason), RequestedAt: request.RequestedAt})
	result := identityproof.RevocationResult{}
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,47048))`, request.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		var existingSetID string
		var existingRequest []byte
		err := tx.QueryRowContext(ctx, `SELECT proof_set_id,request_json FROM web_identity_proof_revocations
			WHERE organization_id=$1 AND revocation_request_id=$2`, request.OrganizationID, request.RequestID).Scan(&existingSetID, &existingRequest)
		if err == nil {
			if existingSetID != request.ProofSetID || !jsonEquivalent(existingRequest, requestJSON) {
				return identityproof.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := loadIdentityProofSet(ctx, tx, request.OrganizationID, request.ProofSetID); err != nil {
			return identityproof.ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_identity_proof_revocations(
			organization_id,revocation_request_id,proof_set_id,schema_version,reason,request_json,revoked_at)
			VALUES($1,$2,$3,$4,$5,$6,$7)`, request.OrganizationID, request.RequestID, request.ProofSetID,
			identityproof.SchemaVersion, request.Reason, requestJSON, request.RequestedAt); err != nil {
			if hasSQLState(err, "23505") {
				return identityproof.ErrConflict
			}
			return err
		}
		return insertAudit(ctx, tx, request.OrganizationID, "system", "identity-proof-service",
			"production_identity.proof_set_revoked", "identity_proof_set", request.ProofSetID,
			map[string]any{"reason": request.Reason, "revoked_at": request.RequestedAt})
	})
	return result, err
}

func revalidateProofAuthority(ctx context.Context, tx *sql.Tx, request identityproof.LocalManagedRequest, set identityproof.Set, lock bool) error {
	configuration, err := loadStagedIdentityConfigurationVersion(ctx, tx, request.OrganizationID,
		request.ProviderConfigVersion, true)
	if err != nil || configuration.IdentityProfile != set.IdentityProfile || configuration.ProviderID != set.ProviderID ||
		configuration.ProviderConfigVersion != set.ProviderConfigVersion || configuration.ProviderConfigDigest != set.ProviderConfigDigest ||
		configuration.MFA != set.MFA || configuration.Assurance != set.Assurance {
		return identityproof.ErrConflict
	}
	group, err := loadAdministratorGroup(ctx, tx, request.OrganizationID, request.GroupID, lock)
	if err != nil || group.State != adminauthority.GroupStaged || group.Source.Kind != adminauthority.SourceLocalMembership ||
		group.Source.ProviderID != request.ProviderID || group.Version != request.ExpectedGroupVersion ||
		group.MembershipVersion != request.ExpectedMembershipVersion {
		return identityproof.ErrConflict
	}
	member, found, err := loadAdministratorMembership(ctx, tx, request.OrganizationID, request.GroupID, request.AccountID, lock)
	if err != nil || !found || member.State != adminauthority.MembershipActive || member.Subject != request.Subject {
		return identityproof.ErrConflict
	}
	principal, _, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.AccountID, lock)
	if err != nil || principal.State != localmanaged.AccountStaged || principal.ApplicationSubject != request.Subject ||
		principal.CredentialVersion != request.ExpectedCredentialVersion || principal.LifecycleVersion != request.ExpectedLifecycleVersion ||
		principal.RevocationVersion != request.ExpectedRevocationVersion {
		return identityproof.ErrConflict
	}
	recoveryMember, found, err := loadAdministratorMembership(ctx, tx, request.OrganizationID, request.GroupID, request.RecoveryAccountID, lock)
	if err != nil || !found || recoveryMember.State != adminauthority.MembershipActive || recoveryMember.Subject != request.RecoverySubject {
		return identityproof.ErrConflict
	}
	recoveryPrincipal, _, err := loadManagedPrincipalByAccount(ctx, tx, request.OrganizationID, request.RecoveryAccountID, lock)
	if err != nil || recoveryPrincipal.State != localmanaged.AccountStaged ||
		recoveryPrincipal.ApplicationSubject != request.RecoverySubject ||
		recoveryPrincipal.CredentialVersion != request.ExpectedRecoveryCredentialVersion ||
		recoveryPrincipal.LifecycleVersion != request.ExpectedRecoveryLifecycleVersion ||
		recoveryPrincipal.RevocationVersion != request.ExpectedRecoveryRevocationVersion {
		return identityproof.ErrConflict
	}
	eligible, err := countStagedRecoveryEligibleMembers(ctx, tx, request.OrganizationID, request.GroupID, lock)
	if err != nil || eligible < 2 || set.Recovery != identityproof.RecoveryLocalPeerAdministrator {
		return identityproof.ErrConflict
	}
	return nil
}

func countStagedRecoveryEligibleMembers(ctx context.Context, tx *sql.Tx, organizationID, groupID string, lock bool) (uint64, error) {
	query := `SELECT m.account_id FROM web_administrator_group_memberships m
		JOIN web_production_local_accounts a ON a.organization_id=m.organization_id AND a.account_id=m.account_id
		WHERE m.organization_id=$1 AND m.group_id=$2 AND m.state='ACTIVE' AND a.state='STAGED'`
	if lock {
		query += ` FOR UPDATE OF m,a`
	}
	rows, err := tx.QueryContext(ctx, query, organizationID, groupID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var count uint64
	for rows.Next() {
		var accountID string
		if err := rows.Scan(&accountID); err != nil {
			return 0, err
		}
		count++
	}
	return count, rows.Err()
}

func loadIdentityProofSet(ctx context.Context, tx *sql.Tx, organizationID, proofSetID string) (identityproof.Set, error) {
	var set identityproof.Set
	err := tx.QueryRowContext(ctx, `SELECT schema_version,request_id,identity_profile,provider_id,provider_config_version,
		provider_config_digest,group_id,group_version,membership_version,account_id,application_subject,credential_version,
		lifecycle_version,revocation_version,authentication_strength,mfa_profile,assurance_policy,recovery_profile,
		recovery_account_id,recovery_application_subject,recovery_credential_version,recovery_lifecycle_version,
		recovery_revocation_version,issued_at,expires_at
		FROM web_identity_proof_sets WHERE organization_id=$1 AND proof_set_id=$2`, organizationID, proofSetID).Scan(
		&set.SchemaVersion, &set.RequestID, &set.IdentityProfile, &set.ProviderID, &set.ProviderConfigVersion,
		&set.ProviderConfigDigest, &set.GroupID, &set.GroupVersion, &set.MembershipVersion, &set.AccountID, &set.Subject,
		&set.CredentialVersion, &set.LifecycleVersion, &set.RevocationVersion, &set.Strength, &set.MFA, &set.Assurance,
		&set.Recovery, &set.RecoveryAccountID, &set.RecoverySubject, &set.RecoveryCredentialVersion,
		&set.RecoveryLifecycleVersion, &set.RecoveryRevocationVersion, &set.IssuedAt, &set.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return set, ErrNotFound
	}
	if err != nil {
		return set, err
	}
	set.OrganizationID, set.ProofSetID = organizationID, proofSetID
	set.IssuedAt, set.ExpiresAt = set.IssuedAt.UTC(), set.ExpiresAt.UTC()
	rows, err := tx.QueryContext(ctx, `SELECT proof_kind,observed_at,expires_at FROM web_identity_proof_receipts
		WHERE organization_id=$1 AND proof_set_id=$2 ORDER BY proof_kind`, organizationID, proofSetID)
	if err != nil {
		return identityproof.Set{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var receipt identityproof.Receipt
		if err := rows.Scan(&receipt.Kind, &receipt.ObservedAt, &receipt.ExpiresAt); err != nil {
			return identityproof.Set{}, err
		}
		receipt.ObservedAt, receipt.ExpiresAt = receipt.ObservedAt.UTC(), receipt.ExpiresAt.UTC()
		set.Receipts = append(set.Receipts, receipt)
	}
	if err := rows.Err(); err != nil || identityproof.ValidateSet(set) != nil {
		return identityproof.Set{}, identityproof.ErrConflict
	}
	return set, nil
}

func loadStagedIdentityConfigurationVersion(ctx context.Context, tx *sql.Tx, organizationID string, version uint64, latest bool) (identityproof.Configuration, error) {
	var configuration identityproof.Configuration
	var state string
	query := `SELECT schema_version,identity_profile,provider_id,provider_config_version,
		provider_config_digest,mfa_profile,assurance_policy,state,created_at
		FROM web_staged_identity_configurations WHERE organization_id=$1 AND provider_config_version=$2`
	if latest {
		query += ` AND provider_config_version=(SELECT max(provider_config_version) FROM web_staged_identity_configurations WHERE organization_id=$1)`
	}
	err := tx.QueryRowContext(ctx, query, organizationID, version).Scan(&configuration.SchemaVersion,
		&configuration.IdentityProfile, &configuration.ProviderID, &configuration.ProviderConfigVersion,
		&configuration.ProviderConfigDigest, &configuration.MFA, &configuration.Assurance, &state, &configuration.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return configuration, ErrNotFound
	}
	if err != nil {
		return configuration, err
	}
	configuration.OrganizationID, configuration.State = organizationID, identityprofile.ActivationState(state)
	configuration.CreatedAt = configuration.CreatedAt.UTC()
	if identityproof.ValidateConfiguration(configuration) != nil {
		return identityproof.Configuration{}, identityproof.ErrConflict
	}
	return configuration, nil
}

func safeIdentityProofRequest(request identityproof.LocalManagedRequest) safeLocalProofRequest {
	return safeLocalProofRequest{SchemaVersion: request.SchemaVersion, RequestID: request.RequestID, ProofSetID: request.ProofSetID,
		OrganizationID: request.OrganizationID, ProviderID: request.ProviderID, ProviderConfigVersion: request.ProviderConfigVersion,
		ProviderConfigDigest: request.ProviderConfigDigest, GroupID: request.GroupID, ExpectedGroupVersion: request.ExpectedGroupVersion,
		ExpectedMembershipVersion: request.ExpectedMembershipVersion, AccountID: request.AccountID, Subject: request.Subject,
		ExpectedCredentialVersion: request.ExpectedCredentialVersion, ExpectedLifecycleVersion: request.ExpectedLifecycleVersion,
		ExpectedRevocationVersion: request.ExpectedRevocationVersion, RecoveryAccountID: request.RecoveryAccountID,
		RecoverySubject: request.RecoverySubject, ExpectedRecoveryCredentialVersion: request.ExpectedRecoveryCredentialVersion,
		ExpectedRecoveryLifecycleVersion:  request.ExpectedRecoveryLifecycleVersion,
		ExpectedRecoveryRevocationVersion: request.ExpectedRecoveryRevocationVersion,
		MFA:                               string(request.MFA), Assurance: string(request.Assurance),
		RequestedAt: request.RequestedAt, ExpiresAt: request.ExpiresAt}
}

func localProofRequestFromSet(set identityproof.Set) identityproof.LocalManagedRequest {
	return identityproof.LocalManagedRequest{SchemaVersion: set.SchemaVersion, RequestID: set.RequestID, ProofSetID: set.ProofSetID,
		OrganizationID: set.OrganizationID, ProviderID: set.ProviderID, ProviderConfigVersion: set.ProviderConfigVersion,
		ProviderConfigDigest: set.ProviderConfigDigest, GroupID: set.GroupID, ExpectedGroupVersion: set.GroupVersion,
		ExpectedMembershipVersion: set.MembershipVersion, AccountID: set.AccountID, Subject: set.Subject,
		ExpectedCredentialVersion: set.CredentialVersion, ExpectedLifecycleVersion: set.LifecycleVersion,
		ExpectedRevocationVersion: set.RevocationVersion, RecoveryAccountID: set.RecoveryAccountID,
		RecoverySubject: set.RecoverySubject, ExpectedRecoveryCredentialVersion: set.RecoveryCredentialVersion,
		ExpectedRecoveryLifecycleVersion:  set.RecoveryLifecycleVersion,
		ExpectedRecoveryRevocationVersion: set.RecoveryRevocationVersion, MFA: set.MFA, Assurance: set.Assurance,
		RequestedAt: set.IssuedAt, ExpiresAt: set.ExpiresAt}
}

func identityProofMatchesRequest(set identityproof.Set, request identityproof.LocalManagedRequest) bool {
	return set.SchemaVersion == request.SchemaVersion && set.ProofSetID == request.ProofSetID && set.RequestID == request.RequestID &&
		set.OrganizationID == request.OrganizationID && set.ProviderID == request.ProviderID &&
		set.ProviderConfigVersion == request.ProviderConfigVersion && set.ProviderConfigDigest == request.ProviderConfigDigest &&
		set.GroupID == request.GroupID && set.GroupVersion == request.ExpectedGroupVersion &&
		set.MembershipVersion == request.ExpectedMembershipVersion && set.AccountID == request.AccountID && set.Subject == request.Subject &&
		set.CredentialVersion == request.ExpectedCredentialVersion && set.LifecycleVersion == request.ExpectedLifecycleVersion &&
		set.RevocationVersion == request.ExpectedRevocationVersion && set.MFA == request.MFA && set.Assurance == request.Assurance &&
		set.RecoveryAccountID == request.RecoveryAccountID && set.RecoverySubject == request.RecoverySubject &&
		set.RecoveryCredentialVersion == request.ExpectedRecoveryCredentialVersion &&
		set.RecoveryLifecycleVersion == request.ExpectedRecoveryLifecycleVersion &&
		set.RecoveryRevocationVersion == request.ExpectedRecoveryRevocationVersion &&
		set.IssuedAt == request.RequestedAt && set.ExpiresAt == request.ExpiresAt
}

func proofSetsEqual(left, right identityproof.Set) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && jsonEquivalent(leftJSON, rightJSON)
}
