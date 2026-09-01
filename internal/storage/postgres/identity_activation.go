package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityactivation"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityproof"
	"github.com/example/pqcscan/internal/webaccess"
)

type safeActivationRequest struct {
	SchemaVersion            string                              `json:"schema_version"`
	RequestID                string                              `json:"request_id"`
	OrganizationID           string                              `json:"organization_id"`
	BootstrapID              string                              `json:"bootstrap_id"`
	ExpectedBootstrapVersion uint64                              `json:"expected_bootstrap_version"`
	Proof                    identityproof.ActivationExpectation `json:"proof"`
	RequestedAt              time.Time                           `json:"requested_at"`
}

func (s *Store) ProvisionProductionBootstrap(ctx context.Context, request identityactivation.ProvisionRequest) (identityactivation.ProvisionResult, error) {
	if identityactivation.ValidateProvisionRequest(request) != nil {
		return identityactivation.ProvisionResult{}, identityactivation.ErrInvalidContract
	}
	result := identityactivation.ProvisionResult{Authority: identityactivation.BootstrapAuthority{SchemaVersion: identityactivation.SchemaVersion,
		OrganizationID: request.OrganizationID, BootstrapID: request.BootstrapID, ActorID: request.ActorID,
		State: identityactivation.BootstrapActive, Version: 1, ExpiresAt: request.ExpiresAt, CreatedAt: request.RequestedAt}}
	err := s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,55055))`, request.OrganizationID+"\nproduction-bootstrap"); err != nil {
			return err
		}
		var bootstrapID, requestID, actorID, profile, purpose, value, state string
		var version uint64
		var expiresAt, createdAt time.Time
		err := tx.QueryRowContext(ctx, `SELECT bootstrap_id,request_id,actor_id,digest_profile,digest_purpose,digest_value,
			state,version,expires_at,created_at FROM web_production_bootstrap_authorities WHERE organization_id=$1`,
			request.OrganizationID).Scan(&bootstrapID, &requestID, &actorID, &profile, &purpose, &value, &state, &version, &expiresAt, &createdAt)
		if err == nil {
			if bootstrapID != request.BootstrapID || requestID != request.RequestID || actorID != request.ActorID ||
				profile != request.Capability.ProfileVersion || purpose != string(request.Capability.Purpose) || value != request.Capability.Value ||
				state != string(identityactivation.BootstrapActive) || version != 1 || !expiresAt.UTC().Equal(request.ExpiresAt) ||
				!createdAt.UTC().Equal(request.RequestedAt) {
				return identityactivation.ErrConflict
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
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_production_bootstrap_authorities(
			organization_id,bootstrap_id,schema_version,request_id,actor_id,digest_profile,digest_purpose,digest_value,
			state,version,expires_at,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,1,$10,$11)`,
			request.OrganizationID, request.BootstrapID, identityactivation.SchemaVersion, request.RequestID, request.ActorID,
			request.Capability.ProfileVersion, request.Capability.Purpose, request.Capability.Value,
			identityactivation.BootstrapActive, request.ExpiresAt, request.RequestedAt); err != nil {
			return fmt.Errorf("provision production bootstrap: insert: %w", err)
		}
		return insertAudit(ctx, tx, request.OrganizationID, "system", request.ActorID,
			"production_identity.bootstrap_provisioned", "production_identity_bootstrap", request.BootstrapID,
			map[string]any{"expires_at": request.ExpiresAt, "version": 1})
	})
	return result, err
}

func (s *Store) ActivateProductionIdentity(ctx context.Context, request identityactivation.ActivationRequest) (identityactivation.Result, error) {
	if identityactivation.ValidateActivationRequest(request) != nil {
		return identityactivation.Result{}, identityactivation.ErrInvalidContract
	}
	safe := safeActivationRequest{SchemaVersion: request.SchemaVersion, RequestID: request.RequestID,
		OrganizationID: request.OrganizationID, BootstrapID: request.BootstrapID,
		ExpectedBootstrapVersion: request.ExpectedBootstrapVersion, Proof: request.Proof, RequestedAt: request.RequestedAt}
	requestJSON, err := json.Marshal(safe)
	if err != nil || len(requestJSON) > 16<<10 {
		return identityactivation.Result{}, identityactivation.ErrInvalidContract
	}
	var result identityactivation.Result
	err = s.withTenantTx(ctx, request.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,55056))`, request.OrganizationID+"\nproduction-activation"); err != nil {
			return err
		}
		var storedRequest, storedOutcome []byte
		err := tx.QueryRowContext(ctx, `SELECT request_json,outcome_json FROM web_production_identity_activations
			WHERE organization_id=$1`, request.OrganizationID).Scan(&storedRequest, &storedOutcome)
		if err == nil {
			if !jsonEquivalent(storedRequest, requestJSON) || json.Unmarshal(storedOutcome, &result) != nil ||
				identityactivation.ValidateResult(result) != nil {
				return identityactivation.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		bootstrap, digest, err := loadProductionBootstrap(ctx, tx, request.OrganizationID, request.BootstrapID, true)
		if err != nil || bootstrap.State != identityactivation.BootstrapActive || bootstrap.Version != request.ExpectedBootstrapVersion ||
			request.RequestedAt.Before(bootstrap.CreatedAt) || !request.RequestedAt.Before(bootstrap.ExpiresAt) ||
			!webaccess.MatchCorrelation(request.Capability, digest) {
			return identityactivation.ErrConflict
		}
		var revoked bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM web_identity_proof_revocations
			WHERE organization_id=$1 AND proof_set_id=$2)`, request.OrganizationID, request.Proof.ProofSetID).Scan(&revoked); err != nil || revoked {
			return identityactivation.ErrConflict
		}
		set, err := loadIdentityProofSet(ctx, tx, request.OrganizationID, request.Proof.ProofSetID)
		if err != nil || identityproof.ValidateForActivation(set, request.RequestedAt, request.Proof) != nil {
			return identityactivation.ErrConflict
		}
		proofRequest := localProofRequestFromSet(set)
		if err := revalidateProofAuthority(ctx, tx, proofRequest, set, true); err != nil {
			return identityactivation.ErrConflict
		}
		configuration, err := loadStagedIdentityConfigurationVersion(ctx, tx, request.OrganizationID, set.ProviderConfigVersion, true)
		if err != nil || configuration.State != identityprofile.ActivationIdentityStaged {
			return identityactivation.ErrConflict
		}
		if err := activateExactIdentityRows(ctx, tx, set, request.RequestedAt); err != nil {
			return err
		}
		bootstrapUpdate, err := tx.ExecContext(ctx, `UPDATE web_production_bootstrap_authorities SET state=$3,version=version+1,consumed_at=$4
			WHERE organization_id=$1 AND bootstrap_id=$2 AND state=$5 AND version=$6`, request.OrganizationID,
			request.BootstrapID, identityactivation.BootstrapConsumed, request.RequestedAt,
			identityactivation.BootstrapActive, request.ExpectedBootstrapVersion)
		if err != nil || exactRows(bootstrapUpdate) != nil {
			return identityactivation.ErrConflict
		}
		result = identityactivation.Result{SchemaVersion: identityactivation.SchemaVersion, RequestID: request.RequestID,
			OrganizationID: request.OrganizationID, ProviderConfigVersion: set.ProviderConfigVersion,
			ProofSetID: set.ProofSetID, GroupID: set.GroupID, GroupVersion: set.GroupVersion + 1,
			PrimaryAccountID: set.AccountID, PrimaryLifecycleVersion: set.LifecycleVersion + 1,
			PrimaryRevocationVersion: set.RevocationVersion + 1, RecoveryAccountID: set.RecoveryAccountID,
			RecoveryLifecycleVersion:  set.RecoveryLifecycleVersion + 1,
			RecoveryRevocationVersion: set.RecoveryRevocationVersion + 1,
			BootstrapID:               request.BootstrapID, BootstrapVersion: request.ExpectedBootstrapVersion + 1,
			ActivatedAt: request.RequestedAt}
		if identityactivation.ValidateResult(result) != nil {
			return identityactivation.ErrConflict
		}
		outcomeJSON, _ := json.Marshal(result)
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_production_identity_activations(
			organization_id,request_id,schema_version,bootstrap_id,proof_set_id,provider_config_version,group_id,
			primary_account_id,recovery_account_id,request_json,outcome_json,activated_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, request.OrganizationID, request.RequestID,
			identityactivation.SchemaVersion, request.BootstrapID, set.ProofSetID, set.ProviderConfigVersion, set.GroupID,
			set.AccountID, set.RecoveryAccountID, requestJSON, outcomeJSON, request.RequestedAt); err != nil {
			return fmt.Errorf("activate production identity: insert receipt: %w", err)
		}
		return insertAudit(ctx, tx, request.OrganizationID, "system", bootstrap.ActorID,
			"production_identity.activated", "production_identity_activation", request.RequestID,
			map[string]any{"provider_config_version": set.ProviderConfigVersion, "proof_set_id": set.ProofSetID,
				"group_id": set.GroupID, "group_version": result.GroupVersion, "activated_at": request.RequestedAt,
				"bootstrap_consumed": true})
	})
	return result, err
}

func (s *Store) ResolveProductionIdentityContract(ctx context.Context, organizationID string) (identityprofile.Contract, error) {
	if webaccess.ValidateOrganizationID(organizationID) != nil {
		return identityprofile.Contract{}, identityactivation.ErrInvalidContract
	}
	var contract identityprofile.Contract
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var profile identityprofile.PrimaryIdentityProfile
		var mfa identityprofile.MFAProfile
		var assurance identityprofile.AssurancePolicy
		var state string
		err := tx.QueryRowContext(ctx, `SELECT identity_profile,mfa_profile,assurance_policy,state
			FROM web_staged_identity_configurations WHERE organization_id=$1
			ORDER BY provider_config_version DESC LIMIT 1`, organizationID).Scan(&profile, &mfa, &assurance, &state)
		if err != nil {
			return err
		}
		activation := identityprofile.ActivationState(state)
		contract = identityprofile.Contract{SchemaVersion: identityprofile.SchemaVersion,
			Deployment: identityprofile.DeploymentProductionAdmin, PrimaryIdentity: profile,
			MFA: mfa, Assurance: assurance, Activation: activation}
		if identityprofile.ValidateContract(contract) != nil {
			return identityactivation.ErrConflict
		}
		return nil
	})
	return contract, err
}

func loadProductionBootstrap(ctx context.Context, tx *sql.Tx, organizationID, bootstrapID string, lock bool) (identityactivation.BootstrapAuthority, webaccess.CorrelationDigest, error) {
	query := `SELECT schema_version,actor_id,digest_profile,digest_purpose,digest_value,state,version,expires_at,consumed_at,created_at
		FROM web_production_bootstrap_authorities WHERE organization_id=$1 AND bootstrap_id=$2`
	if lock {
		query += ` FOR UPDATE`
	}
	var authority identityactivation.BootstrapAuthority
	var profile, purpose, digestValue, state string
	var consumedAt sql.NullTime
	err := tx.QueryRowContext(ctx, query, organizationID, bootstrapID).Scan(&authority.SchemaVersion, &authority.ActorID,
		&profile, &purpose, &digestValue, &state, &authority.Version, &authority.ExpiresAt, &consumedAt, &authority.CreatedAt)
	if err != nil {
		return authority, webaccess.CorrelationDigest{}, err
	}
	authority.OrganizationID, authority.BootstrapID, authority.State = organizationID, bootstrapID, identityactivation.BootstrapState(state)
	authority.ExpiresAt, authority.CreatedAt = authority.ExpiresAt.UTC(), authority.CreatedAt.UTC()
	if consumedAt.Valid {
		value := consumedAt.Time.UTC()
		authority.ConsumedAt = &value
	}
	digest := webaccess.CorrelationDigest{ProfileVersion: profile, Purpose: webaccess.CorrelationPurpose(purpose), Value: digestValue}
	if identityactivation.ValidateBootstrapAuthority(authority) != nil || webaccess.ValidateCorrelationDigest(digest) != nil {
		return identityactivation.BootstrapAuthority{}, webaccess.CorrelationDigest{}, identityactivation.ErrConflict
	}
	return authority, digest, nil
}

func activateExactIdentityRows(ctx context.Context, tx *sql.Tx, set identityproof.Set, activatedAt time.Time) error {
	configuration, err := tx.ExecContext(ctx, `UPDATE web_staged_identity_configurations SET state=$4,activated_at=$5
		WHERE organization_id=$1 AND provider_config_version=$2 AND provider_config_digest=$3 AND state=$6`, set.OrganizationID,
		set.ProviderConfigVersion, set.ProviderConfigDigest, identityprofile.ActivationProductionActive, activatedAt,
		identityprofile.ActivationIdentityStaged)
	if err != nil || exactRows(configuration) != nil {
		return identityactivation.ErrConflict
	}
	group, err := tx.ExecContext(ctx, `UPDATE web_administrator_groups SET state=$4,version=version+1,activated_at=$5,updated_at=$5
		WHERE organization_id=$1 AND group_id=$2 AND version=$3 AND state=$6`, set.OrganizationID, set.GroupID,
		set.GroupVersion, adminauthority.GroupActive, activatedAt, adminauthority.GroupStaged)
	if err != nil || exactRows(group) != nil {
		return identityactivation.ErrConflict
	}
	for _, account := range []struct {
		id, subject           string
		lifecycle, revocation uint64
	}{{set.AccountID, set.Subject, set.LifecycleVersion, set.RevocationVersion},
		{set.RecoveryAccountID, set.RecoverySubject, set.RecoveryLifecycleVersion, set.RecoveryRevocationVersion}} {
		updated, err := tx.ExecContext(ctx, `UPDATE web_production_local_accounts SET state=$4,lifecycle_version=lifecycle_version+1,
			activated_at=$5,updated_at=$5 WHERE organization_id=$1 AND account_id=$2 AND lifecycle_version=$3 AND state=$6`,
			set.OrganizationID, account.id, account.lifecycle, "ACTIVE", activatedAt, "STAGED")
		if err != nil || exactRows(updated) != nil {
			return identityactivation.ErrConflict
		}
		principal, err := tx.ExecContext(ctx, `UPDATE web_production_local_principals SET revocation_version=revocation_version+1
			WHERE organization_id=$1 AND account_id=$2 AND application_subject=$3 AND revocation_version=$4`,
			set.OrganizationID, account.id, account.subject, account.revocation)
		if err != nil || exactRows(principal) != nil {
			return identityactivation.ErrConflict
		}
	}
	return nil
}

func exactRows(result sql.Result) error {
	rows, err := result.RowsAffected()
	if err != nil || rows != 1 {
		return identityactivation.ErrConflict
	}
	return nil
}
