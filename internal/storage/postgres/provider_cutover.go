package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/providermanagement"
)

func (s *Store) EnableCandidate(ctx context.Context, authority providermanagement.Authority,
	request providermanagement.EnableRequest) (providermanagement.Result, error) {
	if providermanagement.ValidateAuthority(authority) != nil || providermanagement.ValidateEnableRequest(request) != nil {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	receiptRequest, err := marshalProviderTransitionRequest(authority, request)
	if err != nil {
		return providermanagement.Result{}, err
	}
	var result providermanagement.Result
	err = s.withTenantTx(ctx, authority.Principal.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,64001))`,
			authority.Principal.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		if replay, found, err := loadProviderTransition(ctx, tx, authority.Principal.OrganizationID, request.RequestID,
			"ENABLE", receiptRequest); err != nil || found {
			if found {
				result, err = replay, nil
			}
			return err
		}
		if err := requireProviderManagementAdministrator(ctx, tx, authority); err != nil {
			return err
		}
		candidate, err := loadProviderCandidate(ctx, tx, authority.Principal.OrganizationID, request.ProviderID, true)
		if err != nil || candidate.State != providermanagement.StateTested || candidate.Version != request.ExpectedProviderVersion ||
			candidate.LatestTestID != request.TestID {
			return providermanagement.ErrConflict
		}
		var testExpires time.Time
		if err := tx.QueryRowContext(ctx, `SELECT expires_at FROM web_identity_provider_tests
			WHERE organization_id=$1 AND provider_id=$2 AND test_id=$3`, candidate.OrganizationID,
			candidate.ProviderID, request.TestID).Scan(&testExpires); err != nil || testExpires.Before(authority.RequestedAt) {
			return providermanagement.ErrConflict
		}
		if request.PolicyEvidenceID != "" {
			evidence, err := loadProviderPolicyEvidence(ctx, tx, candidate.OrganizationID, request.PolicyEvidenceID)
			if err != nil || evidence.ProviderID != candidate.ProviderID || evidence.ProviderVersion != candidate.Version ||
				evidence.TestID != candidate.LatestTestID || evidence.Plane != candidate.Plane || evidence.ExpiresAt.Before(authority.RequestedAt) {
				return providermanagement.ErrConflict
			}
		}
		var existing int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM web_identity_provider_bindings
			WHERE organization_id=$1 AND access_plane=$2`, candidate.OrganizationID, candidate.Plane).Scan(&existing); err != nil || existing != 0 {
			return providermanagement.ErrConflict
		}
		var localVersion uint64
		if err := tx.QueryRowContext(ctx, `SELECT provider_config_version FROM web_staged_identity_configurations
			WHERE organization_id=$1 AND provider_id=$2 AND state=$3 ORDER BY provider_config_version DESC LIMIT 1`,
			candidate.OrganizationID, localmanaged.AdapterName, identityprofile.ActivationProductionActive).Scan(&localVersion); err != nil ||
			request.ExpectedCurrentProviderID != localmanaged.AdapterName || request.ExpectedCurrentProviderVersion != localVersion {
			return providermanagement.ErrConflict
		}
		candidate.State, candidate.Version, candidate.UpdatedAt = providermanagement.StateActive, candidate.Version+1, authority.RequestedAt
		activated := authority.RequestedAt
		candidate.ActivatedAt = &activated
		if _, err := tx.ExecContext(ctx, `UPDATE web_identity_provider_candidates SET state=$3,version=$4,updated_at=$5,activated_at=$5
			WHERE organization_id=$1 AND provider_id=$2`, candidate.OrganizationID, candidate.ProviderID,
			candidate.State, candidate.Version, authority.RequestedAt); err != nil {
			return fmt.Errorf("enable identity provider candidate: %w", err)
		}
		binding := providermanagement.Binding{SchemaVersion: providermanagement.SchemaVersion, OrganizationID: candidate.OrganizationID,
			Plane: candidate.Plane, ProviderID: candidate.ProviderID, ProviderVersion: candidate.Version, Version: 1,
			PreviousProviderID: localmanaged.AdapterName, PreviousProviderVersion: localVersion,
			ActivatedAt: authority.RequestedAt, RollbackExpiresAt: authority.RequestedAt.Add(providermanagement.MaximumRollbackWindow)}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_identity_provider_bindings(organization_id,access_plane,schema_version,
			provider_id,provider_version,version,previous_provider_id,previous_provider_version,activated_at,rollback_expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, binding.OrganizationID, binding.Plane, binding.SchemaVersion,
			binding.ProviderID, binding.ProviderVersion, binding.Version, binding.PreviousProviderID,
			binding.PreviousProviderVersion, binding.ActivatedAt, binding.RollbackExpiresAt); err != nil {
			return fmt.Errorf("enable identity provider binding: %w", err)
		}
		if err := revokeProviderPlaneSessions(ctx, tx, candidate.OrganizationID, candidate.Plane,
			localmanaged.AdapterName, request.RequestID, receiptRequest, authority.RequestedAt); err != nil {
			return err
		}
		result = providermanagement.Result{Candidate: candidate, Binding: &binding}
		if err := insertProviderTransition(ctx, tx, candidate.OrganizationID, request.RequestID, candidate.ProviderID,
			candidate.Plane, "ENABLE", receiptRequest, result, authority.RequestedAt); err != nil {
			return err
		}
		return insertAudit(ctx, tx, candidate.OrganizationID, "user", authority.Principal.Subject,
			"identity_provider.enabled", "identity_provider", candidate.ProviderID,
			map[string]any{"access_plane": candidate.Plane, "provider_version": candidate.Version,
				"binding_version": binding.Version, "previous_provider_id": binding.PreviousProviderID})
	})
	return result, err
}

func (s *Store) RollbackCandidate(ctx context.Context, authority providermanagement.Authority,
	request providermanagement.RollbackRequest) (providermanagement.Result, error) {
	if providermanagement.ValidateAuthority(authority) != nil || providermanagement.ValidateRollbackRequest(request) != nil {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	receiptRequest, err := marshalProviderTransitionRequest(authority, request)
	if err != nil {
		return providermanagement.Result{}, err
	}
	var result providermanagement.Result
	err = s.withTenantTx(ctx, authority.Principal.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,64002))`,
			authority.Principal.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		if replay, found, err := loadProviderTransition(ctx, tx, authority.Principal.OrganizationID, request.RequestID,
			"ROLLBACK", receiptRequest); err != nil || found {
			if found {
				result, err = replay, nil
			}
			return err
		}
		if err := requireProviderManagementAdministrator(ctx, tx, authority); err != nil {
			return err
		}
		binding, err := loadProviderBinding(ctx, tx, authority.Principal.OrganizationID, request.ExpectedBindingVersion)
		if err != nil || binding.ProviderID != request.ProviderID || binding.ProviderVersion != request.ExpectedProviderVersion ||
			binding.PreviousProviderID != request.ExpectedPreviousProviderID ||
			binding.PreviousProviderVersion != request.ExpectedPreviousProviderVersion ||
			authority.RequestedAt.After(binding.RollbackExpiresAt) || binding.PreviousProviderID != localmanaged.AdapterName {
			return providermanagement.ErrConflict
		}
		candidate, err := loadProviderCandidate(ctx, tx, authority.Principal.OrganizationID, request.ProviderID, true)
		if err != nil || candidate.State != providermanagement.StateActive || candidate.Version != request.ExpectedProviderVersion {
			return providermanagement.ErrConflict
		}
		candidate.State, candidate.Version, candidate.UpdatedAt = providermanagement.StateDisabled, candidate.Version+1, authority.RequestedAt
		disabled := authority.RequestedAt
		candidate.DisabledAt = &disabled
		if _, err := tx.ExecContext(ctx, `UPDATE web_identity_provider_candidates SET state=$3,version=$4,updated_at=$5,disabled_at=$5
			WHERE organization_id=$1 AND provider_id=$2`, candidate.OrganizationID, candidate.ProviderID,
			candidate.State, candidate.Version, authority.RequestedAt); err != nil {
			return fmt.Errorf("rollback identity provider candidate: %w", err)
		}
		binding = providermanagement.Binding{SchemaVersion: providermanagement.SchemaVersion, OrganizationID: candidate.OrganizationID,
			Plane: candidate.Plane, ProviderID: request.ExpectedPreviousProviderID,
			ProviderVersion: request.ExpectedPreviousProviderVersion, Version: binding.Version + 1,
			PreviousProviderID: candidate.ProviderID, PreviousProviderVersion: candidate.Version,
			ActivatedAt: authority.RequestedAt, RollbackExpiresAt: authority.RequestedAt.Add(providermanagement.MaximumRollbackWindow)}
		if _, err := tx.ExecContext(ctx, `UPDATE web_identity_provider_bindings SET provider_id=$3,provider_version=$4,version=$5,
			previous_provider_id=$6,previous_provider_version=$7,activated_at=$8,rollback_expires_at=$9
			WHERE organization_id=$1 AND access_plane=$2`, binding.OrganizationID, binding.Plane, binding.ProviderID,
			binding.ProviderVersion, binding.Version, binding.PreviousProviderID, binding.PreviousProviderVersion,
			binding.ActivatedAt, binding.RollbackExpiresAt); err != nil {
			return fmt.Errorf("rollback identity provider binding: %w", err)
		}
		if err := revokeProviderPlaneSessions(ctx, tx, candidate.OrganizationID, candidate.Plane,
			candidate.ProviderID, request.RequestID, receiptRequest, authority.RequestedAt); err != nil {
			return err
		}
		result = providermanagement.Result{Candidate: candidate, Binding: &binding}
		if err := insertProviderTransition(ctx, tx, candidate.OrganizationID, request.RequestID, candidate.ProviderID,
			candidate.Plane, "ROLLBACK", receiptRequest, result, authority.RequestedAt); err != nil {
			return err
		}
		return insertAudit(ctx, tx, candidate.OrganizationID, "user", authority.Principal.Subject,
			"identity_provider.rolled_back", "identity_provider", candidate.ProviderID,
			map[string]any{"access_plane": candidate.Plane, "provider_version": candidate.Version,
				"binding_version": binding.Version, "restored_provider_id": binding.ProviderID})
	})
	return result, err
}

func marshalProviderTransitionRequest(authority providermanagement.Authority, request any) ([]byte, error) {
	body, err := json.Marshal(struct {
		Authority providerManagementReceiptAuthority `json:"authority"`
		Request   any                                `json:"request"`
	}{providerReceiptAuthority(authority), request})
	if err != nil || len(body) > providermanagement.MaximumRequestBytes {
		return nil, providermanagement.ErrInvalidContract
	}
	return body, nil
}

func loadProviderTransition(ctx context.Context, tx *sql.Tx, organizationID, requestID, action string,
	request []byte) (providermanagement.Result, bool, error) {
	var storedAction string
	var storedRequest, outcome []byte
	err := tx.QueryRowContext(ctx, `SELECT action,request_json,outcome_json FROM web_identity_provider_transitions
		WHERE organization_id=$1 AND request_id=$2`, organizationID, requestID).Scan(&storedAction, &storedRequest, &outcome)
	if errors.Is(err, sql.ErrNoRows) {
		return providermanagement.Result{}, false, nil
	}
	var result providermanagement.Result
	if err != nil || storedAction != action || !jsonEquivalent(storedRequest, request) || json.Unmarshal(outcome, &result) != nil ||
		providermanagement.ValidateCandidate(result.Candidate) != nil || result.Binding == nil ||
		providermanagement.ValidateBinding(*result.Binding) != nil {
		return providermanagement.Result{}, false, providermanagement.ErrConflict
	}
	result.Replayed = true
	return result, true, nil
}

func insertProviderTransition(ctx context.Context, tx *sql.Tx, organizationID, requestID, providerID string,
	plane identityprofile.AccessPlane, action string, request []byte, result providermanagement.Result, at time.Time) error {
	outcome, err := json.Marshal(result)
	if err != nil {
		return providermanagement.ErrInvalidContract
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO web_identity_provider_transitions(organization_id,request_id,provider_id,
		access_plane,schema_version,action,request_json,outcome_json,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		organizationID, requestID, providerID, plane, providermanagement.SchemaVersion, action, request, outcome, at)
	return err
}

func loadProviderBinding(ctx context.Context, tx *sql.Tx, organizationID string,
	expectedVersion uint64) (providermanagement.Binding, error) {
	var binding providermanagement.Binding
	err := tx.QueryRowContext(ctx, `SELECT schema_version,organization_id,access_plane,provider_id,provider_version,version,
		previous_provider_id,previous_provider_version,activated_at,rollback_expires_at FROM web_identity_provider_bindings
		WHERE organization_id=$1 AND version=$2 FOR UPDATE`, organizationID, expectedVersion).Scan(&binding.SchemaVersion,
		&binding.OrganizationID, &binding.Plane, &binding.ProviderID, &binding.ProviderVersion, &binding.Version,
		&binding.PreviousProviderID, &binding.PreviousProviderVersion, &binding.ActivatedAt, &binding.RollbackExpiresAt)
	if err == nil {
		binding.ActivatedAt, binding.RollbackExpiresAt = binding.ActivatedAt.UTC(), binding.RollbackExpiresAt.UTC()
	}
	return binding, err
}

func revokeProviderPlaneSessions(ctx context.Context, tx *sql.Tx, organizationID string, plane identityprofile.AccessPlane,
	providerID, requestID string, request []byte, at time.Time) error {
	digest, err := contentdigest.Compute(request, contentdigest.SHA3_384)
	if err != nil {
		return err
	}
	rolePredicate := `roles_json @> '["organization-admin"]'::jsonb`
	if plane == identityprofile.PlaneUser {
		rolePredicate = `NOT (roles_json @> '["organization-admin"]'::jsonb)`
	}
	_, err = tx.ExecContext(ctx, `UPDATE web_sessions SET state='REVOKED',revoked_at=$1,version=version+1,
		revocation_version=revocation_version+1,last_request_id=$2,last_request_digest=$3,updated_at=$1
		WHERE organization_id=$4 AND provider_id=$5 AND state='ACTIVE' AND `+rolePredicate,
		at, requestID, digest, organizationID, providerID)
	return err
}
