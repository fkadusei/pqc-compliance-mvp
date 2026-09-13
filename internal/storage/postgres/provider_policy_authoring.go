package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	maximumActiveProviderPolicyProposals   = 64
	maximumRetainedProviderPolicyProposals = 4096
)

func (browser *ProviderBrowserStore) ReadProviderChangePolicy(ctx context.Context, session webaccess.OpaqueValue,
	plane identityprofile.AccessPlane, at time.Time) (providermanagement.BrowserChangePolicy, error) {
	if browser == nil || (plane != identityprofile.PlaneAdministration && plane != identityprofile.PlaneUser) ||
		!providerBrowserTime(at) {
		return providermanagement.BrowserChangePolicy{}, providermanagement.ErrInvalidContract
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var policy providermanagement.BrowserChangePolicy
	err := browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		if _, _, err := browser.authorizeCurrent(scoped, tx, session, nil, at); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRowContext(scoped, `SELECT EXISTS(SELECT 1 FROM web_provider_change_policies
			WHERE organization_id=$1 AND access_plane=$2)`, browser.organizationID, plane).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return providermanagement.ErrConflict
		}
		var err error
		policy, err = loadCurrentBrowserChangePolicy(scoped, tx, browser.organizationID, plane, at)
		return err
	})
	if err != nil {
		return providermanagement.BrowserChangePolicy{}, providerBrowserError(err)
	}
	return policy, nil
}

func (browser *ProviderBrowserStore) ListProviderChangePolicyProposals(ctx context.Context, session webaccess.OpaqueValue,
	plane identityprofile.AccessPlane, at time.Time) ([]providermanagement.PolicyProposal, error) {
	if browser == nil || (plane != identityprofile.PlaneAdministration && plane != identityprofile.PlaneUser) ||
		!providerBrowserTime(at) {
		return nil, providermanagement.ErrInvalidContract
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	proposals := []providermanagement.PolicyProposal{}
	err := browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		if _, _, err := browser.authorizeCurrent(scoped, tx, session, nil, at); err != nil {
			return err
		}
		current, err := loadCurrentBrowserChangePolicy(scoped, tx, browser.organizationID, plane, at)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(scoped, providerPolicyProposalSelect+`
				WHERE p.organization_id=$1 AND p.access_plane=$2 AND p.created_at<=$3 AND p.expires_at>$3
				  AND p.current_policy_version=$4 AND p.current_policy_digest=$5
				  AND NOT EXISTS (SELECT 1 FROM web_provider_change_policy_apply_receipts r
				    WHERE r.organization_id=p.organization_id AND r.proposal_id=p.proposal_id)
				  AND NOT EXISTS (SELECT 1 FROM web_provider_change_policy_proposal_withdrawals w
				    WHERE w.organization_id=p.organization_id AND w.proposal_id=p.proposal_id)
				ORDER BY p.created_at,p.proposal_id LIMIT 64`, browser.organizationID, plane, at,
			current.Version, current.Digest)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			proposal, err := scanProviderPolicyProposal(rows)
			if err != nil || proposal.CurrentPolicy.Plane != plane || !proposal.ExpiresAt.After(at) {
				return providermanagement.ErrForbidden
			}
			proposals = append(proposals, proposal)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, providerBrowserError(err)
	}
	return proposals, nil
}

func (browser *ProviderBrowserStore) ListProviderChangePolicyProposalHistory(ctx context.Context,
	session webaccess.OpaqueValue, plane identityprofile.AccessPlane, at time.Time) ([]providermanagement.PolicyProposalView, error) {
	if browser == nil || (plane != identityprofile.PlaneAdministration && plane != identityprofile.PlaneUser) ||
		!providerBrowserTime(at) {
		return nil, providermanagement.ErrInvalidContract
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	history := []providermanagement.PolicyProposalView{}
	err := browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		if _, _, err := browser.authorizeCurrent(scoped, tx, session, nil, at); err != nil {
			return err
		}
		current, err := loadCurrentBrowserChangePolicy(scoped, tx, browser.organizationID, plane, at)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(scoped, `SELECT `+providerPolicyProposalColumns+`,
			EXISTS(SELECT 1 FROM web_provider_change_policy_apply_receipts r
			  WHERE r.organization_id=p.organization_id AND r.proposal_id=p.proposal_id),
			EXISTS(SELECT 1 FROM web_provider_change_policy_proposal_withdrawals w
			  WHERE w.organization_id=p.organization_id AND w.proposal_id=p.proposal_id),
			EXISTS(SELECT 1 FROM web_provider_change_approvals a
			  WHERE a.organization_id=p.organization_id AND a.proposal_id=p.proposal_id
			    AND a.approved_at<=$3 AND a.expires_at>$3)
			FROM web_provider_change_policy_proposals p
			WHERE p.organization_id=$1 AND p.access_plane=$2 AND p.created_at<=$3
			ORDER BY p.created_at DESC,p.proposal_id DESC LIMIT 64`, browser.organizationID, plane, at)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var proposal providermanagement.PolicyProposal
			var applied, withdrawn, approved bool
			destinations := append(providerPolicyProposalScanDestinations(&proposal), &applied, &withdrawn, &approved)
			if err := rows.Scan(destinations...); err != nil || finishProviderPolicyProposal(&proposal) != nil {
				return providermanagement.ErrForbidden
			}
			status := providerPolicyProposalStatus(proposal, current, applied, withdrawn, approved, at)
			view := providermanagement.PolicyProposalView{Proposal: proposal, Status: status}
			if providermanagement.ValidatePolicyProposalView(view) != nil {
				return providermanagement.ErrForbidden
			}
			history = append(history, view)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, providerBrowserError(err)
	}
	return history, nil
}

func (browser *ProviderBrowserStore) ProposeProviderChangePolicy(ctx context.Context, session, csrf webaccess.OpaqueValue,
	request providermanagement.PolicyProposalRequest, at time.Time) (providermanagement.PolicyProposal, error) {
	if browser == nil || providermanagement.ValidatePolicyProposalRequest(request) != nil || !providerBrowserTime(at) {
		return providermanagement.PolicyProposal{}, providermanagement.ErrInvalidContract
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var proposal providermanagement.PolicyProposal
	err := browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		record, authority, err := browser.authorizeCurrent(scoped, tx, session, &csrf, at)
		if err != nil {
			return err
		}
		commandDigest, err := providermanagement.PolicyProposalCommandDigest(request)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(scoped, `SELECT pg_advisory_xact_lock(hashtextextended($1,77001))`, browser.organizationID); err != nil {
			return err
		}
		existing, existingErr := loadProviderPolicyProposal(scoped, tx, browser.organizationID, request.RequestID)
		if existingErr == nil {
			if existing.ActorSubject != authority.Principal.Subject || existing.CommandDigest != commandDigest ||
				existing.CurrentPolicy.Version != request.ExpectedPolicyVersion ||
				existing.CurrentPolicy.Digest != request.ExpectedPolicyDigest || !existing.ExpiresAt.After(at) {
				return providermanagement.ErrConflict
			}
			existing.Replayed = true
			proposal = existing
			return nil
		}
		if !errors.Is(existingErr, sql.ErrNoRows) {
			return existingErr
		}
		current, err := browser.governance.CurrentChangePolicy(scoped, record.DefensiveCopy(), authority, request.Plane, at)
		if err != nil {
			return providermanagement.ErrForbidden
		}
		proposal, err = providermanagement.BuildPolicyProposal(request, current, authority.Principal.Subject, at)
		if err != nil {
			return err
		}
		equivalent, equivalentErr := loadEquivalentActiveProviderPolicyProposal(scoped, tx, browser.organizationID,
			authority.Principal.Subject, proposal.CurrentPolicy.Digest, proposal.ProposedPolicy.Digest, at)
		if equivalentErr == nil {
			equivalent.Replayed = true
			proposal = equivalent
			return nil
		}
		if !errors.Is(equivalentErr, sql.ErrNoRows) {
			return equivalentErr
		}
		var active int
		if err := tx.QueryRowContext(scoped, `SELECT count(*) FROM web_provider_change_policy_proposals p
			WHERE p.organization_id=$1 AND p.current_policy_version=$2 AND p.current_policy_digest=$3
			  AND p.expires_at>$4 AND NOT EXISTS (SELECT 1 FROM web_provider_change_policy_apply_receipts r
			    WHERE r.organization_id=p.organization_id AND r.proposal_id=p.proposal_id)
			  AND NOT EXISTS (SELECT 1 FROM web_provider_change_policy_proposal_withdrawals w
			    WHERE w.organization_id=p.organization_id AND w.proposal_id=p.proposal_id)`, browser.organizationID,
			current.Version, current.Digest, at).Scan(&active); err != nil {
			return err
		}
		if active >= maximumActiveProviderPolicyProposals {
			return providermanagement.ErrUnavailable
		}
		var retained int
		if err := tx.QueryRowContext(scoped, `SELECT count(*) FROM web_provider_change_policy_proposals
			WHERE organization_id=$1`, browser.organizationID).Scan(&retained); err != nil {
			return err
		}
		if retained >= maximumRetainedProviderPolicyProposals {
			return providermanagement.ErrUnavailable
		}
		_, err = tx.ExecContext(scoped, `INSERT INTO web_provider_change_policy_proposals(
			organization_id,proposal_id,schema_version,access_plane,actor_subject,
			current_policy_version,current_policy_digest,current_minimum_strength,current_maximum_authentication_age_seconds,current_require_approval,
			proposed_policy_version,proposed_policy_digest,proposed_minimum_strength,proposed_maximum_authentication_age_seconds,proposed_require_approval,
			command_digest,impact,created_at,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
			proposal.OrganizationID, proposal.ProposalID, proposal.SchemaVersion, proposal.CurrentPolicy.Plane, proposal.ActorSubject,
			proposal.CurrentPolicy.Version, proposal.CurrentPolicy.Digest, proposal.CurrentPolicy.MinimumStrength,
			proposal.CurrentPolicy.MaximumAuthenticationAgeSeconds, proposal.CurrentPolicy.RequireApproval,
			proposal.ProposedPolicy.Version, proposal.ProposedPolicy.Digest, proposal.ProposedPolicy.MinimumStrength,
			proposal.ProposedPolicy.MaximumAuthenticationAgeSeconds, proposal.ProposedPolicy.RequireApproval,
			proposal.CommandDigest, proposal.Impact, proposal.CreatedAt, proposal.ExpiresAt)
		if err != nil {
			return err
		}
		return insertAudit(scoped, tx, browser.organizationID, "user", authority.Principal.Subject,
			"identity_provider.change_policy_proposed", "identity_provider_change_policy_proposal", proposal.ProposalID,
			map[string]any{"access_plane": proposal.CurrentPolicy.Plane, "command_digest": proposal.CommandDigest,
				"current_policy_digest": proposal.CurrentPolicy.Digest, "proposed_policy_digest": proposal.ProposedPolicy.Digest,
				"impact": proposal.Impact})
	})
	if err != nil {
		return providermanagement.PolicyProposal{}, providerBrowserError(err)
	}
	return proposal, nil
}

func (browser *ProviderBrowserStore) ApproveProviderChangePolicy(ctx context.Context, session, csrf webaccess.OpaqueValue,
	request providermanagement.PolicyApprovalRequest, at time.Time) (providermanagement.PolicyApprovalResult, error) {
	if browser == nil || providermanagement.ValidatePolicyApprovalRequest(request) != nil || !providerBrowserTime(at) {
		return providermanagement.PolicyApprovalResult{}, providermanagement.ErrInvalidContract
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var result providermanagement.PolicyApprovalResult
	err := browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		record, authority, err := browser.authorizeCurrent(scoped, tx, session, &csrf, at)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(scoped, `SELECT pg_advisory_xact_lock(hashtextextended($1,77001))`, browser.organizationID); err != nil {
			return err
		}
		proposal, err := loadProviderPolicyProposal(scoped, tx, browser.organizationID, request.ProposalID)
		if err != nil || !proposal.ExpiresAt.After(at) || proposal.ActorSubject == authority.Principal.Subject ||
			proposal.CurrentPolicy.Version != request.ExpectedPolicyVersion || proposal.CurrentPolicy.Digest != request.ExpectedPolicyDigest ||
			proposal.CommandDigest != request.ExpectedCommandDigest {
			return providermanagement.ErrConflict
		}
		closed, err := providerPolicyProposalClosed(scoped, tx, browser.organizationID, proposal.ProposalID)
		if err != nil || closed {
			return providermanagement.ErrConflict
		}
		current, err := browser.governance.CurrentChangePolicy(scoped, record.DefensiveCopy(), authority,
			proposal.CurrentPolicy.Plane, at)
		if err != nil || current.Version != proposal.CurrentPolicy.Version || current.Digest != proposal.CurrentPolicy.Digest ||
			(!current.RequireApproval && !proposal.ProposedPolicy.RequireApproval) {
			return providermanagement.ErrConflict
		}
		existing, existingErr := loadProviderPolicyApprovalByID(scoped, tx, browser.organizationID, request.RequestID)
		if existingErr == nil {
			if existing.ProposalID != proposal.ProposalID || existing.ActorSubject != proposal.ActorSubject ||
				existing.ApproverSubject != authority.Principal.Subject || existing.CommandDigest != proposal.CommandDigest ||
				existing.PolicyDigest != proposal.CurrentPolicy.Digest || !existing.ExpiresAt.After(at) {
				return providermanagement.ErrConflict
			}
			existing.Replayed = true
			result = existing
			return nil
		}
		if !errors.Is(existingErr, sql.ErrNoRows) {
			return existingErr
		}
		result = providermanagement.PolicyApprovalResult{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
			OrganizationID: browser.organizationID, ApprovalID: request.RequestID, ProposalID: proposal.ProposalID, Plane: proposal.CurrentPolicy.Plane,
			ActorSubject: proposal.ActorSubject, ApproverSubject: authority.Principal.Subject,
			CommandDigest: proposal.CommandDigest, PolicyDigest: proposal.CurrentPolicy.Digest,
			ApprovedAt: at, ExpiresAt: at.Add(providermanagement.MaximumPolicyApprovalAge)}
		_, err = tx.ExecContext(scoped, `INSERT INTO web_provider_change_approvals(
			organization_id,approval_id,schema_version,access_plane,actor_subject,approver_subject,
			command_digest,policy_digest,approved_at,expires_at,proposal_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, browser.organizationID, result.ApprovalID,
			result.SchemaVersion, result.Plane, result.ActorSubject, result.ApproverSubject,
			result.CommandDigest, result.PolicyDigest, result.ApprovedAt, result.ExpiresAt, result.ProposalID)
		if err != nil {
			return err
		}
		return insertAudit(scoped, tx, browser.organizationID, "user", authority.Principal.Subject,
			"identity_provider.change_policy_approved", "identity_provider_change_policy_proposal", proposal.ProposalID,
			map[string]any{"access_plane": result.Plane, "command_digest": result.CommandDigest,
				"policy_digest": result.PolicyDigest, "approval_id": result.ApprovalID})
	})
	if err != nil {
		return providermanagement.PolicyApprovalResult{}, providerBrowserError(err)
	}
	return result, nil
}

func (browser *ProviderBrowserStore) ApplyProviderChangePolicy(ctx context.Context, session, csrf webaccess.OpaqueValue,
	request providermanagement.PolicyApplyRequest, at time.Time) (providermanagement.PolicyApplyResult, error) {
	if browser == nil || providermanagement.ValidatePolicyApprovalRequest(request) != nil || !providerBrowserTime(at) {
		return providermanagement.PolicyApplyResult{}, providermanagement.ErrInvalidContract
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var result providermanagement.PolicyApplyResult
	err := browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		record, authority, err := browser.authorizeCurrent(scoped, tx, session, &csrf, at)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(scoped, `SELECT pg_advisory_xact_lock(hashtextextended($1,77001))`, browser.organizationID); err != nil {
			return err
		}
		existing, existingErr := loadProviderPolicyApplyReceipt(scoped, tx, browser.organizationID, request.RequestID)
		if existingErr == nil {
			if existing.ProposalID != request.ProposalID || existing.Policy.Version != request.ExpectedPolicyVersion+1 ||
				existing.PreviousPolicyDigest != request.ExpectedPolicyDigest || existing.Policy.Digest == "" {
				return providermanagement.ErrConflict
			}
			proposal, err := loadProviderPolicyProposal(scoped, tx, browser.organizationID, request.ProposalID)
			if err != nil || proposal.ActorSubject != authority.Principal.Subject || proposal.CommandDigest != request.ExpectedCommandDigest ||
				existing.Policy.Digest != proposal.ProposedPolicy.Digest {
				return providermanagement.ErrConflict
			}
			existing.Replayed = true
			result = existing
			return nil
		}
		if !errors.Is(existingErr, sql.ErrNoRows) {
			return existingErr
		}
		proposal, err := loadProviderPolicyProposal(scoped, tx, browser.organizationID, request.ProposalID)
		if err != nil || proposal.ActorSubject != authority.Principal.Subject || !proposal.ExpiresAt.After(at) ||
			proposal.CurrentPolicy.Version != request.ExpectedPolicyVersion || proposal.CurrentPolicy.Digest != request.ExpectedPolicyDigest ||
			proposal.CommandDigest != request.ExpectedCommandDigest {
			return providermanagement.ErrConflict
		}
		var withdrawn bool
		if err := tx.QueryRowContext(scoped, `SELECT EXISTS(SELECT 1 FROM web_provider_change_policy_proposal_withdrawals
			WHERE organization_id=$1 AND proposal_id=$2)`, browser.organizationID, proposal.ProposalID).Scan(&withdrawn); err != nil || withdrawn {
			return providermanagement.ErrConflict
		}
		current, err := loadCurrentBrowserChangePolicy(scoped, tx, browser.organizationID, proposal.CurrentPolicy.Plane, at)
		if err != nil || current.Version != proposal.CurrentPolicy.Version || current.Digest != proposal.CurrentPolicy.Digest {
			return providermanagement.ErrConflict
		}
		if providermanagement.ValidatePolicySessionRequirements(proposal.ProposedPolicy, record.DefensiveCopy(), at) != nil {
			return providermanagement.ErrForbidden
		}
		requireOptInApproval := proposal.ProposedPolicy.RequireApproval && !current.RequireApproval
		if err := browser.governance.VerifyPolicyReplacement(scoped, record.DefensiveCopy(), authority,
			proposal.CurrentPolicy.Plane, proposal.CommandDigest, requireOptInApproval, at); err != nil {
			return providermanagement.ErrForbidden
		}
		_, err = tx.ExecContext(scoped, `INSERT INTO web_provider_change_policies(
			organization_id,access_plane,version,schema_version,minimum_strength,
			maximum_authentication_age_seconds,require_approval,policy_digest,actor_subject,created_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, browser.organizationID, proposal.ProposedPolicy.Plane,
			proposal.ProposedPolicy.Version, proposal.ProposedPolicy.SchemaVersion, proposal.ProposedPolicy.MinimumStrength,
			proposal.ProposedPolicy.MaximumAuthenticationAgeSeconds, proposal.ProposedPolicy.RequireApproval,
			proposal.ProposedPolicy.Digest, authority.Principal.Subject, at)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(scoped, `INSERT INTO web_provider_change_policy_apply_receipts(
			organization_id,request_id,schema_version,proposal_id,access_plane,actor_subject,command_digest,
			previous_policy_version,previous_policy_digest,policy_version,policy_digest,applied_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, browser.organizationID, request.RequestID,
			providermanagement.PolicyAuthoringSchemaVersion, proposal.ProposalID, proposal.CurrentPolicy.Plane,
			authority.Principal.Subject, proposal.CommandDigest, proposal.CurrentPolicy.Version,
			proposal.CurrentPolicy.Digest, proposal.ProposedPolicy.Version, proposal.ProposedPolicy.Digest, at)
		if err != nil {
			return err
		}
		if err := insertAudit(scoped, tx, browser.organizationID, "user", authority.Principal.Subject,
			"identity_provider.change_policy_applied", "identity_provider_change_policy", string(proposal.CurrentPolicy.Plane),
			map[string]any{"proposal_id": proposal.ProposalID, "previous_policy_digest": proposal.CurrentPolicy.Digest,
				"policy_digest": proposal.ProposedPolicy.Digest, "policy_version": proposal.ProposedPolicy.Version,
				"impact": proposal.Impact}); err != nil {
			return err
		}
		result = providermanagement.PolicyApplyResult{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
			RequestID: request.RequestID, ProposalID: proposal.ProposalID,
			PreviousPolicyDigest: proposal.CurrentPolicy.Digest, Policy: proposal.ProposedPolicy, AppliedAt: at}
		return nil
	})
	if err != nil {
		return providermanagement.PolicyApplyResult{}, providerBrowserError(err)
	}
	return result, nil
}

func (browser *ProviderBrowserStore) WithdrawProviderChangePolicyProposal(ctx context.Context, session,
	csrf webaccess.OpaqueValue, request providermanagement.PolicyWithdrawalRequest,
	at time.Time) (providermanagement.PolicyWithdrawalResult, error) {
	if browser == nil || providermanagement.ValidatePolicyWithdrawalRequest(request) != nil || !providerBrowserTime(at) {
		return providermanagement.PolicyWithdrawalResult{}, providermanagement.ErrInvalidContract
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var result providermanagement.PolicyWithdrawalResult
	err := browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		_, authority, err := browser.authorizeCurrent(scoped, tx, session, &csrf, at)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(scoped, `SELECT pg_advisory_xact_lock(hashtextextended($1,77001))`, browser.organizationID); err != nil {
			return err
		}
		existing, existingErr := loadProviderPolicyWithdrawal(scoped, tx, browser.organizationID, request.RequestID)
		if existingErr == nil {
			proposal, err := loadProviderPolicyProposal(scoped, tx, browser.organizationID, request.ProposalID)
			if err != nil || existing.ProposalID != request.ProposalID || existing.ActorSubject != authority.Principal.Subject ||
				proposal.ActorSubject != authority.Principal.Subject || proposal.CurrentPolicy.Version != request.ExpectedPolicyVersion ||
				proposal.CurrentPolicy.Digest != request.ExpectedPolicyDigest || proposal.CommandDigest != request.ExpectedCommandDigest {
				return providermanagement.ErrConflict
			}
			existing.Replayed = true
			result = existing
			return nil
		}
		if !errors.Is(existingErr, sql.ErrNoRows) {
			return existingErr
		}
		proposal, err := loadProviderPolicyProposal(scoped, tx, browser.organizationID, request.ProposalID)
		if err != nil || proposal.ActorSubject != authority.Principal.Subject || !proposal.ExpiresAt.After(at) ||
			proposal.CurrentPolicy.Version != request.ExpectedPolicyVersion || proposal.CurrentPolicy.Digest != request.ExpectedPolicyDigest ||
			proposal.CommandDigest != request.ExpectedCommandDigest {
			return providermanagement.ErrConflict
		}
		closed, err := providerPolicyProposalClosed(scoped, tx, browser.organizationID, proposal.ProposalID)
		if err != nil || closed {
			return providermanagement.ErrConflict
		}
		result = providermanagement.PolicyWithdrawalResult{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
			OrganizationID: browser.organizationID, RequestID: request.RequestID, ProposalID: proposal.ProposalID,
			ActorSubject: authority.Principal.Subject, WithdrawnAt: at}
		_, err = tx.ExecContext(scoped, `INSERT INTO web_provider_change_policy_proposal_withdrawals(
			organization_id,request_id,schema_version,proposal_id,access_plane,actor_subject,command_digest,
			current_policy_digest,withdrawn_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, browser.organizationID,
			request.RequestID, result.SchemaVersion, proposal.ProposalID, proposal.CurrentPolicy.Plane,
			result.ActorSubject, proposal.CommandDigest, proposal.CurrentPolicy.Digest, at)
		if err != nil {
			return err
		}
		return insertAudit(scoped, tx, browser.organizationID, "user", authority.Principal.Subject,
			"identity_provider.change_policy_proposal_withdrawn", "identity_provider_change_policy_proposal",
			proposal.ProposalID, map[string]any{"request_id": request.RequestID,
				"command_digest": proposal.CommandDigest, "current_policy_digest": proposal.CurrentPolicy.Digest})
	})
	if err != nil {
		return providermanagement.PolicyWithdrawalResult{}, providerBrowserError(err)
	}
	return result, nil
}

func (browser *ProviderBrowserStore) InitializeProviderChangePolicies(ctx context.Context, session, csrf webaccess.OpaqueValue,
	request providermanagement.PolicyInitializationRequest, at time.Time) (providermanagement.PolicyInitializationResult, error) {
	if browser == nil || providermanagement.ValidatePolicyInitializationRequest(request) != nil || !providerBrowserTime(at) {
		return providermanagement.PolicyInitializationResult{}, providermanagement.ErrInvalidContract
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var result providermanagement.PolicyInitializationResult
	err := browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		_, authority, err := browser.authorizeCurrent(scoped, tx, session, &csrf, at)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(scoped, `SELECT pg_advisory_xact_lock(hashtextextended($1,77002))`, browser.organizationID); err != nil {
			return err
		}
		existing, existingErr := loadProviderPolicyInitialization(scoped, tx, browser.organizationID, request.RequestID)
		if existingErr == nil {
			if existing.RequestID != request.RequestID || len(existing.Policies) != 2 {
				return providermanagement.ErrConflict
			}
			existing.Replayed = true
			result = existing
			return nil
		}
		if !errors.Is(existingErr, sql.ErrNoRows) {
			return existingErr
		}
		policies := make([]providermanagement.BrowserChangePolicy, 0, 2)
		inserted := 0
		for _, plane := range []identityprofile.AccessPlane{identityprofile.PlaneAdministration, identityprofile.PlaneUser} {
			var count int
			if err := tx.QueryRowContext(scoped, `SELECT count(*) FROM web_provider_change_policies
				WHERE organization_id=$1 AND access_plane=$2`, browser.organizationID, plane).Scan(&count); err != nil {
				return err
			}
			if count == 0 {
				policy, err := providermanagement.BaselineBrowserChangePolicy(browser.organizationID, plane)
				if err != nil {
					return err
				}
				_, err = tx.ExecContext(scoped, `INSERT INTO web_provider_change_policies(
					organization_id,access_plane,version,schema_version,minimum_strength,
					maximum_authentication_age_seconds,require_approval,policy_digest,actor_subject,created_at)
					VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, browser.organizationID, plane, policy.Version,
					policy.SchemaVersion, policy.MinimumStrength, policy.MaximumAuthenticationAgeSeconds,
					policy.RequireApproval, policy.Digest, authority.Principal.Subject, at)
				if err != nil {
					return err
				}
				if err := insertAudit(scoped, tx, browser.organizationID, "user", authority.Principal.Subject,
					"identity_provider.change_policy_initialized", "identity_provider_change_policy", string(plane),
					map[string]any{"version": policy.Version, "policy_digest": policy.Digest}); err != nil {
					return err
				}
				inserted++
			}
			policy, err := loadCurrentBrowserChangePolicy(scoped, tx, browser.organizationID, plane, at)
			if err != nil {
				return errors.New("diagnostic: load initialized policy: " + err.Error())
			}
			policies = append(policies, policy)
		}
		if inserted == 0 {
			return providermanagement.ErrConflict
		}
		_, err = tx.ExecContext(scoped, `INSERT INTO web_provider_change_policy_initializations(
			organization_id,request_id,schema_version,actor_subject,administration_policy_version,
			administration_policy_digest,user_policy_version,user_policy_digest,initialized_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, browser.organizationID, request.RequestID,
			providermanagement.PolicyAuthoringSchemaVersion, authority.Principal.Subject,
			policies[0].Version, policies[0].Digest, policies[1].Version, policies[1].Digest, at)
		if err != nil {
			return err
		}
		if err := insertAudit(scoped, tx, browser.organizationID, "user", authority.Principal.Subject,
			"identity_provider.change_policy_existing_tenant_initialized", "identity_provider_change_policy", request.RequestID,
			map[string]any{"administration_policy_digest": policies[0].Digest, "user_policy_digest": policies[1].Digest}); err != nil {
			return err
		}
		result = providermanagement.PolicyInitializationResult{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
			RequestID: request.RequestID, Policies: policies, InitializedAt: at}
		return nil
	})
	if err != nil {
		return providermanagement.PolicyInitializationResult{}, providerBrowserError(err)
	}
	return result, nil
}

const providerPolicyProposalColumns = `p.schema_version,p.organization_id,p.proposal_id,p.actor_subject,
	p.access_plane,p.current_policy_version,p.current_minimum_strength,p.current_maximum_authentication_age_seconds,
	p.current_require_approval,p.current_policy_digest,p.proposed_policy_version,p.proposed_minimum_strength,
	p.proposed_maximum_authentication_age_seconds,p.proposed_require_approval,p.proposed_policy_digest,
	p.command_digest,p.impact,p.created_at,p.expires_at`

const providerPolicyProposalSelect = `SELECT ` + providerPolicyProposalColumns + ` FROM web_provider_change_policy_proposals p `

type sqlScanner interface{ Scan(...any) error }

func scanProviderPolicyProposal(row sqlScanner) (providermanagement.PolicyProposal, error) {
	var proposal providermanagement.PolicyProposal
	if err := row.Scan(providerPolicyProposalScanDestinations(&proposal)...); err != nil {
		return providermanagement.PolicyProposal{}, err
	}
	if err := finishProviderPolicyProposal(&proposal); err != nil {
		return providermanagement.PolicyProposal{}, err
	}
	return proposal, nil
}

func providerPolicyProposalScanDestinations(proposal *providermanagement.PolicyProposal) []any {
	proposal.CurrentPolicy.SchemaVersion = providermanagement.SchemaVersion
	proposal.ProposedPolicy.SchemaVersion = providermanagement.SchemaVersion
	return []any{&proposal.SchemaVersion, &proposal.OrganizationID, &proposal.ProposalID, &proposal.ActorSubject,
		&proposal.CurrentPolicy.Plane, &proposal.CurrentPolicy.Version, &proposal.CurrentPolicy.MinimumStrength,
		&proposal.CurrentPolicy.MaximumAuthenticationAgeSeconds, &proposal.CurrentPolicy.RequireApproval,
		&proposal.CurrentPolicy.Digest, &proposal.ProposedPolicy.Version, &proposal.ProposedPolicy.MinimumStrength,
		&proposal.ProposedPolicy.MaximumAuthenticationAgeSeconds, &proposal.ProposedPolicy.RequireApproval,
		&proposal.ProposedPolicy.Digest, &proposal.CommandDigest, &proposal.Impact, &proposal.CreatedAt, &proposal.ExpiresAt}
}

func finishProviderPolicyProposal(proposal *providermanagement.PolicyProposal) error {
	proposal.CurrentPolicy.OrganizationID, proposal.ProposedPolicy.OrganizationID = proposal.OrganizationID, proposal.OrganizationID
	proposal.ProposedPolicy.Plane = proposal.CurrentPolicy.Plane
	proposal.CreatedAt, proposal.ExpiresAt = proposal.CreatedAt.UTC(), proposal.ExpiresAt.UTC()
	if providermanagement.ValidatePolicyProposal(*proposal) != nil {
		return providermanagement.ErrForbidden
	}
	return nil
}

func loadProviderPolicyProposal(ctx context.Context, tx *sql.Tx, organizationID, proposalID string) (providermanagement.PolicyProposal, error) {
	query := providerPolicyProposalSelect + ` WHERE p.organization_id=$1 AND p.proposal_id=$2`
	return scanProviderPolicyProposal(tx.QueryRowContext(ctx, query, organizationID, proposalID))
}

func loadEquivalentActiveProviderPolicyProposal(ctx context.Context, tx *sql.Tx, organizationID, actorSubject,
	currentPolicyDigest, proposedPolicyDigest string, at time.Time) (providermanagement.PolicyProposal, error) {
	return scanProviderPolicyProposal(tx.QueryRowContext(ctx, providerPolicyProposalSelect+`
		WHERE p.organization_id=$1 AND p.actor_subject=$2 AND p.current_policy_digest=$3
		  AND p.proposed_policy_digest=$4 AND p.expires_at>$5
		  AND NOT EXISTS (SELECT 1 FROM web_provider_change_policy_apply_receipts r
		    WHERE r.organization_id=p.organization_id AND r.proposal_id=p.proposal_id)
		  AND NOT EXISTS (SELECT 1 FROM web_provider_change_policy_proposal_withdrawals w
		    WHERE w.organization_id=p.organization_id AND w.proposal_id=p.proposal_id)
		ORDER BY p.created_at,p.proposal_id LIMIT 1`, organizationID, actorSubject, currentPolicyDigest,
		proposedPolicyDigest, at))
}

func providerPolicyProposalClosed(ctx context.Context, tx *sql.Tx, organizationID, proposalID string) (bool, error) {
	var closed bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM web_provider_change_policy_apply_receipts WHERE organization_id=$1 AND proposal_id=$2
		UNION ALL SELECT 1 FROM web_provider_change_policy_proposal_withdrawals WHERE organization_id=$1 AND proposal_id=$2
	)`, organizationID, proposalID).Scan(&closed)
	return closed, err
}

func providerPolicyProposalStatus(proposal providermanagement.PolicyProposal, current providermanagement.BrowserChangePolicy,
	applied, withdrawn, approved bool, at time.Time) providermanagement.PolicyProposalStatus {
	switch {
	case applied:
		return providermanagement.PolicyProposalApplied
	case withdrawn:
		return providermanagement.PolicyProposalWithdrawn
	case !proposal.ExpiresAt.After(at):
		return providermanagement.PolicyProposalExpired
	case proposal.CurrentPolicy.Version != current.Version || proposal.CurrentPolicy.Digest != current.Digest:
		return providermanagement.PolicyProposalSuperseded
	case (current.RequireApproval || proposal.ProposedPolicy.RequireApproval && !current.RequireApproval) && !approved:
		return providermanagement.PolicyProposalAwaitingApproval
	default:
		return providermanagement.PolicyProposalReadyToActivate
	}
}

func loadProviderPolicyWithdrawal(ctx context.Context, tx *sql.Tx, organizationID,
	requestID string) (providermanagement.PolicyWithdrawalResult, error) {
	var result providermanagement.PolicyWithdrawalResult
	err := tx.QueryRowContext(ctx, `SELECT schema_version,organization_id,request_id,proposal_id,actor_subject,withdrawn_at
		FROM web_provider_change_policy_proposal_withdrawals WHERE organization_id=$1 AND request_id=$2`,
		organizationID, requestID).Scan(&result.SchemaVersion, &result.OrganizationID, &result.RequestID,
		&result.ProposalID, &result.ActorSubject, &result.WithdrawnAt)
	result.WithdrawnAt = result.WithdrawnAt.UTC()
	if err == nil && providermanagement.ValidatePolicyWithdrawalResult(result) != nil {
		return providermanagement.PolicyWithdrawalResult{}, providermanagement.ErrForbidden
	}
	return result, err
}

func loadProviderPolicyApprovalByID(ctx context.Context, tx *sql.Tx, organizationID,
	approvalID string) (providermanagement.PolicyApprovalResult, error) {
	var result providermanagement.PolicyApprovalResult
	err := tx.QueryRowContext(ctx, `SELECT organization_id,schema_version,approval_id,proposal_id,access_plane,actor_subject,
		approver_subject,command_digest,policy_digest,approved_at,expires_at FROM web_provider_change_approvals
		WHERE organization_id=$1 AND approval_id=$2`, organizationID, approvalID).Scan(&result.OrganizationID, &result.SchemaVersion,
		&result.ApprovalID, &result.ProposalID, &result.Plane, &result.ActorSubject, &result.ApproverSubject,
		&result.CommandDigest, &result.PolicyDigest, &result.ApprovedAt, &result.ExpiresAt)
	result.ApprovedAt, result.ExpiresAt = result.ApprovedAt.UTC(), result.ExpiresAt.UTC()
	return result, err
}

func loadProviderPolicyApplyReceipt(ctx context.Context, tx *sql.Tx, organizationID,
	requestID string) (providermanagement.PolicyApplyResult, error) {
	var result providermanagement.PolicyApplyResult
	var plane identityprofile.AccessPlane
	err := tx.QueryRowContext(ctx, `SELECT r.schema_version,r.request_id,r.proposal_id,r.previous_policy_digest,
		r.access_plane,r.policy_version,p.schema_version,p.minimum_strength,p.maximum_authentication_age_seconds,
		p.require_approval,r.policy_digest,r.applied_at FROM web_provider_change_policy_apply_receipts r
		JOIN web_provider_change_policies p ON p.organization_id=r.organization_id AND p.access_plane=r.access_plane
		  AND p.version=r.policy_version AND p.policy_digest=r.policy_digest
		WHERE r.organization_id=$1 AND r.request_id=$2`, organizationID, requestID).Scan(&result.SchemaVersion,
		&result.RequestID, &result.ProposalID, &result.PreviousPolicyDigest, &plane, &result.Policy.Version,
		&result.Policy.SchemaVersion, &result.Policy.MinimumStrength, &result.Policy.MaximumAuthenticationAgeSeconds,
		&result.Policy.RequireApproval, &result.Policy.Digest, &result.AppliedAt)
	result.Policy.OrganizationID, result.Policy.Plane = organizationID, plane
	result.AppliedAt = result.AppliedAt.UTC()
	if err == nil && providermanagement.ValidateBrowserChangePolicy(result.Policy) != nil {
		return providermanagement.PolicyApplyResult{}, providermanagement.ErrForbidden
	}
	return result, err
}

func loadProviderPolicyInitialization(ctx context.Context, tx *sql.Tx, organizationID,
	requestID string) (providermanagement.PolicyInitializationResult, error) {
	var result providermanagement.PolicyInitializationResult
	var adminVersion, userVersion uint64
	var adminDigest, userDigest string
	err := tx.QueryRowContext(ctx, `SELECT schema_version,request_id,administration_policy_version,
		administration_policy_digest,user_policy_version,user_policy_digest,initialized_at
		FROM web_provider_change_policy_initializations WHERE organization_id=$1 AND request_id=$2`,
		organizationID, requestID).Scan(&result.SchemaVersion, &result.RequestID, &adminVersion, &adminDigest,
		&userVersion, &userDigest, &result.InitializedAt)
	if err != nil {
		return providermanagement.PolicyInitializationResult{}, err
	}
	for _, item := range []struct {
		plane   identityprofile.AccessPlane
		version uint64
		digest  string
	}{{identityprofile.PlaneAdministration, adminVersion, adminDigest}, {identityprofile.PlaneUser, userVersion, userDigest}} {
		policy, err := loadExactBrowserChangePolicy(ctx, tx, organizationID, item.plane, item.version, item.digest)
		if err != nil {
			return providermanagement.PolicyInitializationResult{}, err
		}
		result.Policies = append(result.Policies, policy)
	}
	result.InitializedAt = result.InitializedAt.UTC()
	return result, nil
}

func loadExactBrowserChangePolicy(ctx context.Context, tx *sql.Tx, organizationID string,
	plane identityprofile.AccessPlane, version uint64, digest string) (providermanagement.BrowserChangePolicy, error) {
	var policy providermanagement.BrowserChangePolicy
	err := tx.QueryRowContext(ctx, `SELECT schema_version,organization_id,access_plane,version,minimum_strength,
		maximum_authentication_age_seconds,require_approval,policy_digest FROM web_provider_change_policies
		WHERE organization_id=$1 AND access_plane=$2 AND version=$3 AND policy_digest=$4`, organizationID, plane,
		version, digest).Scan(&policy.SchemaVersion, &policy.OrganizationID, &policy.Plane, &policy.Version,
		&policy.MinimumStrength, &policy.MaximumAuthenticationAgeSeconds, &policy.RequireApproval, &policy.Digest)
	if err == nil && providermanagement.ValidateBrowserChangePolicy(policy) != nil {
		return providermanagement.BrowserChangePolicy{}, providermanagement.ErrForbidden
	}
	return policy, err
}
