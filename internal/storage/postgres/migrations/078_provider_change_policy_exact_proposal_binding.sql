ALTER TABLE web_provider_change_policy_proposals
    ADD CONSTRAINT web_provider_change_policy_proposals_exact_authority
        UNIQUE (organization_id,proposal_id,access_plane,actor_subject,command_digest,current_policy_digest);

ALTER TABLE web_provider_change_approvals
    DROP CONSTRAINT web_provider_change_approvals_proposal_fkey,
    ADD CONSTRAINT web_provider_change_approvals_exact_proposal_fkey
        FOREIGN KEY (organization_id,proposal_id,access_plane,actor_subject,command_digest,policy_digest)
        REFERENCES web_provider_change_policy_proposals(
            organization_id,proposal_id,access_plane,actor_subject,command_digest,current_policy_digest
        ) ON DELETE CASCADE NOT VALID;

ALTER TABLE web_provider_change_policy_apply_receipts
    DROP CONSTRAINT web_provider_change_policy_apply_receipts_proposal_fkey,
    ADD CONSTRAINT web_provider_change_policy_apply_receipts_exact_proposal_fkey
        FOREIGN KEY (organization_id,proposal_id,access_plane,actor_subject,command_digest,previous_policy_digest)
        REFERENCES web_provider_change_policy_proposals(
            organization_id,proposal_id,access_plane,actor_subject,command_digest,current_policy_digest
        ) ON DELETE CASCADE;

COMMENT ON CONSTRAINT web_provider_change_approvals_exact_proposal_fkey ON web_provider_change_approvals IS
    'New approvals must bind the exact tenant, proposal, plane, actor, command and current policy; pre-C3B null proposal rows remain unusable by production reads';
COMMENT ON CONSTRAINT web_provider_change_policy_apply_receipts_exact_proposal_fkey ON web_provider_change_policy_apply_receipts IS
    'Apply receipts bind the exact immutable proposal authority and cannot substitute actor, plane, command or prior policy';
