ALTER TABLE web_provider_change_approvals
    DROP CONSTRAINT web_provider_change_approvals_organization_id_access_plane_fkey,
    ADD CONSTRAINT web_provider_change_approvals_policy_fkey
        FOREIGN KEY (organization_id,access_plane,policy_digest)
        REFERENCES web_provider_change_policies(organization_id,access_plane,policy_digest) ON DELETE CASCADE;

ALTER TABLE web_provider_change_approvals
    DROP CONSTRAINT web_provider_change_approvals_organization_id_fkey,
    ADD CONSTRAINT web_provider_change_approvals_organization_fkey
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE;

ALTER TABLE web_provider_change_policies
    DROP CONSTRAINT web_provider_change_policies_organization_id_fkey,
    ADD CONSTRAINT web_provider_change_policies_organization_fkey
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE;

COMMENT ON CONSTRAINT web_provider_change_approvals_policy_fkey ON web_provider_change_approvals IS
    'Approval follows only controlled database-administrator policy/organization cleanup; application DELETE remains prohibited';
COMMENT ON CONSTRAINT web_provider_change_policies_organization_fkey ON web_provider_change_policies IS
    'Policy follows only controlled organization cleanup; application DELETE remains prohibited';
