ALTER TABLE policy_profiles
    DROP CONSTRAINT IF EXISTS policy_profiles_tenant_issuer;
ALTER TABLE policy_profiles
    ADD CONSTRAINT policy_profiles_tenant_issuer
    CHECK (issuer_type = 'organization' AND issuer_id = organization_id) NOT VALID;
ALTER TABLE policy_profiles
    VALIDATE CONSTRAINT policy_profiles_tenant_issuer;
