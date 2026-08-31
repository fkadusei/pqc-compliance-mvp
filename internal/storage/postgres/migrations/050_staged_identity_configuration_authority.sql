CREATE TABLE web_staged_identity_configurations (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    identity_profile text NOT NULL CHECK (identity_profile = 'local_managed_v1'),
    provider_id text NOT NULL CHECK (provider_id = 'local-managed'),
    provider_config_version bigint NOT NULL CHECK (provider_config_version > 0),
    provider_config_digest text NOT NULL CHECK (provider_config_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    mfa_profile text NOT NULL CHECK (mfa_profile = 'none'),
    assurance_policy text NOT NULL CHECK (assurance_policy = 'baseline'),
    state text NOT NULL CHECK (state = 'IDENTITY_STAGED'),
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json) = 'object' AND octet_length(request_json::text) <= 4096),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id),
    UNIQUE (organization_id,request_id),
    UNIQUE (organization_id,identity_profile,provider_id,provider_config_version,provider_config_digest,mfa_profile,assurance_policy)
);

ALTER TABLE web_identity_proof_sets
    ADD CONSTRAINT web_identity_proof_sets_staged_configuration_fkey
    FOREIGN KEY (organization_id,identity_profile,provider_id,provider_config_version,provider_config_digest,mfa_profile,assurance_policy)
    REFERENCES web_staged_identity_configurations(
        organization_id,identity_profile,provider_id,provider_config_version,provider_config_digest,mfa_profile,assurance_policy
    ) ON DELETE RESTRICT;

CREATE OR REPLACE FUNCTION pqcscan_require_staged_identity_configuration()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM web_staged_identity_configurations c
        WHERE c.organization_id=NEW.organization_id
          AND c.identity_profile=NEW.identity_profile
          AND c.provider_id=NEW.provider_id
          AND c.provider_config_version=NEW.provider_config_version
          AND c.provider_config_digest=NEW.provider_config_digest
          AND c.mfa_profile=NEW.mfa_profile
          AND c.assurance_policy=NEW.assurance_policy
          AND c.state='IDENTITY_STAGED'
    ) THEN
        RAISE EXCEPTION 'identity proof configuration is unstaged or substituted' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER web_identity_proof_sets_staged_configuration
    BEFORE INSERT ON web_identity_proof_sets
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_staged_identity_configuration();

ALTER TABLE web_staged_identity_configurations ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_staged_identity_configurations FORCE ROW LEVEL SECURITY;
CREATE POLICY web_staged_identity_configurations_tenant_isolation ON web_staged_identity_configurations
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON web_staged_identity_configurations TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_staged_identity_configurations FROM pqcscan_app;

COMMENT ON TABLE web_staged_identity_configurations IS
    'One immutable server-governed staged human-identity configuration per organization; endpoints, credentials, tokens, assertions and secret references are outside this proof authority record';
COMMENT ON FUNCTION pqcscan_require_staged_identity_configuration() IS
    'Rejects proof issuance unless its exact profile, provider, version, digest, MFA and assurance were staged first';
