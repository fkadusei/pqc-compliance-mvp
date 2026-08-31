ALTER TABLE web_staged_identity_configurations
    DROP CONSTRAINT web_staged_identity_configurations_pkey;
ALTER TABLE web_staged_identity_configurations
    ADD CONSTRAINT web_staged_identity_configurations_pkey
    PRIMARY KEY (organization_id,provider_config_version);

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
          AND c.provider_config_version=(
              SELECT max(latest.provider_config_version)
              FROM web_staged_identity_configurations latest
              WHERE latest.organization_id=NEW.organization_id
          )
    ) THEN
        RAISE EXCEPTION 'identity proof configuration is unstaged, superseded or substituted' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

COMMENT ON TABLE web_staged_identity_configurations IS
    'Append-only monotonic staged human-identity configurations; only the latest version may produce a new proof set';
