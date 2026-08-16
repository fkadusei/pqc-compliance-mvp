CREATE TABLE IF NOT EXISTS discovery_dispatch_configs (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 2147483647),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    enabled boolean NOT NULL,
    integration_id text NOT NULL CHECK (integration_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    repository_id text NOT NULL CHECK (
        repository_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$'
        AND position('://' IN repository_id) = 0
        AND position('//' IN repository_id) = 0
        AND position('..' IN repository_id) = 0
        AND right(repository_id, 1) <> '/'
    ),
    repository_ref text NOT NULL CHECK (length(repository_ref) BETWEEN 12 AND 256),
    policy_profile_id text NOT NULL,
    policy_profile_version text NOT NULL,
    ruleset_digest text NOT NULL CHECK (ruleset_digest ~ '^sha256:[0-9a-f]{64}$'),
    execution_mode text NOT NULL CHECK (execution_mode IN ('managed','connector','ci')),
    config_digest text NOT NULL CHECK (config_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    config_json jsonb NOT NULL CHECK (jsonb_typeof(config_json) = 'object'),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, asset_id, version),
    UNIQUE (organization_id, config_digest),
    FOREIGN KEY (organization_id, asset_id) REFERENCES assets(organization_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, policy_profile_id, policy_profile_version)
        REFERENCES policy_profiles(organization_id, id, version) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS discovery_dispatch_configs_current
    ON discovery_dispatch_configs (organization_id, asset_id, version DESC);

CREATE TABLE IF NOT EXISTS discovery_scan_dispatches (
    organization_id text NOT NULL,
    observation_digest text NOT NULL,
    asset_id text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    state text NOT NULL CHECK (state IN ('JOB_CREATED','REJECTED')),
    rejection_code text CHECK (rejection_code IN (
        'CONFIG_NOT_FOUND','CONFIG_DISABLED','TARGET_NOT_AUTHORIZED',
        'POLICY_NOT_FOUND','POLICY_INACTIVE','POLICY_INCOMPATIBLE','DUPLICATE_SCAN_JOB'
    )),
    job_id text,
    dispatch_key text CHECK (dispatch_key IS NULL OR dispatch_key ~ '^sha3-384:[0-9a-f]{96}$'),
    config_version bigint,
    config_digest text CHECK (config_digest IS NULL OR config_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, observation_digest),
    CHECK (
        (state = 'JOB_CREATED' AND rejection_code IS NULL AND job_id IS NOT NULL AND dispatch_key IS NOT NULL AND config_version IS NOT NULL AND config_digest IS NOT NULL)
        OR
        (state = 'REJECTED' AND rejection_code IS NOT NULL AND job_id IS NULL)
    ),
    FOREIGN KEY (organization_id, observation_digest)
        REFERENCES discovery_scan_intents(organization_id, observation_digest) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, asset_id) REFERENCES assets(organization_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, job_id) REFERENCES scan_jobs(organization_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, asset_id, config_version)
        REFERENCES discovery_dispatch_configs(organization_id, asset_id, version) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS discovery_scan_dispatches_job_identity
    ON discovery_scan_dispatches (organization_id, dispatch_key)
    WHERE state = 'JOB_CREATED';

ALTER TABLE discovery_dispatch_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE discovery_dispatch_configs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS discovery_dispatch_configs_tenant_isolation ON discovery_dispatch_configs;
CREATE POLICY discovery_dispatch_configs_tenant_isolation ON discovery_dispatch_configs
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE discovery_scan_dispatches ENABLE ROW LEVEL SECURITY;
ALTER TABLE discovery_scan_dispatches FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS discovery_scan_dispatches_tenant_isolation ON discovery_scan_dispatches;
CREATE POLICY discovery_scan_dispatches_tenant_isolation ON discovery_scan_dispatches
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON discovery_dispatch_configs, discovery_scan_dispatches TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_dispatch_configs, discovery_scan_dispatches FROM pqcscan_app;
