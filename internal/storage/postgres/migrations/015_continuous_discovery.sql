CREATE TABLE IF NOT EXISTS asset_observations (
    organization_id text NOT NULL,
    integration_id text NOT NULL CHECK (integration_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    delivery_id text NOT NULL CHECK (delivery_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    observation_id text NOT NULL CHECK (observation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    asset_id text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    source_kind text NOT NULL CHECK (source_kind = 'repository-webhook'),
    target_kind text NOT NULL CHECK (target_kind = 'repository'),
    repository_id text NOT NULL CHECK (length(repository_id) BETWEEN 1 AND 256),
    repository_ref text NOT NULL CHECK (length(repository_ref) BETWEEN 1 AND 256),
    commit_sha text NOT NULL CHECK (commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    observed_at timestamptz NOT NULL,
    accepted_at timestamptz NOT NULL,
    observation_digest text NOT NULL CHECK (observation_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    state_digest text NOT NULL CHECK (state_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    lifecycle text NOT NULL CHECK (lifecycle IN ('NEW','CHANGED','UNCHANGED')),
    normalized_json jsonb NOT NULL CHECK (jsonb_typeof(normalized_json) = 'object'),
    PRIMARY KEY (organization_id, integration_id, delivery_id),
    UNIQUE (organization_id, observation_digest),
    FOREIGN KEY (organization_id, asset_id) REFERENCES assets(organization_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS asset_observations_latest
    ON asset_observations (organization_id, asset_id, observed_at DESC, accepted_at DESC, observation_digest DESC);

CREATE TABLE IF NOT EXISTS discovery_scan_intents (
    organization_id text NOT NULL,
    observation_digest text NOT NULL,
    asset_id text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    state_digest text NOT NULL CHECK (state_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    reason text NOT NULL CHECK (reason IN ('NEW','CHANGED')),
    state text NOT NULL DEFAULT 'PENDING' CHECK (state = 'PENDING'),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, observation_digest),
    FOREIGN KEY (organization_id, observation_digest)
        REFERENCES asset_observations(organization_id, observation_digest) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, asset_id)
        REFERENCES assets(organization_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS discovery_scan_intents_pending
    ON discovery_scan_intents (organization_id, created_at, observation_digest)
    WHERE state = 'PENDING';

ALTER TABLE asset_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE asset_observations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS asset_observations_tenant_isolation ON asset_observations;
CREATE POLICY asset_observations_tenant_isolation ON asset_observations
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE discovery_scan_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE discovery_scan_intents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS discovery_scan_intents_tenant_isolation ON discovery_scan_intents;
CREATE POLICY discovery_scan_intents_tenant_isolation ON discovery_scan_intents
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON asset_observations, discovery_scan_intents TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON asset_observations, discovery_scan_intents FROM pqcscan_app;
