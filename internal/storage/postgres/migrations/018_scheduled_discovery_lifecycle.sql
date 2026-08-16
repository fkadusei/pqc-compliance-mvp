CREATE TABLE IF NOT EXISTS discovery_lifecycle_configs (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 2147483647),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    source_kind text NOT NULL CHECK (source_kind = 'repository-webhook'),
    integration_id text NOT NULL CHECK (integration_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    scope_id text NOT NULL CHECK (scope_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    cadence_seconds bigint NOT NULL CHECK (cadence_seconds BETWEEN 60 AND 2678400),
    stale_after_seconds bigint NOT NULL CHECK (stale_after_seconds >= cadence_seconds AND stale_after_seconds <= 63244800),
    missing_after_seconds bigint NOT NULL CHECK (missing_after_seconds > stale_after_seconds AND missing_after_seconds <= 63244800),
    config_digest text NOT NULL CHECK (config_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    config_json jsonb NOT NULL CHECK (jsonb_typeof(config_json) = 'object'),
    created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, asset_id, version),
    UNIQUE (organization_id, config_digest),
    FOREIGN KEY (organization_id, asset_id) REFERENCES assets(organization_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS discovery_lifecycle_configs_current
    ON discovery_lifecycle_configs (organization_id, asset_id, version DESC);

CREATE TABLE IF NOT EXISTS discovery_lifecycle_events (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    event_digest text NOT NULL CHECK (event_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    config_version bigint NOT NULL,
    state text NOT NULL CHECK (state IN ('AWAITING','CURRENT','STALE','MISSING','RETIRED')),
    reason text NOT NULL CHECK (reason IN (
        'AWAITING_FIRST_OBSERVATION','OBSERVATION_CURRENT','FRESHNESS_EXPIRED',
        'EXPECTED_EVIDENCE_MISSING','ADMINISTRATOR_RETIRED'
    )),
    basis_at timestamptz NOT NULL,
    effective_at timestamptz NOT NULL CHECK (effective_at >= basis_at),
    request_id text CHECK (request_id IS NULL OR request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    retirement_reason_code text CHECK (retirement_reason_code IN ('DECOMMISSIONED','DUPLICATE','REPLACED')),
    event_json jsonb NOT NULL CHECK (jsonb_typeof(event_json) = 'object'),
    recorded_by text NOT NULL CHECK (length(recorded_by) BETWEEN 1 AND 128),
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, event_digest),
    UNIQUE (organization_id, request_id),
    CHECK (
        (state = 'RETIRED' AND reason = 'ADMINISTRATOR_RETIRED' AND request_id IS NOT NULL AND retirement_reason_code IS NOT NULL)
        OR
        (state <> 'RETIRED' AND reason <> 'ADMINISTRATOR_RETIRED' AND request_id IS NULL AND retirement_reason_code IS NULL)
    ),
    FOREIGN KEY (organization_id, asset_id, config_version)
        REFERENCES discovery_lifecycle_configs(organization_id, asset_id, version) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS discovery_lifecycle_events_latest
    ON discovery_lifecycle_events (organization_id, asset_id, recorded_at DESC, effective_at DESC, event_digest DESC);

ALTER TABLE discovery_lifecycle_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE discovery_lifecycle_configs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS discovery_lifecycle_configs_tenant_isolation ON discovery_lifecycle_configs;
CREATE POLICY discovery_lifecycle_configs_tenant_isolation ON discovery_lifecycle_configs
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE discovery_lifecycle_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE discovery_lifecycle_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS discovery_lifecycle_events_tenant_isolation ON discovery_lifecycle_events;
CREATE POLICY discovery_lifecycle_events_tenant_isolation ON discovery_lifecycle_events
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE discovery_scan_dispatches
    DROP CONSTRAINT IF EXISTS discovery_scan_dispatches_rejection_code_check;
ALTER TABLE discovery_scan_dispatches
    ADD CONSTRAINT discovery_scan_dispatches_rejection_code_check
    CHECK (rejection_code IN (
        'CONFIG_NOT_FOUND','CONFIG_DISABLED','TARGET_NOT_AUTHORIZED','ASSET_RETIRED',
        'POLICY_NOT_FOUND','POLICY_INACTIVE','POLICY_INCOMPATIBLE','DUPLICATE_SCAN_JOB',
        'DISPATCH_RETRY_EXHAUSTED'
    ));

GRANT SELECT, INSERT ON discovery_lifecycle_configs, discovery_lifecycle_events TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_lifecycle_configs, discovery_lifecycle_events FROM pqcscan_app;
