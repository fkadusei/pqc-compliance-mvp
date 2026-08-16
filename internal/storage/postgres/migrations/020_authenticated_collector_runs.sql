CREATE TABLE IF NOT EXISTS discovery_collector_run_authorities (
    organization_id text NOT NULL,
    run_id text NOT NULL CHECK (run_id ~ '^run-[0-9a-f]{32}$'),
    collector_id text NOT NULL CHECK (collector_id ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$'),
    asset_id text NOT NULL,
    lifecycle_config_version bigint NOT NULL,
    integration_id text NOT NULL CHECK (integration_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    scope_id text NOT NULL CHECK (scope_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    repository_id text NOT NULL CHECK (length(repository_id) BETWEEN 1 AND 256),
    repository_ref text NOT NULL CHECK (length(repository_ref) BETWEEN 12 AND 256),
    authorized_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > authorized_at AND expires_at <= authorized_at + interval '1 hour'),
    authority_json jsonb NOT NULL CHECK (jsonb_typeof(authority_json) = 'object'),
    PRIMARY KEY (organization_id, run_id),
    FOREIGN KEY (organization_id, asset_id, lifecycle_config_version)
        REFERENCES discovery_lifecycle_configs(organization_id, asset_id, version) ON DELETE RESTRICT
);

ALTER TABLE audit_events
    DROP CONSTRAINT audit_events_actor_type_check,
    ADD CONSTRAINT audit_events_actor_type_check CHECK (
        actor_type IN ('user', 'runner', 'credential_broker', 'repository_collector', 'system')
    );

CREATE INDEX IF NOT EXISTS discovery_collector_run_authorities_schedule
    ON discovery_collector_run_authorities (organization_id, asset_id, authorized_at DESC);

CREATE TABLE IF NOT EXISTS discovery_collector_run_outcomes (
    organization_id text NOT NULL,
    run_id text NOT NULL,
    collector_id text NOT NULL CHECK (collector_id ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    coverage_state text NOT NULL CHECK (coverage_state IN ('COMPLETE','FAILED')),
    expected_targets integer NOT NULL CHECK (expected_targets = 1),
    observed_targets integer NOT NULL CHECK (observed_targets BETWEEN 0 AND expected_targets),
    failure_code text CHECK (failure_code IN (
        'CANCELLED','AUTHORITY_REJECTED','PROVIDER_UNAVAILABLE','PROVIDER_STATE_REJECTED',
        'AUTHORITY_EXPIRED','OBSERVATION_REJECTED','INTAKE_UNAVAILABLE','RUNNER_UNAVAILABLE'
    )),
    completed_at timestamptz NOT NULL,
    outcome_json jsonb NOT NULL CHECK (jsonb_typeof(outcome_json) = 'object'),
    PRIMARY KEY (organization_id, run_id),
    FOREIGN KEY (organization_id, run_id)
        REFERENCES discovery_collector_run_authorities(organization_id, run_id) ON DELETE RESTRICT,
    CHECK (
        (coverage_state = 'COMPLETE' AND observed_targets = 1 AND failure_code IS NULL)
        OR
        (coverage_state = 'FAILED' AND observed_targets = 0 AND failure_code IS NOT NULL)
    )
);

ALTER TABLE discovery_collector_run_authorities ENABLE ROW LEVEL SECURITY;
ALTER TABLE discovery_collector_run_authorities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS discovery_collector_run_authorities_tenant_isolation ON discovery_collector_run_authorities;
CREATE POLICY discovery_collector_run_authorities_tenant_isolation ON discovery_collector_run_authorities
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE discovery_collector_run_outcomes ENABLE ROW LEVEL SECURITY;
ALTER TABLE discovery_collector_run_outcomes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS discovery_collector_run_outcomes_tenant_isolation ON discovery_collector_run_outcomes;
CREATE POLICY discovery_collector_run_outcomes_tenant_isolation ON discovery_collector_run_outcomes
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON discovery_collector_run_authorities, discovery_collector_run_outcomes TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_collector_run_authorities, discovery_collector_run_outcomes FROM pqcscan_app;
