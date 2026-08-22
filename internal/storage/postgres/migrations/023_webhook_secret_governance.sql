CREATE TABLE IF NOT EXISTS webhook_secret_governance_events (
    organization_id text NOT NULL,
    integration_id text NOT NULL CHECK (integration_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    governance_version bigint NOT NULL CHECK (governance_version BETWEEN 1 AND 2147483647),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    state text NOT NULL CHECK (state IN ('ACTIVE','REVOKED')),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    event_digest text NOT NULL CHECK (event_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    event_json jsonb NOT NULL CHECK (jsonb_typeof(event_json) = 'object'),
    active_reference text,
    active_secret_version text,
    active_not_before timestamptz,
    active_not_after timestamptz,
    previous_reference text,
    previous_secret_version text,
    previous_not_before timestamptz,
    previous_not_after timestamptz,
    revocation_reason_code text,
    effective_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL,
    recorded_by text NOT NULL CHECK (recorded_by ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$'),
    PRIMARY KEY (organization_id, integration_id, governance_version),
    UNIQUE (organization_id, request_id),
    UNIQUE (organization_id, event_digest),
    FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE RESTRICT,
    CHECK (effective_at <= recorded_at),
    CHECK (
        (active_reference IS NULL)
        OR
        (length(active_reference) BETWEEN 8 AND 512 AND active_reference !~ '[[:space:]]')
    ),
    CHECK (
        (previous_reference IS NULL)
        OR
        (length(previous_reference) BETWEEN 8 AND 512 AND previous_reference !~ '[[:space:]]')
    ),
    CHECK (active_secret_version IS NULL OR active_secret_version ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    CHECK (previous_secret_version IS NULL OR previous_secret_version ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    CHECK (
        (state = 'ACTIVE'
            AND active_reference IS NOT NULL
            AND active_secret_version IS NOT NULL
            AND active_not_before = effective_at
            AND active_not_after > active_not_before
            AND active_not_after <= active_not_before + interval '366 days'
            AND revocation_reason_code IS NULL)
        OR
        (state = 'REVOKED'
            AND active_reference IS NULL
            AND active_secret_version IS NULL
            AND active_not_before IS NULL
            AND active_not_after IS NULL
            AND previous_reference IS NULL
            AND previous_secret_version IS NULL
            AND previous_not_before IS NULL
            AND previous_not_after IS NULL
            AND revocation_reason_code IN ('COMPROMISED','CUSTODY_UNAVAILABLE','INTEGRATION_DISABLED','OPERATOR_EMERGENCY'))
    ),
    CHECK (
        (previous_reference IS NULL
            AND previous_secret_version IS NULL
            AND previous_not_before IS NULL
            AND previous_not_after IS NULL)
        OR
        (state = 'ACTIVE'
            AND previous_reference IS NOT NULL
            AND previous_secret_version IS NOT NULL
            AND previous_not_before IS NOT NULL
            AND previous_not_after IS NOT NULL
            AND previous_reference <> active_reference
            AND previous_secret_version <> active_secret_version
            AND previous_not_after > active_not_before
            AND previous_not_after <= active_not_before + interval '24 hours'
            AND previous_not_before < previous_not_after
            AND previous_not_after < active_not_after)
    )
);

CREATE INDEX IF NOT EXISTS webhook_secret_governance_current
    ON webhook_secret_governance_events (organization_id, integration_id, governance_version DESC);

CREATE INDEX IF NOT EXISTS webhook_secret_governance_telemetry
    ON webhook_secret_governance_events (organization_id, recorded_at DESC, state);

ALTER TABLE webhook_secret_governance_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_secret_governance_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS webhook_secret_governance_tenant_isolation ON webhook_secret_governance_events;
CREATE POLICY webhook_secret_governance_tenant_isolation ON webhook_secret_governance_events
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON webhook_secret_governance_events TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON webhook_secret_governance_events FROM pqcscan_app;
