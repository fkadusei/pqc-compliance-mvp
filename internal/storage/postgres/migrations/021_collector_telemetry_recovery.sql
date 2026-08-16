CREATE TABLE IF NOT EXISTS discovery_collector_run_recoveries (
    organization_id text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    source_run_id text NOT NULL,
    replacement_run_id text NOT NULL,
    requested_by text NOT NULL CHECK (requested_by ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    reason_code text NOT NULL CHECK (reason_code IN ('OPERATOR_RETRY','TRANSIENT_FAILURE','LOST_RESPONSE')),
    state text NOT NULL CHECK (state = 'DISPATCHED'),
    requested_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, request_id),
    UNIQUE (organization_id, source_run_id),
    UNIQUE (organization_id, replacement_run_id),
    FOREIGN KEY (organization_id, source_run_id)
        REFERENCES discovery_collector_run_outcomes(organization_id, run_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, replacement_run_id)
        REFERENCES discovery_collector_run_authorities(organization_id, run_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS discovery_collector_run_recoveries_requested
    ON discovery_collector_run_recoveries (organization_id, requested_at DESC);

ALTER TABLE discovery_collector_run_recoveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE discovery_collector_run_recoveries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS discovery_collector_run_recoveries_tenant_isolation ON discovery_collector_run_recoveries;
CREATE POLICY discovery_collector_run_recoveries_tenant_isolation ON discovery_collector_run_recoveries
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON discovery_collector_run_recoveries TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_collector_run_recoveries FROM pqcscan_app;
