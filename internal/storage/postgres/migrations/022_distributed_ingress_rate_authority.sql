CREATE TABLE IF NOT EXISTS discovery_ingress_rate_windows (
    organization_id text NOT NULL,
    integration_id text NOT NULL CHECK (integration_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    window_started_at timestamptz NOT NULL,
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 1 AND 3600),
    request_count integer NOT NULL CHECK (request_count BETWEEN 1 AND 10000),
    last_seen_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, integration_id),
    FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE RESTRICT,
    CHECK (last_seen_at >= window_started_at)
);

ALTER TABLE discovery_ingress_rate_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE discovery_ingress_rate_windows FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS discovery_ingress_rate_windows_tenant_isolation ON discovery_ingress_rate_windows;
CREATE POLICY discovery_ingress_rate_windows_tenant_isolation ON discovery_ingress_rate_windows
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT, UPDATE ON discovery_ingress_rate_windows TO pqcscan_app;
REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_ingress_rate_windows FROM pqcscan_app;
