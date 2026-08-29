CREATE TABLE IF NOT EXISTS platform_component_heartbeats (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    component_type text NOT NULL CHECK (component_type IN ('worker','collector')),
    component_id text NOT NULL CHECK (component_id ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$'),
    last_seen_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,component_type,component_id)
);

CREATE INDEX IF NOT EXISTS platform_component_heartbeats_freshness
    ON platform_component_heartbeats (component_type,last_seen_at DESC);

ALTER TABLE platform_component_heartbeats ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform_component_heartbeats FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS platform_component_heartbeats_tenant_isolation ON platform_component_heartbeats;
CREATE POLICY platform_component_heartbeats_tenant_isolation ON platform_component_heartbeats
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT, UPDATE ON platform_component_heartbeats TO pqcscan_app;
REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON platform_component_heartbeats FROM pqcscan_app;

CREATE OR REPLACE FUNCTION pqcscan_platform_component_freshness()
RETURNS TABLE(component_type text,last_seen_at timestamptz)
LANGUAGE sql SECURITY DEFINER STABLE SET search_path = pg_catalog AS $$
    SELECT heartbeat.component_type,max(heartbeat.last_seen_at)
    FROM public.platform_component_heartbeats AS heartbeat
    GROUP BY heartbeat.component_type
$$;
REVOKE ALL ON FUNCTION pqcscan_platform_component_freshness() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pqcscan_platform_component_freshness() TO pqcscan_app;

COMMENT ON TABLE platform_component_heartbeats IS
    'Server-received workload contact metadata only; no token, secret, customer evidence, job, repository, or private-key body is permitted';
COMMENT ON FUNCTION pqcscan_platform_component_freshness() IS
    'Tenant-free fixed aggregate returning only component type and latest server receipt time; no organization, workload identity, or count';
