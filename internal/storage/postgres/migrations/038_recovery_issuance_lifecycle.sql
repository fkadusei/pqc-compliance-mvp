CREATE TABLE recovery_issuances (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    account_id text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    state text NOT NULL CHECK (state IN ('AUTHORIZED','FILE_PUBLISHED','RECOVERY_ACTIVATED','RETRIEVED','DELETED','CLOSED')),
    version bigint NOT NULL CHECK (version > 0),
    outcome text CHECK (outcome IN ('SUCCESS','FAILED','EXPIRED')),
    expires_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id),
    CHECK ((state='CLOSED' AND outcome IS NOT NULL) OR (state<>'CLOSED' AND outcome IS NULL))
);
CREATE TABLE recovery_issuance_events (
    organization_id text NOT NULL,
    request_id text NOT NULL,
    version bigint NOT NULL CHECK (version > 0),
    from_state text,
    to_state text NOT NULL,
    outcome text,
    occurred_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id,version),
    FOREIGN KEY (organization_id,request_id) REFERENCES recovery_issuances(organization_id,request_id) ON DELETE RESTRICT
);
ALTER TABLE recovery_issuances ENABLE ROW LEVEL SECURITY; ALTER TABLE recovery_issuances FORCE ROW LEVEL SECURITY;
CREATE POLICY recovery_issuances_rls ON recovery_issuances USING (organization_id=nullif(current_setting('app.organization_id',true),'')) WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));
ALTER TABLE recovery_issuance_events ENABLE ROW LEVEL SECURITY; ALTER TABLE recovery_issuance_events FORCE ROW LEVEL SECURITY;
CREATE POLICY recovery_issuance_events_rls ON recovery_issuance_events USING (organization_id=nullif(current_setting('app.organization_id',true),'')) WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));
GRANT SELECT,INSERT ON recovery_issuances,recovery_issuance_events TO pqcscan_app;
GRANT UPDATE(state,version,outcome,updated_at) ON recovery_issuances TO pqcscan_app;
REVOKE DELETE,TRUNCATE,REFERENCES,TRIGGER ON recovery_issuances,recovery_issuance_events FROM pqcscan_app;
COMMENT ON TABLE recovery_issuances IS 'Bearer-free crash-consistent recovery issuance authority';
