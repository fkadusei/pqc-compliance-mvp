CREATE TABLE IF NOT EXISTS web_local_administrator_mutations (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    action text NOT NULL CHECK (action IN ('ADD','DISABLE','REMOVE')),
    actor_account_id text NOT NULL,
    actor_subject text NOT NULL,
    target_account_id text NOT NULL,
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json) = 'object'),
    outcome_json jsonb NOT NULL CHECK (jsonb_typeof(outcome_json) = 'object'),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id),
    FOREIGN KEY (organization_id,actor_account_id) REFERENCES web_local_principals(organization_id,account_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,target_account_id) REFERENCES web_local_principals(organization_id,account_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS web_local_administrator_mutations_target
    ON web_local_administrator_mutations (organization_id,target_account_id,created_at DESC);

ALTER TABLE web_local_administrator_mutations ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_local_administrator_mutations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS web_local_administrator_mutations_tenant_isolation ON web_local_administrator_mutations;
CREATE POLICY web_local_administrator_mutations_tenant_isolation ON web_local_administrator_mutations
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON web_local_administrator_mutations TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_local_administrator_mutations FROM pqcscan_app;

COMMENT ON TABLE web_local_administrator_mutations IS
    'Immutable tenant-scoped idempotency receipts for governed local peer-administrator mutations; password and activation bearer bodies are forbidden';
