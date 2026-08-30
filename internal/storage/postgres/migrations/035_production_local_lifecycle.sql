CREATE TABLE IF NOT EXISTS web_production_local_lifecycle_receipts (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    action text NOT NULL CHECK (action IN ('DISABLE','REMOVE')),
    actor_account_id text NOT NULL,
    actor_subject text NOT NULL,
    target_account_id text NOT NULL,
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json) = 'object'),
    outcome_json jsonb NOT NULL CHECK (jsonb_typeof(outcome_json) = 'object'),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id),
    FOREIGN KEY (organization_id,actor_account_id) REFERENCES web_production_local_principals(organization_id,account_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,target_account_id) REFERENCES web_production_local_principals(organization_id,account_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS web_production_local_lifecycle_receipts_target
    ON web_production_local_lifecycle_receipts (organization_id,target_account_id,created_at DESC);

ALTER TABLE web_production_local_lifecycle_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_local_lifecycle_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_local_lifecycle_receipts_tenant_isolation ON web_production_local_lifecycle_receipts
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON web_production_local_lifecycle_receipts TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_production_local_lifecycle_receipts FROM pqcscan_app;

GRANT UPDATE (state,credential_version,lifecycle_version,verifier_profile,password_policy_version,
    blocklist_profile_version,blocklist_version,blocklist_content_digest,verifier_salt,verifier_digest,
    verifier_memory_kib,verifier_iterations,verifier_parallelism,verifier_key_bytes,login_failures,
    login_window_started_at,blocked_until,removed_at,updated_at)
    ON web_production_local_accounts TO pqcscan_app;
GRANT UPDATE (revocation_version) ON web_production_local_principals TO pqcscan_app;

COMMENT ON TABLE web_production_local_lifecycle_receipts IS
    'Immutable tenant-scoped idempotency receipts for production local disable/remove; password, recovery and verifier bodies are forbidden';
