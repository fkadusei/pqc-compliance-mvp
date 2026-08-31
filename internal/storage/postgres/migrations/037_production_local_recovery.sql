ALTER TABLE web_production_local_accounts
    ADD COLUMN recovery_profile text,
    ADD COLUMN recovery_purpose text,
    ADD COLUMN recovery_digest text,
    ADD COLUMN recovery_expires_at timestamptz,
    ADD COLUMN recovery_failures integer NOT NULL DEFAULT 0 CHECK (recovery_failures BETWEEN 0 AND 10),
    ADD COLUMN recovery_return_state text;

ALTER TABLE web_production_local_accounts DROP CONSTRAINT web_production_local_accounts_state_check;
ALTER TABLE web_production_local_accounts ADD CONSTRAINT web_production_local_accounts_state_check
    CHECK (state IN ('STAGED','ACTIVE','DISABLED','RECOVERY_PENDING','REMOVED'));
ALTER TABLE web_production_local_accounts DROP CONSTRAINT web_production_local_accounts_check;
ALTER TABLE web_production_local_accounts ADD CONSTRAINT web_production_local_accounts_check CHECK (
    (state IN ('STAGED','ACTIVE','DISABLED','RECOVERY_PENDING')
        AND verifier_profile = 'argon2id-rfc9106-production-v1'
        AND password_policy_version = 'nist-sp800-63b-4-single-factor-v1'
        AND blocklist_profile_version = 'normalized-exact-blocklist-v1'
        AND blocklist_version ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'
        AND blocklist_content_digest ~ '^sha3-384:[0-9a-f]{96}$'
        AND octet_length(verifier_salt) = 16 AND octet_length(verifier_digest) = 32
        AND verifier_memory_kib = 65536 AND verifier_iterations = 3 AND verifier_parallelism = 4 AND verifier_key_bytes = 32
        AND removed_at IS NULL)
    OR
    (state = 'REMOVED' AND verifier_profile IS NULL AND password_policy_version IS NULL
        AND blocklist_profile_version IS NULL AND blocklist_version IS NULL AND blocklist_content_digest IS NULL
        AND verifier_salt IS NULL AND verifier_digest IS NULL AND verifier_memory_kib IS NULL
        AND verifier_iterations IS NULL AND verifier_parallelism IS NULL AND verifier_key_bytes IS NULL
        AND removed_at IS NOT NULL)
);
ALTER TABLE web_production_local_accounts DROP CONSTRAINT web_production_local_accounts_check1;
ALTER TABLE web_production_local_accounts ADD CONSTRAINT web_production_local_accounts_activation_check
    CHECK ((state = 'STAGED' AND activated_at IS NULL) OR (state IN ('ACTIVE','DISABLED','RECOVERY_PENDING','REMOVED') AND activated_at IS NOT NULL));
ALTER TABLE web_production_local_accounts ADD CONSTRAINT web_production_local_accounts_recovery_check CHECK (
    (state = 'RECOVERY_PENDING' AND recovery_profile = 'opaque-random-sha3-384-v1'
        AND recovery_purpose = 'local-recovery' AND recovery_digest ~ '^[0-9a-f]{96}$'
        AND recovery_expires_at IS NOT NULL AND recovery_return_state IN ('ACTIVE','DISABLED'))
    OR
    (state <> 'RECOVERY_PENDING' AND recovery_profile IS NULL AND recovery_purpose IS NULL
        AND recovery_digest IS NULL AND recovery_expires_at IS NULL AND recovery_return_state IS NULL AND recovery_failures = 0)
);

CREATE UNIQUE INDEX web_production_local_accounts_recovery_digest_key
    ON web_production_local_accounts (organization_id,recovery_digest) WHERE recovery_digest IS NOT NULL;

CREATE TABLE IF NOT EXISTS web_production_local_recovery_receipts (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    action text NOT NULL CHECK (action IN ('RECOVERY_BEGIN','RECOVERY_COMPLETE')),
    actor_account_id text,
    actor_subject text,
    target_account_id text NOT NULL,
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json) = 'object'),
    outcome_json jsonb NOT NULL CHECK (jsonb_typeof(outcome_json) = 'object'),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id),
    FOREIGN KEY (organization_id,actor_account_id) REFERENCES web_production_local_principals(organization_id,account_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,target_account_id) REFERENCES web_production_local_principals(organization_id,account_id) ON DELETE RESTRICT
);

ALTER TABLE web_production_local_recovery_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_local_recovery_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_local_recovery_receipts_tenant_isolation ON web_production_local_recovery_receipts
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON web_production_local_recovery_receipts TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_production_local_recovery_receipts FROM pqcscan_app;
GRANT UPDATE (recovery_profile,recovery_purpose,recovery_digest,recovery_expires_at,recovery_failures,recovery_return_state)
    ON web_production_local_accounts TO pqcscan_app;

COMMENT ON TABLE web_production_local_recovery_receipts IS
    'Immutable tenant-scoped production recovery receipts; recovery bearer and password/verifier bodies are forbidden';
