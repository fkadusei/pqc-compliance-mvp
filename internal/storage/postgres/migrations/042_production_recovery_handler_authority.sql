CREATE TABLE web_production_recovery_authorities (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    actor_account_id text NOT NULL,
    actor_subject text NOT NULL CHECK (actor_subject ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,255}$'),
    expected_actor_credential_version bigint NOT NULL CHECK (expected_actor_credential_version > 0),
    expected_actor_lifecycle_version bigint NOT NULL CHECK (expected_actor_lifecycle_version > 0),
    expected_actor_revocation_version bigint NOT NULL CHECK (expected_actor_revocation_version > 0),
    target_account_id text NOT NULL,
    expected_target_lifecycle_version bigint NOT NULL CHECK (expected_target_lifecycle_version > 0),
    requested_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id),
    FOREIGN KEY (organization_id,actor_account_id) REFERENCES web_production_local_accounts(organization_id,account_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,target_account_id) REFERENCES web_production_local_accounts(organization_id,account_id) ON DELETE RESTRICT,
    CHECK (actor_account_id <> target_account_id)
);

CREATE TABLE web_production_recovery_forms (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    form_profile text NOT NULL CHECK (form_profile = 'opaque-random-sha3-384-v1'),
    form_purpose text NOT NULL CHECK (form_purpose = 'local-form'),
    form_digest text NOT NULL CHECK (form_digest ~ '^[0-9a-f]{96}$'),
    binding_profile text NOT NULL CHECK (binding_profile = 'opaque-random-sha3-384-v1'),
    binding_purpose text NOT NULL CHECK (binding_purpose = 'login-binding'),
    binding_digest text NOT NULL CHECK (binding_digest ~ '^[0-9a-f]{96}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    kind text NOT NULL CHECK (kind IN ('RECOVERY_BEGIN','RECOVERY_COMPLETE')),
    request_id text,
    recovery_request_id text,
    completion_request_id text,
    session_profile text,
    session_purpose text,
    session_digest text,
    expected_actor_credential_version bigint,
    expected_actor_lifecycle_version bigint,
    expected_actor_revocation_version bigint,
    target_account_id text,
    expected_target_lifecycle_version bigint,
    account_id text,
    username text,
    expected_credential_version bigint,
    expected_lifecycle_version bigint,
    expected_revocation_version bigint,
    requested_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (organization_id,form_profile,form_purpose,form_digest),
    UNIQUE (form_profile,form_purpose,form_digest),
    FOREIGN KEY (organization_id,target_account_id) REFERENCES web_production_local_accounts(organization_id,account_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,account_id) REFERENCES web_production_local_accounts(organization_id,account_id) ON DELETE RESTRICT,
    CHECK (requested_at < expires_at AND expires_at <= requested_at + interval '10 minutes'),
    CHECK (consumed_at IS NULL OR consumed_at >= requested_at),
    CHECK (
        (kind = 'RECOVERY_BEGIN'
            AND request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$'
            AND recovery_request_id IS NULL AND completion_request_id IS NULL
            AND session_profile = 'opaque-random-sha3-384-v1' AND session_purpose = 'session'
            AND session_digest ~ '^[0-9a-f]{96}$'
            AND expected_actor_credential_version > 0 AND expected_actor_lifecycle_version > 0
            AND expected_actor_revocation_version > 0 AND target_account_id IS NOT NULL
            AND expected_target_lifecycle_version > 0 AND account_id IS NULL AND username IS NULL
            AND expected_credential_version IS NULL AND expected_lifecycle_version IS NULL
            AND expected_revocation_version IS NULL)
        OR
        (kind = 'RECOVERY_COMPLETE'
            AND request_id IS NULL AND recovery_request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$'
            AND completion_request_id = 'complete:' || recovery_request_id
            AND session_profile IS NULL AND session_purpose IS NULL AND session_digest IS NULL
            AND expected_actor_credential_version IS NULL AND expected_actor_lifecycle_version IS NULL
            AND expected_actor_revocation_version IS NULL AND target_account_id IS NULL
            AND expected_target_lifecycle_version IS NULL AND account_id IS NOT NULL
            AND username ~ '^[a-z0-9][a-z0-9._@-]{2,63}$'
            AND expected_credential_version > 0 AND expected_lifecycle_version > 0
            AND expected_revocation_version > 0)
    )
);

CREATE INDEX web_production_recovery_forms_active
    ON web_production_recovery_forms (organization_id,expires_at) WHERE consumed_at IS NULL;

ALTER TABLE web_production_recovery_authorities ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_recovery_authorities FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_recovery_authorities_tenant_isolation ON web_production_recovery_authorities
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE web_production_recovery_forms ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_recovery_forms FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_recovery_forms_tenant_isolation ON web_production_recovery_forms
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT,INSERT ON web_production_recovery_authorities,web_production_recovery_forms TO pqcscan_app;
GRANT UPDATE(consumed_at) ON web_production_recovery_forms TO pqcscan_app;
REVOKE UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_production_recovery_authorities FROM pqcscan_app;
REVOKE DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_production_recovery_forms FROM pqcscan_app;

COMMENT ON TABLE web_production_recovery_authorities IS
    'Safe server-authored managed-local recovery authority; recovery bearers, passwords, cookies, file paths and raw request bodies are forbidden';
COMMENT ON TABLE web_production_recovery_forms IS
    'One-use production recovery form and binding digests plus safe authority only; bearer cookies and password/recovery bodies are forbidden';
