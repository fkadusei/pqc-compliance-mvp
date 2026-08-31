CREATE TABLE IF NOT EXISTS web_production_local_accounts (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    account_id text NOT NULL CHECK (account_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    username text NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._@-]{2,63}$'),
    state text NOT NULL CHECK (state IN ('STAGED','ACTIVE','DISABLED','REMOVED')),
    verifier_profile text,
    password_policy_version text,
    blocklist_profile_version text,
    blocklist_version text,
    blocklist_content_digest text,
    verifier_salt bytea,
    verifier_digest bytea,
    verifier_memory_kib integer,
    verifier_iterations integer,
    verifier_parallelism integer,
    verifier_key_bytes integer,
    credential_version bigint NOT NULL CHECK (credential_version > 0),
    lifecycle_version bigint NOT NULL CHECK (lifecycle_version > 0),
    login_failures integer NOT NULL DEFAULT 0 CHECK (login_failures BETWEEN 0 AND 5),
    login_window_started_at timestamptz,
    blocked_until timestamptz,
    staged_at timestamptz NOT NULL,
    activated_at timestamptz,
    removed_at timestamptz,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,account_id),
    UNIQUE (account_id),
    UNIQUE (organization_id,username),
    CHECK (
        (state IN ('STAGED','ACTIVE','DISABLED')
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
    ),
    CHECK ((state = 'STAGED' AND activated_at IS NULL) OR (state IN ('ACTIVE','DISABLED','REMOVED') AND activated_at IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS web_production_local_principals (
    organization_id text NOT NULL,
    account_id text NOT NULL,
    application_subject text NOT NULL CHECK (application_subject ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,255}$'),
    roles_json jsonb NOT NULL CHECK (jsonb_typeof(roles_json) = 'array' AND jsonb_array_length(roles_json) BETWEEN 1 AND 6),
    revocation_version bigint NOT NULL CHECK (revocation_version > 0),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,account_id),
    UNIQUE (organization_id,application_subject),
    FOREIGN KEY (organization_id,account_id) REFERENCES web_production_local_accounts(organization_id,account_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS web_production_local_login_sources (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    source_digest text NOT NULL CHECK (source_digest ~ '^[0-9a-f]{96}$'),
    failures integer NOT NULL CHECK (failures BETWEEN 0 AND 20),
    window_started_at timestamptz NOT NULL,
    blocked_until timestamptz,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,source_digest)
);

CREATE INDEX IF NOT EXISTS web_production_local_accounts_state_lookup
    ON web_production_local_accounts (organization_id,state,username);

ALTER TABLE web_production_local_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_local_accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_local_accounts_tenant_isolation ON web_production_local_accounts
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE web_production_local_principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_local_principals FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_local_principals_tenant_isolation ON web_production_local_principals
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE web_production_local_login_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_local_login_sources FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_local_login_sources_tenant_isolation ON web_production_local_login_sources
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT, UPDATE ON web_production_local_accounts, web_production_local_login_sources TO pqcscan_app;
REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_production_local_accounts, web_production_local_login_sources FROM pqcscan_app;
GRANT SELECT, INSERT ON web_production_local_principals TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_production_local_principals FROM pqcscan_app;

COMMENT ON TABLE web_production_local_accounts IS
    'Production-managed local identity staging and verifier state; password bodies and evaluation verifier material are forbidden';
COMMENT ON TABLE web_production_local_principals IS
    'Immutable production local account to governed application subject and role mapping';
COMMENT ON TABLE web_production_local_login_sources IS
    'Privacy-minimized production local source throttling; raw addresses and usernames are forbidden';
