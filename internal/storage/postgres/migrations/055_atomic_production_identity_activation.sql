CREATE TABLE web_production_bootstrap_authorities (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    bootstrap_id text NOT NULL CHECK (bootstrap_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    actor_id text NOT NULL CHECK (actor_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    digest_profile text NOT NULL CHECK (digest_profile = 'opaque-random-sha3-384-v1'),
    digest_purpose text NOT NULL CHECK (digest_purpose = 'local-activation'),
    digest_value text NOT NULL CHECK (digest_value ~ '^[0-9a-f]{96}$'),
    state text NOT NULL CHECK (state IN ('ACTIVE','CONSUMED')),
    version bigint NOT NULL CHECK (version > 0),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,bootstrap_id),
    UNIQUE (organization_id),
    UNIQUE (organization_id,request_id),
    UNIQUE (organization_id,digest_profile,digest_purpose,digest_value),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '30 minutes'),
    CHECK ((state='ACTIVE' AND version=1 AND consumed_at IS NULL)
        OR (state='CONSUMED' AND version=2 AND consumed_at IS NOT NULL AND consumed_at >= created_at))
);

ALTER TABLE web_staged_identity_configurations
    ADD COLUMN activated_at timestamptz;
ALTER TABLE web_staged_identity_configurations
    DROP CONSTRAINT web_staged_identity_configurations_state_check;
ALTER TABLE web_staged_identity_configurations
    ADD CONSTRAINT web_staged_identity_configurations_state_check
    CHECK (state IN ('IDENTITY_STAGED','PRODUCTION_ACTIVE'));
ALTER TABLE web_staged_identity_configurations
    ADD CONSTRAINT web_staged_identity_configurations_activation_check
    CHECK ((state='IDENTITY_STAGED' AND activated_at IS NULL)
        OR (state='PRODUCTION_ACTIVE' AND activated_at IS NOT NULL AND activated_at >= created_at));

CREATE TABLE web_production_identity_activations (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    bootstrap_id text NOT NULL,
    proof_set_id text NOT NULL,
    provider_config_version bigint NOT NULL CHECK (provider_config_version > 0),
    group_id text NOT NULL,
    primary_account_id text NOT NULL,
    recovery_account_id text NOT NULL CHECK (recovery_account_id <> primary_account_id),
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json)='object' AND octet_length(request_json::text) <= 16384),
    outcome_json jsonb NOT NULL CHECK (jsonb_typeof(outcome_json)='object' AND octet_length(outcome_json::text) <= 16384),
    activated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id),
    UNIQUE (organization_id),
    FOREIGN KEY (organization_id,bootstrap_id)
        REFERENCES web_production_bootstrap_authorities(organization_id,bootstrap_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,proof_set_id)
        REFERENCES web_identity_proof_sets(organization_id,proof_set_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,provider_config_version)
        REFERENCES web_staged_identity_configurations(organization_id,provider_config_version) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,group_id)
        REFERENCES web_administrator_groups(organization_id,group_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,primary_account_id)
        REFERENCES web_production_local_accounts(organization_id,account_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,recovery_account_id)
        REFERENCES web_production_local_accounts(organization_id,account_id) ON DELETE RESTRICT
);

ALTER TABLE web_production_bootstrap_authorities ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_bootstrap_authorities FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_bootstrap_authorities_tenant_isolation ON web_production_bootstrap_authorities
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE web_production_identity_activations ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_identity_activations FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_identity_activations_tenant_isolation ON web_production_identity_activations
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON web_production_bootstrap_authorities TO pqcscan_app;
GRANT UPDATE (state,version,consumed_at) ON web_production_bootstrap_authorities TO pqcscan_app;
REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_production_bootstrap_authorities FROM pqcscan_app;

GRANT SELECT, INSERT ON web_production_identity_activations TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_production_identity_activations FROM pqcscan_app;

GRANT UPDATE (state,activated_at) ON web_staged_identity_configurations TO pqcscan_app;
GRANT UPDATE (state,version,activated_at,updated_at) ON web_administrator_groups TO pqcscan_app;
GRANT UPDATE (activated_at) ON web_production_local_accounts TO pqcscan_app;

COMMENT ON TABLE web_production_bootstrap_authorities IS
    'One lifetime installer bootstrap digest per organization; bearer bodies, cookies, passwords and tokens are forbidden';
COMMENT ON TABLE web_production_identity_activations IS
    'One immutable atomic managed-local production activation receipt per organization';
