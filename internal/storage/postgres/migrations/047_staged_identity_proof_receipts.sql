CREATE TABLE web_identity_proof_sets (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    proof_set_id text NOT NULL CHECK (proof_set_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    identity_profile text NOT NULL CHECK (identity_profile = 'local_managed_v1'),
    provider_id text NOT NULL CHECK (provider_id = 'local-managed'),
    provider_config_version bigint NOT NULL CHECK (provider_config_version > 0),
    provider_config_digest text NOT NULL CHECK (provider_config_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    group_id text NOT NULL,
    group_version bigint NOT NULL CHECK (group_version > 0),
    membership_version bigint NOT NULL CHECK (membership_version > 0),
    account_id text NOT NULL,
    application_subject text NOT NULL,
    credential_version bigint NOT NULL CHECK (credential_version > 0),
    lifecycle_version bigint NOT NULL CHECK (lifecycle_version > 0),
    revocation_version bigint NOT NULL CHECK (revocation_version > 0),
    authentication_strength text NOT NULL CHECK (authentication_strength = 'AAL1'),
    mfa_profile text NOT NULL CHECK (mfa_profile = 'none'),
    assurance_policy text NOT NULL CHECK (assurance_policy = 'baseline'),
    recovery_profile text NOT NULL CHECK (recovery_profile = 'LOCAL_PEER_ADMINISTRATOR_V1'),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json) = 'object' AND octet_length(request_json::text) <= 16384),
    PRIMARY KEY (organization_id,proof_set_id),
    UNIQUE (organization_id,request_id),
    FOREIGN KEY (organization_id,group_id) REFERENCES web_administrator_groups(organization_id,group_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,account_id,application_subject)
        REFERENCES web_production_local_principals(organization_id,account_id,application_subject) ON DELETE RESTRICT,
    CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '10 minutes')
);

CREATE TABLE web_identity_proof_receipts (
    organization_id text NOT NULL,
    proof_set_id text NOT NULL,
    proof_kind text NOT NULL CHECK (proof_kind IN (
        'PROVIDER_CONFIGURATION','AUTHENTICATION','ADMINISTRATOR_GROUP','ASSURANCE','RECOVERY_READINESS'
    )),
    observed_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,proof_set_id,proof_kind),
    FOREIGN KEY (organization_id,proof_set_id) REFERENCES web_identity_proof_sets(organization_id,proof_set_id) ON DELETE RESTRICT,
    CHECK (expires_at > observed_at)
);

CREATE TABLE web_identity_proof_revocations (
    organization_id text NOT NULL,
    revocation_request_id text NOT NULL CHECK (revocation_request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    proof_set_id text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    reason text NOT NULL CHECK (reason IN ('CONFIGURATION_CHANGED','GROUP_CHANGED','IDENTITY_CHANGED','OPERATOR_REVOKED')),
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json) = 'object' AND octet_length(request_json::text) <= 4096),
    revoked_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,revocation_request_id),
    UNIQUE (organization_id,proof_set_id),
    FOREIGN KEY (organization_id,proof_set_id) REFERENCES web_identity_proof_sets(organization_id,proof_set_id) ON DELETE RESTRICT
);

ALTER TABLE web_identity_proof_sets ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_identity_proof_sets FORCE ROW LEVEL SECURITY;
CREATE POLICY web_identity_proof_sets_tenant_isolation ON web_identity_proof_sets
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE web_identity_proof_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_identity_proof_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_identity_proof_receipts_tenant_isolation ON web_identity_proof_receipts
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE web_identity_proof_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_identity_proof_revocations FORCE ROW LEVEL SECURITY;
CREATE POLICY web_identity_proof_revocations_tenant_isolation ON web_identity_proof_revocations
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON web_identity_proof_sets, web_identity_proof_receipts, web_identity_proof_revocations TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
    ON web_identity_proof_sets, web_identity_proof_receipts, web_identity_proof_revocations FROM pqcscan_app;

COMMENT ON TABLE web_identity_proof_sets IS
    'Immutable staged identity proof authority; credential, token, assertion, cookie, recovery capability and private material bodies are forbidden';
COMMENT ON TABLE web_identity_proof_receipts IS
    'Exactly five bounded proof facts for provider configuration, authentication, administrator group, assurance and recovery readiness';
COMMENT ON TABLE web_identity_proof_revocations IS
    'Append-only fixed-reason invalidation of a staged proof set before production activation';
