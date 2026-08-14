CREATE TABLE IF NOT EXISTS policy_profiles (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    id text NOT NULL CHECK (id ~ '^[a-z0-9][a-z0-9._:-]{0,127}$'),
    version text NOT NULL CHECK (version ~ '^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
    issuer_id text NOT NULL CHECK (issuer_id ~ '^[a-z0-9][a-z0-9._:-]{0,127}$'),
    issuer_type text NOT NULL CHECK (issuer_type IN ('platform', 'regional', 'industry', 'organization')),
    enforcement_mode text NOT NULL CHECK (enforcement_mode IN ('advisory', 'enforced')),
    effective_at timestamptz NOT NULL,
    expires_at timestamptz CHECK (expires_at IS NULL OR expires_at > effective_at),
    digest text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    state text NOT NULL DEFAULT 'REGISTERED' CHECK (state = 'REGISTERED'),
    profile_json jsonb NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, id, version),
    UNIQUE (organization_id, digest)
);

CREATE INDEX IF NOT EXISTS policy_profiles_tenant_effective
    ON policy_profiles (organization_id, effective_at, expires_at, id, version);

ALTER TABLE policy_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_profiles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS policy_profiles_tenant_isolation ON policy_profiles;
CREATE POLICY policy_profiles_tenant_isolation ON policy_profiles
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON policy_profiles TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON policy_profiles FROM pqcscan_app;
