CREATE TABLE IF NOT EXISTS web_sessions (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    digest_profile text NOT NULL CHECK (digest_profile = 'opaque-random-sha3-384-v1'),
    digest_purpose text NOT NULL CHECK (digest_purpose = 'session'),
    digest_value text NOT NULL CHECK (digest_value ~ '^[0-9a-f]{96}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    provider_id text NOT NULL CHECK (provider_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$'),
    provider_session_profile text,
    provider_session_purpose text,
    provider_session_value text,
    subject text NOT NULL CHECK (subject ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,255}$'),
    roles_json jsonb NOT NULL CHECK (jsonb_typeof(roles_json) = 'array' AND jsonb_array_length(roles_json) BETWEEN 1 AND 6),
    strength text NOT NULL CHECK (strength IN ('AAL1','AAL2','AAL3')),
    state text NOT NULL CHECK (state IN ('ACTIVE','REVOKED','EXPIRED')),
    custody_adapter text NOT NULL,
    custody_reference text NOT NULL,
    custody_version bigint NOT NULL CHECK (custody_version > 0),
    authenticated_at timestamptz NOT NULL,
    issued_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revocation_version bigint NOT NULL CHECK (revocation_version > 0),
    version bigint NOT NULL CHECK (version > 0),
    last_request_id text NOT NULL CHECK (last_request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$'),
    last_request_digest text NOT NULL CHECK (last_request_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id,digest_profile,digest_purpose,digest_value),
    UNIQUE (digest_profile,digest_purpose,digest_value),
    UNIQUE (organization_id,last_request_id),
    CHECK ((provider_session_profile IS NULL AND provider_session_purpose IS NULL AND provider_session_value IS NULL)
        OR (provider_session_profile = 'opaque-random-sha3-384-v1' AND provider_session_purpose = 'provider-session' AND provider_session_value ~ '^[0-9a-f]{96}$')),
    CHECK (authenticated_at <= issued_at AND issued_at <= last_seen_at AND last_seen_at <= idle_expires_at AND idle_expires_at <= absolute_expires_at),
    CHECK ((state = 'REVOKED' AND revoked_at IS NOT NULL AND revoked_at >= issued_at) OR (state <> 'REVOKED' AND revoked_at IS NULL))
);

CREATE INDEX IF NOT EXISTS web_sessions_expiry ON web_sessions (organization_id,state,absolute_expires_at,idle_expires_at);

ALTER TABLE web_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS web_sessions_tenant_isolation ON web_sessions;
CREATE POLICY web_sessions_tenant_isolation ON web_sessions
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT, UPDATE ON web_sessions TO pqcscan_app;
REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_sessions FROM pqcscan_app;

CREATE OR REPLACE FUNCTION pqcscan_locate_web_session(profile text,purpose text,digest text)
RETURNS text LANGUAGE sql SECURITY DEFINER STABLE SET search_path = pg_catalog AS $$
    SELECT organization_id FROM public.web_sessions
    WHERE digest_profile=profile AND digest_purpose=purpose AND digest_value=digest
    LIMIT 1
$$;
REVOKE ALL ON FUNCTION pqcscan_locate_web_session(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pqcscan_locate_web_session(text,text,text) TO pqcscan_app;

COMMENT ON TABLE web_sessions IS 'Safe web-session metadata only; bearer cookies and identity-provider token bodies are forbidden';
