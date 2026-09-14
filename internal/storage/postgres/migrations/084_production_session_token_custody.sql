CREATE TABLE web_session_token_custody (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    access_plane text NOT NULL CHECK (access_plane IN ('USER','ADMINISTRATION')),
    browser_origin text NOT NULL CHECK (
        char_length(browser_origin) BETWEEN 9 AND 512 AND browser_origin LIKE 'https://%'
        AND browser_origin=btrim(browser_origin) AND browser_origin !~ '[[:space:][:cntrl:]]'
    ),
    session_profile text NOT NULL CHECK (session_profile='opaque-random-sha3-384-v1'),
    session_purpose text NOT NULL CHECK (session_purpose='session'),
    session_digest text NOT NULL CHECK (session_digest ~ '^[0-9a-f]{96}$'),
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    provider_id text NOT NULL CHECK (provider_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$'),
    token_type text NOT NULL CHECK (token_type IN ('Bearer','DPoP')),
    scopes_json jsonb NOT NULL CHECK (jsonb_typeof(scopes_json)='array' AND jsonb_array_length(scopes_json)<=128),
    token_expires_at timestamptz NOT NULL CHECK (token_expires_at=date_trunc('microseconds',token_expires_at)),
    custody_adapter text NOT NULL CHECK (custody_adapter='production-session-token-custody'),
    custody_reference text NOT NULL CHECK (
        char_length(custody_reference) BETWEEN 1 AND 512
        AND custody_reference ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]*$'
    ),
    custody_version bigint NOT NULL CHECK (custody_version>0),
    material_adapter text NOT NULL CHECK (material_adapter ~ '^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$'),
    material_reference text NOT NULL CHECK (
        char_length(material_reference) BETWEEN 1 AND 512
        AND material_reference ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]*$'
    ),
    material_version bigint NOT NULL CHECK (material_version>0),
    state text NOT NULL CHECK (state IN ('AUTHORIZED','READY','BOUND','CLEANUP_REQUIRED','CLOSED')),
    closure_code text CHECK (closure_code IN ('STORE_FAILED','ACTIVATION_FAILED','BINDING_FAILED','MATERIAL_INVALID','REVOKED','ROTATED','EXPIRED')),
    authorized_at timestamptz NOT NULL CHECK (
        authorized_at=date_trunc('microseconds',authorized_at) AND token_expires_at>authorized_at
        AND token_expires_at<=authorized_at+interval '24 hours'
    ),
    ready_at timestamptz CHECK (ready_at IS NULL OR (ready_at=date_trunc('microseconds',ready_at) AND ready_at>=authorized_at AND ready_at<token_expires_at)),
    bound_at timestamptz CHECK (bound_at IS NULL OR (bound_at=date_trunc('microseconds',bound_at) AND bound_at>=ready_at AND bound_at<token_expires_at)),
    cleanup_required_at timestamptz CHECK (cleanup_required_at IS NULL OR (cleanup_required_at=date_trunc('microseconds',cleanup_required_at) AND cleanup_required_at>=authorized_at)),
    closed_at timestamptz CHECK (closed_at IS NULL OR (closed_at=date_trunc('microseconds',closed_at) AND closed_at>=authorized_at)),
    updated_at timestamptz NOT NULL CHECK (updated_at=date_trunc('microseconds',updated_at) AND updated_at>=authorized_at),
    PRIMARY KEY (organization_id,session_profile,session_purpose,session_digest),
    UNIQUE (session_profile,session_purpose,session_digest),
    UNIQUE (organization_id,custody_adapter,custody_reference,custody_version),
    UNIQUE (organization_id,material_adapter,material_reference,material_version),
    CHECK (custody_reference=material_reference AND custody_version=material_version),
    CHECK (
        (state='AUTHORIZED' AND ready_at IS NULL AND bound_at IS NULL AND cleanup_required_at IS NULL AND closed_at IS NULL AND closure_code IS NULL)
        OR (state='READY' AND ready_at IS NOT NULL AND bound_at IS NULL AND cleanup_required_at IS NULL AND closed_at IS NULL AND closure_code IS NULL)
        OR (state='BOUND' AND ready_at IS NOT NULL AND bound_at IS NOT NULL AND cleanup_required_at IS NULL AND closed_at IS NULL AND closure_code IS NULL)
        OR (state='CLEANUP_REQUIRED' AND cleanup_required_at IS NOT NULL AND closed_at IS NULL AND closure_code IS NOT NULL)
        OR (state='CLOSED' AND cleanup_required_at IS NOT NULL AND closed_at IS NOT NULL AND closure_code IS NOT NULL)
    )
);

CREATE INDEX web_session_token_custody_expiry
    ON web_session_token_custody(organization_id,state,token_expires_at,session_digest);

ALTER TABLE web_session_token_custody ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_session_token_custody FORCE ROW LEVEL SECURITY;
CREATE POLICY web_session_token_custody_tenant ON web_session_token_custody
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

CREATE FUNCTION pqcscan_validate_web_session_token_scopes() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE canonical jsonb;
BEGIN
    IF EXISTS (
        SELECT 1 FROM jsonb_array_elements(NEW.scopes_json) item
        WHERE jsonb_typeof(item)<>'string'
           OR item#>>'{}' !~ '^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$'
    ) THEN
        RAISE EXCEPTION 'session token scope is invalid' USING ERRCODE='23514';
    END IF;
    SELECT coalesce(jsonb_agg(value ORDER BY value),'[]'::jsonb) INTO canonical
    FROM (SELECT DISTINCT item#>>'{}' AS value FROM jsonb_array_elements(NEW.scopes_json) item) scope_values;
    IF canonical IS DISTINCT FROM NEW.scopes_json THEN
        RAISE EXCEPTION 'session token scopes must be sorted and unique' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_validate_web_session_token_scopes() FROM PUBLIC;
CREATE TRIGGER web_session_token_custody_scopes
    BEFORE INSERT ON web_session_token_custody
    FOR EACH ROW EXECUTE FUNCTION pqcscan_validate_web_session_token_scopes();

CREATE FUNCTION pqcscan_guard_web_session_token_custody_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF OLD.organization_id IS DISTINCT FROM NEW.organization_id
       OR OLD.access_plane IS DISTINCT FROM NEW.access_plane
       OR OLD.browser_origin IS DISTINCT FROM NEW.browser_origin
       OR OLD.session_profile IS DISTINCT FROM NEW.session_profile
       OR OLD.session_purpose IS DISTINCT FROM NEW.session_purpose
       OR OLD.session_digest IS DISTINCT FROM NEW.session_digest
       OR OLD.schema_version IS DISTINCT FROM NEW.schema_version
       OR OLD.provider_id IS DISTINCT FROM NEW.provider_id
       OR OLD.token_type IS DISTINCT FROM NEW.token_type
       OR OLD.scopes_json IS DISTINCT FROM NEW.scopes_json
       OR OLD.token_expires_at IS DISTINCT FROM NEW.token_expires_at
       OR OLD.custody_adapter IS DISTINCT FROM NEW.custody_adapter
       OR OLD.custody_reference IS DISTINCT FROM NEW.custody_reference
       OR OLD.custody_version IS DISTINCT FROM NEW.custody_version
       OR OLD.material_adapter IS DISTINCT FROM NEW.material_adapter
       OR OLD.material_reference IS DISTINCT FROM NEW.material_reference
       OR OLD.material_version IS DISTINCT FROM NEW.material_version
       OR OLD.authorized_at IS DISTINCT FROM NEW.authorized_at THEN
        RAISE EXCEPTION 'session token custody authority is immutable' USING ERRCODE='23514';
    END IF;
    IF NOT (
        (OLD.state='AUTHORIZED' AND NEW.state IN ('READY','CLEANUP_REQUIRED'))
        OR (OLD.state='READY' AND NEW.state IN ('BOUND','CLEANUP_REQUIRED'))
        OR (OLD.state='BOUND' AND NEW.state='CLEANUP_REQUIRED')
        OR (OLD.state='CLEANUP_REQUIRED' AND NEW.state='CLOSED')
    ) THEN
        RAISE EXCEPTION 'session token custody lifecycle transition is invalid' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_guard_web_session_token_custody_transition() FROM PUBLIC;
CREATE TRIGGER web_session_token_custody_transition_guard
    BEFORE UPDATE ON web_session_token_custody
    FOR EACH ROW EXECUTE FUNCTION pqcscan_guard_web_session_token_custody_transition();

CREATE FUNCTION pqcscan_reject_web_session_token_custody_delete() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF current_user='pqcscan_app' THEN
        RAISE EXCEPTION 'session token custody rows are retained until governed maintenance' USING ERRCODE='23514';
    END IF;
    RETURN OLD;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_reject_web_session_token_custody_delete() FROM PUBLIC;
CREATE TRIGGER web_session_token_custody_no_delete
    BEFORE DELETE ON web_session_token_custody
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_web_session_token_custody_delete();

CREATE FUNCTION pqcscan_require_web_session_token_custody_audit() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE expected_action text;
BEGIN
    expected_action := CASE NEW.state
        WHEN 'AUTHORIZED' THEN 'web_session_token_custody.authorized'
        WHEN 'READY' THEN 'web_session_token_custody.ready'
        WHEN 'BOUND' THEN 'web_session_token_custody.bound'
        WHEN 'CLEANUP_REQUIRED' THEN 'web_session_token_custody.cleanup_required'
        WHEN 'CLOSED' THEN 'web_session_token_custody.closed'
        ELSE NULL
    END;
    IF expected_action IS NULL OR NOT EXISTS (
        SELECT 1 FROM public.audit_events a
        WHERE a.organization_id=NEW.organization_id AND a.actor_type='system' AND a.actor_id='pqcscan-web'
          AND a.action=expected_action AND a.object_type='web_session_token_custody'
          AND a.object_id=substring(NEW.session_digest from 1 for 32)
          AND a.details->>'access_plane'=NEW.access_plane AND a.details->>'provider_id'=NEW.provider_id
          AND a.details->>'state'=NEW.state
          AND coalesce(a.details->>'closure_code','')=coalesce(NEW.closure_code,'')
    ) THEN
        RAISE EXCEPTION 'session token custody lifecycle requires matching audit' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_require_web_session_token_custody_audit() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER web_session_token_custody_audit
    AFTER INSERT OR UPDATE ON web_session_token_custody DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_web_session_token_custody_audit();

REVOKE ALL ON web_session_token_custody FROM PUBLIC,pqcscan_app;
GRANT SELECT,INSERT ON web_session_token_custody TO pqcscan_app;
GRANT UPDATE(state,closure_code,ready_at,bound_at,cleanup_required_at,closed_at,updated_at)
    ON web_session_token_custody TO pqcscan_app;
REVOKE DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_session_token_custody FROM pqcscan_app;

COMMENT ON TABLE web_session_token_custody IS
    'Safe external session-token custody lifecycle only. Access, refresh and ID token bodies, cookies, authorization codes, assertions, client secrets, passwords and private material are forbidden.';
COMMENT ON CONSTRAINT web_session_token_custody_organization_id_fkey ON web_session_token_custody IS
    'Controlled database-administrator organization cleanup requires external token-material reconciliation first; application deletion is prohibited.';
