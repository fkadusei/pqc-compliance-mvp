CREATE TABLE web_authentication_intents (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    access_plane text NOT NULL CHECK (access_plane IN ('USER','ADMINISTRATION')),
    browser_origin text NOT NULL CHECK (
        char_length(browser_origin) BETWEEN 9 AND 512 AND browser_origin LIKE 'https://%'
        AND browser_origin=btrim(browser_origin) AND browser_origin !~ '[[:space:][:cntrl:]]'
    ),
    state_profile text NOT NULL CHECK (state_profile='opaque-random-sha3-384-v1'),
    state_purpose text NOT NULL CHECK (state_purpose='oauth-state'),
    state_digest text NOT NULL CHECK (state_digest ~ '^[0-9a-f]{96}$'),
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    provider_id text NOT NULL CHECK (provider_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$'),
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$'),
    callback_id text NOT NULL CHECK (callback_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$'),
    return_route_id text NOT NULL CHECK (return_route_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$'),
    nonce_profile text NOT NULL CHECK (nonce_profile='opaque-random-sha3-384-v1'),
    nonce_purpose text NOT NULL CHECK (nonce_purpose='oidc-nonce'),
    nonce_digest text NOT NULL CHECK (nonce_digest ~ '^[0-9a-f]{96}$'),
    login_binding_profile text NOT NULL CHECK (login_binding_profile='opaque-random-sha3-384-v1'),
    login_binding_purpose text NOT NULL CHECK (login_binding_purpose='login-binding'),
    login_binding_digest text NOT NULL CHECK (login_binding_digest ~ '^[0-9a-f]{96}$'),
    pkce_profile text NOT NULL CHECK (pkce_profile='pkce-s256-v1'),
    pkce_method text NOT NULL CHECK (pkce_method='S256'),
    pkce_challenge text NOT NULL CHECK (pkce_challenge ~ '^[A-Za-z0-9._~-]{43,128}$'),
    custody_adapter text NOT NULL CHECK (custody_adapter ~ '^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$'),
    custody_reference text NOT NULL CHECK (custody_reference ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,511}$'),
    custody_version bigint NOT NULL CHECK (custody_version > 0),
    state text NOT NULL CHECK (state IN ('AUTHORIZED','READY','CLAIMED','CLEANUP_REQUIRED','CLOSED')),
    closure_code text CHECK (closure_code IN ('CONSUMED','STORE_FAILED','ACTIVATION_FAILED','TAKE_FAILED','INVALID_MATERIAL','EXPIRED')),
    requested_at timestamptz NOT NULL CHECK (requested_at=date_trunc('microseconds',requested_at)),
    expires_at timestamptz NOT NULL CHECK (
        expires_at=date_trunc('microseconds',expires_at) AND expires_at>requested_at
        AND expires_at<=requested_at+interval '10 minutes'
    ),
    authorized_at timestamptz NOT NULL CHECK (
        authorized_at=date_trunc('microseconds',authorized_at) AND authorized_at>=requested_at AND authorized_at<expires_at
    ),
    ready_at timestamptz CHECK (ready_at IS NULL OR (ready_at=date_trunc('microseconds',ready_at) AND ready_at>=authorized_at AND ready_at<expires_at)),
    claimed_at timestamptz CHECK (claimed_at IS NULL OR (claimed_at=date_trunc('microseconds',claimed_at) AND claimed_at>=ready_at AND claimed_at<expires_at)),
    cleanup_required_at timestamptz CHECK (cleanup_required_at IS NULL OR (cleanup_required_at=date_trunc('microseconds',cleanup_required_at) AND cleanup_required_at>=authorized_at)),
    closed_at timestamptz CHECK (closed_at IS NULL OR (closed_at=date_trunc('microseconds',closed_at) AND closed_at>=authorized_at)),
    updated_at timestamptz NOT NULL CHECK (updated_at=date_trunc('microseconds',updated_at) AND updated_at>=authorized_at),
    PRIMARY KEY (organization_id,state_profile,state_purpose,state_digest),
    UNIQUE (state_profile,state_purpose,state_digest),
    UNIQUE (organization_id,access_plane,request_id),
    UNIQUE (organization_id,custody_adapter,custody_reference,custody_version),
    CHECK (
        (state='AUTHORIZED' AND ready_at IS NULL AND claimed_at IS NULL AND cleanup_required_at IS NULL AND closed_at IS NULL AND closure_code IS NULL)
        OR (state='READY' AND ready_at IS NOT NULL AND claimed_at IS NULL AND cleanup_required_at IS NULL AND closed_at IS NULL AND closure_code IS NULL)
        OR (state='CLAIMED' AND ready_at IS NOT NULL AND claimed_at IS NOT NULL AND cleanup_required_at IS NULL AND closed_at IS NULL AND closure_code IS NULL)
        OR (state='CLEANUP_REQUIRED' AND cleanup_required_at IS NOT NULL AND closed_at IS NULL AND closure_code IN ('STORE_FAILED','ACTIVATION_FAILED','TAKE_FAILED','INVALID_MATERIAL','EXPIRED'))
        OR (state='CLOSED' AND closed_at IS NOT NULL AND (
            (closure_code='CONSUMED' AND ready_at IS NOT NULL AND claimed_at IS NOT NULL AND cleanup_required_at IS NULL)
            OR (closure_code IN ('STORE_FAILED','ACTIVATION_FAILED','TAKE_FAILED','INVALID_MATERIAL','EXPIRED') AND cleanup_required_at IS NOT NULL)
        ))
    )
);

CREATE INDEX web_authentication_intents_expiry
    ON web_authentication_intents(organization_id,state,expires_at,state_digest);

ALTER TABLE web_authentication_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_authentication_intents FORCE ROW LEVEL SECURITY;
CREATE POLICY web_authentication_intents_tenant ON web_authentication_intents
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

CREATE FUNCTION pqcscan_guard_web_authentication_intent_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF OLD.organization_id IS DISTINCT FROM NEW.organization_id
       OR OLD.access_plane IS DISTINCT FROM NEW.access_plane
       OR OLD.browser_origin IS DISTINCT FROM NEW.browser_origin
       OR OLD.state_profile IS DISTINCT FROM NEW.state_profile
       OR OLD.state_purpose IS DISTINCT FROM NEW.state_purpose
       OR OLD.state_digest IS DISTINCT FROM NEW.state_digest
       OR OLD.schema_version IS DISTINCT FROM NEW.schema_version
       OR OLD.provider_id IS DISTINCT FROM NEW.provider_id
       OR OLD.request_id IS DISTINCT FROM NEW.request_id
       OR OLD.callback_id IS DISTINCT FROM NEW.callback_id
       OR OLD.return_route_id IS DISTINCT FROM NEW.return_route_id
       OR OLD.nonce_profile IS DISTINCT FROM NEW.nonce_profile
       OR OLD.nonce_purpose IS DISTINCT FROM NEW.nonce_purpose
       OR OLD.nonce_digest IS DISTINCT FROM NEW.nonce_digest
       OR OLD.login_binding_profile IS DISTINCT FROM NEW.login_binding_profile
       OR OLD.login_binding_purpose IS DISTINCT FROM NEW.login_binding_purpose
       OR OLD.login_binding_digest IS DISTINCT FROM NEW.login_binding_digest
       OR OLD.pkce_profile IS DISTINCT FROM NEW.pkce_profile
       OR OLD.pkce_method IS DISTINCT FROM NEW.pkce_method
       OR OLD.pkce_challenge IS DISTINCT FROM NEW.pkce_challenge
       OR OLD.custody_adapter IS DISTINCT FROM NEW.custody_adapter
       OR OLD.custody_reference IS DISTINCT FROM NEW.custody_reference
       OR OLD.custody_version IS DISTINCT FROM NEW.custody_version
       OR OLD.requested_at IS DISTINCT FROM NEW.requested_at
       OR OLD.expires_at IS DISTINCT FROM NEW.expires_at
       OR OLD.authorized_at IS DISTINCT FROM NEW.authorized_at THEN
        RAISE EXCEPTION 'authentication intent authority is immutable' USING ERRCODE='23514';
    END IF;
    IF NOT (
        (OLD.state='AUTHORIZED' AND NEW.state IN ('READY','CLEANUP_REQUIRED'))
        OR (OLD.state='READY' AND NEW.state IN ('CLAIMED','CLEANUP_REQUIRED'))
        OR (OLD.state='CLAIMED' AND NEW.state IN ('CLOSED','CLEANUP_REQUIRED'))
        OR (OLD.state='CLEANUP_REQUIRED' AND NEW.state='CLOSED')
    ) THEN
        RAISE EXCEPTION 'authentication intent lifecycle transition is invalid' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_guard_web_authentication_intent_transition() FROM PUBLIC;
CREATE TRIGGER web_authentication_intents_transition_guard
    BEFORE UPDATE ON web_authentication_intents
    FOR EACH ROW EXECUTE FUNCTION pqcscan_guard_web_authentication_intent_transition();

CREATE FUNCTION pqcscan_reject_web_authentication_intent_delete() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF current_user='pqcscan_app' THEN
        RAISE EXCEPTION 'authentication intent rows are retained until governed maintenance' USING ERRCODE='23514';
    END IF;
    RETURN OLD;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_reject_web_authentication_intent_delete() FROM PUBLIC;
CREATE TRIGGER web_authentication_intents_no_delete
    BEFORE DELETE ON web_authentication_intents
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_web_authentication_intent_delete();

CREATE FUNCTION pqcscan_require_web_authentication_intent_audit() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE expected_action text;
BEGIN
    expected_action := CASE NEW.state
        WHEN 'AUTHORIZED' THEN 'web_authentication_intent.authorized'
        WHEN 'READY' THEN 'web_authentication_intent.ready'
        WHEN 'CLAIMED' THEN 'web_authentication_intent.claimed'
        WHEN 'CLEANUP_REQUIRED' THEN 'web_authentication_intent.cleanup_required'
        WHEN 'CLOSED' THEN 'web_authentication_intent.closed'
        ELSE NULL
    END;
    IF expected_action IS NULL OR NOT EXISTS (
        SELECT 1 FROM public.audit_events a
        WHERE a.organization_id=NEW.organization_id AND a.actor_type='system' AND a.actor_id='pqcscan-web'
          AND a.action=expected_action AND a.object_type='web_authentication_intent' AND a.object_id=NEW.request_id
          AND a.details->>'access_plane'=NEW.access_plane AND a.details->>'provider_id'=NEW.provider_id
          AND a.details->>'state'=NEW.state
          AND coalesce(a.details->>'closure_code','')=coalesce(NEW.closure_code,'')
    ) THEN
        RAISE EXCEPTION 'authentication intent lifecycle requires matching audit' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_require_web_authentication_intent_audit() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER web_authentication_intents_audit
    AFTER INSERT OR UPDATE ON web_authentication_intents DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_web_authentication_intent_audit();

REVOKE ALL ON web_authentication_intents FROM PUBLIC,pqcscan_app;
GRANT SELECT,INSERT ON web_authentication_intents TO pqcscan_app;
GRANT UPDATE(state,closure_code,ready_at,claimed_at,cleanup_required_at,closed_at,updated_at)
    ON web_authentication_intents TO pqcscan_app;
REVOKE DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_authentication_intents FROM pqcscan_app;

COMMENT ON TABLE web_authentication_intents IS
    'Safe one-use authentication-intent authority only. Authorization codes, SAML assertions, nonce bodies, PKCE verifiers, tokens, passwords, secrets and private material are forbidden.';
COMMENT ON COLUMN web_authentication_intents.custody_reference IS
    'Opaque non-secret reference to separately approved production intent-material custody.';
COMMENT ON CONSTRAINT web_authentication_intents_organization_id_fkey ON web_authentication_intents IS
    'Controlled database-administrator organization cleanup is permitted only after external intent custody reconciliation; the application role cannot delete rows or organizations.';
