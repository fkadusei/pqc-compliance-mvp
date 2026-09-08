CREATE TABLE web_provider_test_attempts (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    test_id text NOT NULL CHECK(test_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    request_id text NOT NULL CHECK(request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    command_digest text NOT NULL CHECK(command_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    provider_id text NOT NULL,
    provider_version bigint NOT NULL CHECK(provider_version>0),
    configuration_digest text NOT NULL CHECK(configuration_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    access_plane text NOT NULL CHECK(access_plane IN ('ADMINISTRATION','USER')),
    session_profile text NOT NULL CHECK(session_profile='opaque-random-sha3-384-v1'),
    session_digest text NOT NULL CHECK(session_digest ~ '^[0-9a-f]{96}$'),
    state_profile text NOT NULL CHECK(state_profile='opaque-random-sha3-384-v1'),
    state_purpose text NOT NULL CHECK(state_purpose='oauth-state'),
    state_digest text NOT NULL CHECK(state_digest ~ '^[0-9a-f]{96}$'),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '5 minutes'),
    claimed_at timestamptz CHECK(claimed_at>=issued_at AND claimed_at<expires_at),
    PRIMARY KEY(organization_id,test_id),
    UNIQUE(organization_id,request_id),
    UNIQUE(organization_id,state_digest),
    FOREIGN KEY(organization_id,provider_id) REFERENCES web_identity_provider_candidates(organization_id,provider_id) ON DELETE RESTRICT
);
ALTER TABLE web_provider_test_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_provider_test_attempts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_provider_test_attempts_tenant ON web_provider_test_attempts
    USING(organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK(organization_id=nullif(current_setting('app.organization_id',true),''));
CREATE FUNCTION pqcscan_claim_provider_test() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.claimed_at IS NOT NULL THEN
            RAISE EXCEPTION 'provider test must begin unclaimed' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.claimed_at IS NOT NULL OR NEW.claimed_at IS NULL
       OR (to_jsonb(NEW)-'claimed_at') IS DISTINCT FROM (to_jsonb(OLD)-'claimed_at') THEN
        RAISE EXCEPTION 'provider test claim is immutable and one-use' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_claim_provider_test() FROM PUBLIC;
CREATE TRIGGER web_provider_test_attempts_claim BEFORE INSERT OR UPDATE ON web_provider_test_attempts
    FOR EACH ROW EXECUTE FUNCTION pqcscan_claim_provider_test();
REVOKE ALL ON web_provider_test_attempts FROM PUBLIC,pqcscan_app;
GRANT SELECT,INSERT,UPDATE(claimed_at) ON web_provider_test_attempts TO pqcscan_app;
COMMENT ON TABLE web_provider_test_attempts IS 'Private session-bound candidate test progress; digests only, no callback, code, PKCE verifier, cookie, token or proof body';
