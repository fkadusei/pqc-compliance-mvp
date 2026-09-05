CREATE TABLE web_provider_browser_intents (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    intent_profile text NOT NULL CHECK(intent_profile='opaque-random-sha3-384-v1'),
    intent_purpose text NOT NULL CHECK(intent_purpose='provider-mutation'),
    intent_digest text NOT NULL CHECK(intent_digest ~ '^[0-9a-f]{96}$'),
    session_profile text NOT NULL CHECK(session_profile='opaque-random-sha3-384-v1'),
    session_digest text NOT NULL CHECK(session_digest ~ '^[0-9a-f]{96}$'),
    action text NOT NULL CHECK(action IN ('create','test','enable','rollback')),
    command_digest text NOT NULL CHECK(command_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    request_id text NOT NULL CHECK(request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    provider_id text NOT NULL CHECK(provider_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '5 minutes'),
    consumed_at timestamptz CHECK(consumed_at>=issued_at AND consumed_at<expires_at),
    PRIMARY KEY(organization_id,intent_digest)
);
ALTER TABLE web_provider_browser_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_provider_browser_intents FORCE ROW LEVEL SECURITY;
CREATE POLICY web_provider_browser_intents_tenant ON web_provider_browser_intents
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));
CREATE FUNCTION pqcscan_provider_intent_consumption() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF OLD.consumed_at IS NOT NULL OR NEW.consumed_at IS NULL
       OR (to_jsonb(NEW)-'consumed_at') IS DISTINCT FROM (to_jsonb(OLD)-'consumed_at') THEN
        RAISE EXCEPTION 'provider confirmation is immutable and one-use' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_provider_intent_consumption() FROM PUBLIC;
CREATE TRIGGER web_provider_browser_intents_consume BEFORE UPDATE ON web_provider_browser_intents
    FOR EACH ROW EXECUTE FUNCTION pqcscan_provider_intent_consumption();
REVOKE ALL ON web_provider_browser_intents FROM PUBLIC,pqcscan_app;
GRANT SELECT,INSERT,UPDATE(consumed_at) ON web_provider_browser_intents TO pqcscan_app;
COMMENT ON TABLE web_provider_browser_intents IS 'Purpose-labelled one-use private browser confirmation digests; no cookie, confirmation body, CSRF value or request body';
