ALTER TABLE web_provider_test_attempts ADD COLUMN completed_at timestamptz,
    ADD COLUMN completion_digest text,
    ADD CONSTRAINT web_provider_test_completion_shape CHECK (
      (completed_at IS NULL AND completion_digest IS NULL) OR
      (completed_at IS NOT NULL AND completion_digest IS NOT NULL AND claimed_at IS NOT NULL
       AND completed_at>=claimed_at AND completed_at<expires_at AND completion_digest ~ '^sha3-384:[0-9a-f]{96}$'));
CREATE OR REPLACE FUNCTION pqcscan_claim_provider_test() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.claimed_at IS NOT NULL OR NEW.completed_at IS NOT NULL OR NEW.completion_digest IS NOT NULL THEN
            RAISE EXCEPTION 'provider test must begin unclaimed' USING ERRCODE='23514';
        END IF;
    ELSIF OLD.claimed_at IS NULL THEN
        IF NEW.claimed_at IS NULL OR (to_jsonb(NEW)-'claimed_at') IS DISTINCT FROM (to_jsonb(OLD)-'claimed_at') THEN
            RAISE EXCEPTION 'provider test claim is one-use' USING ERRCODE='23514';
        END IF;
    ELSIF OLD.completed_at IS NOT NULL OR NEW.completed_at IS NULL OR NEW.completion_digest IS NULL
       OR (to_jsonb(NEW)-'completed_at'-'completion_digest') IS DISTINCT FROM (to_jsonb(OLD)-'completed_at'-'completion_digest') THEN
        RAISE EXCEPTION 'provider test completion is immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
GRANT UPDATE(completed_at,completion_digest) ON web_provider_test_attempts TO pqcscan_app;
CREATE FUNCTION pqcscan_require_provider_test_completion() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.completed_at IS NOT NULL AND (NOT EXISTS (
        SELECT 1 FROM public.web_identity_provider_tests t WHERE t.organization_id=NEW.organization_id
        AND t.test_id=NEW.test_id AND t.request_id=NEW.request_id AND t.provider_id=NEW.provider_id
        AND t.provider_version=NEW.provider_version AND t.configuration_digest=NEW.configuration_digest
        AND t.tested_at=NEW.completed_at AND t.access_plane=NEW.access_plane
    ) OR NOT EXISTS (
        SELECT 1 FROM public.web_provider_browser_intents i WHERE i.organization_id=NEW.organization_id
        AND i.request_id=NEW.request_id AND i.command_digest=NEW.command_digest AND i.action='test'
        AND i.session_profile=NEW.session_profile AND i.session_digest=NEW.session_digest
        AND i.consumed_at=NEW.completed_at AND i.outcome_json->'candidate'->>'latest_test_id'=NEW.test_id
    )) THEN
        RAISE EXCEPTION 'verified test and confirmation receipt required' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_require_provider_test_completion() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER web_provider_test_completion_required AFTER UPDATE ON web_provider_test_attempts
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION pqcscan_require_provider_test_completion();
