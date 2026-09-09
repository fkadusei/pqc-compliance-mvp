CREATE OR REPLACE FUNCTION pqcscan_immutable_directory_provider_test_attempt() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.completed_at IS NOT NULL OR NEW.completion_digest IS NOT NULL THEN
            RAISE EXCEPTION 'directory provider test must begin as a claim' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP='DELETE' THEN
        IF current_user='pqcscan_app' THEN
            RAISE EXCEPTION 'directory provider test claim is immutable and one-use' USING ERRCODE='23514';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.completed_at IS NOT NULL OR NEW.completed_at IS NULL OR NEW.completion_digest IS NULL
       OR (to_jsonb(NEW)-'completed_at'-'completion_digest') IS DISTINCT FROM (to_jsonb(OLD)-'completed_at'-'completion_digest') THEN
        RAISE EXCEPTION 'directory provider test claim is immutable and one-use' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER web_directory_provider_test_attempts_immutable ON web_directory_provider_test_attempts;
CREATE TRIGGER web_directory_provider_test_attempts_immutable
    BEFORE INSERT OR UPDATE OR DELETE ON web_directory_provider_test_attempts
    FOR EACH ROW EXECUTE FUNCTION pqcscan_immutable_directory_provider_test_attempt();

REVOKE INSERT ON web_directory_provider_test_attempts FROM pqcscan_app;
GRANT INSERT(organization_id,test_id,request_id,command_digest,provider_id,provider_version,configuration_digest,
    access_plane,session_profile,session_digest,confirmation_profile,confirmation_purpose,confirmation_digest,
    claimed_at,expires_at) ON web_directory_provider_test_attempts TO pqcscan_app;

CREATE FUNCTION pqcscan_require_directory_provider_test_claim() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.web_provider_browser_intents i WHERE i.organization_id=NEW.organization_id
        AND i.request_id=NEW.request_id AND i.command_digest=NEW.command_digest AND i.action='test'
        AND i.provider_id=NEW.provider_id AND i.session_profile=NEW.session_profile AND i.session_digest=NEW.session_digest
        AND i.intent_profile=NEW.confirmation_profile AND i.intent_purpose=NEW.confirmation_purpose
        AND i.intent_digest=NEW.confirmation_digest AND i.consumed_at IS NULL
        AND i.issued_at<=NEW.claimed_at AND i.expires_at=NEW.expires_at AND NEW.claimed_at<i.expires_at
    ) OR NOT EXISTS (
        SELECT 1 FROM public.audit_events a WHERE a.organization_id=NEW.organization_id
        AND a.action='identity_provider.directory_test_claimed' AND a.object_type='identity_provider'
        AND a.object_id=NEW.provider_id AND a.details->>'test_id'=NEW.test_id
        AND (a.details->>'provider_version')::bigint=NEW.provider_version
        AND a.details->>'access_plane'=NEW.access_plane
    ) THEN
        RAISE EXCEPTION 'directory provider test claim requires exact confirmation and audit' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION pqcscan_require_directory_provider_test_claim() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER web_directory_provider_test_claim_required
    AFTER INSERT ON web_directory_provider_test_attempts DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_directory_provider_test_claim();

COMMENT ON FUNCTION pqcscan_require_directory_provider_test_claim() IS
    'Prevents a direct application claim without the exact current confirmation and safe audit event';
