ALTER TABLE web_identity_provider_bindings
    ADD COLUMN previous_source text NOT NULL DEFAULT 'INSTALLED_MANAGED_LOCAL';
-- Migration 064 can already retain an external rollback target after restoring
-- managed-local. Classify that existing target before enforcing the new check.
UPDATE web_identity_provider_bindings SET previous_source='EXTERNAL_CANDIDATE'
    WHERE previous_provider_id<>'local-managed';
SET CONSTRAINTS web_identity_provider_bindings_transition_required IMMEDIATE;
SET CONSTRAINTS web_identity_provider_bindings_transition_required DEFERRED;
ALTER TABLE web_identity_provider_bindings ALTER COLUMN previous_source DROP DEFAULT;
ALTER TABLE web_identity_provider_bindings ADD CONSTRAINT web_identity_provider_bindings_previous_source_check
    CHECK ((previous_source='INSTALLED_MANAGED_LOCAL' AND previous_provider_id='local-managed')
        OR (previous_source='EXTERNAL_CANDIDATE' AND previous_provider_id<>'local-managed'));

CREATE OR REPLACE FUNCTION pqcscan_require_identity_provider_test_transition()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.version<>OLD.version+1 OR NEW.updated_at<=OLD.updated_at THEN
        RAISE EXCEPTION 'identity provider candidate version transition is invalid' USING ERRCODE='23514';
    END IF;
    IF NEW.state='TESTED' AND OLD.state IN ('DRAFT','STAGED','TESTED') AND NEW.latest_test_id IS NOT NULL
       AND NEW.activated_at IS NULL AND NEW.disabled_at IS NULL AND NEW.revoked_at IS NULL
       AND EXISTS (SELECT 1 FROM public.web_identity_provider_tests t WHERE t.organization_id=OLD.organization_id
           AND t.provider_id=OLD.provider_id AND t.test_id=NEW.latest_test_id AND t.provider_version=OLD.version
           AND t.configuration_digest=OLD.configuration_digest AND t.access_plane=OLD.access_plane
           AND t.identity_profile=OLD.identity_profile AND t.tested_at=NEW.updated_at) THEN RETURN NEW; END IF;
    IF NEW.state='ACTIVE' AND OLD.state IN ('TESTED','DISABLED') AND NEW.latest_test_id=OLD.latest_test_id
       AND NEW.activated_at=NEW.updated_at AND NEW.disabled_at IS NULL AND NEW.revoked_at IS NULL THEN RETURN NEW; END IF;
    IF NEW.state='DISABLED' AND OLD.state='ACTIVE' AND NEW.latest_test_id=OLD.latest_test_id
       AND NEW.activated_at=OLD.activated_at AND NEW.disabled_at=NEW.updated_at AND NEW.revoked_at IS NULL THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'identity provider candidate transition is not governed' USING ERRCODE='23514';
END;
$$;

CREATE OR REPLACE FUNCTION pqcscan_require_identity_provider_transition_receipt()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.state='ACTIVE' AND OLD.state='TESTED' AND NOT EXISTS (
        SELECT 1 FROM public.web_identity_provider_transitions t WHERE t.organization_id=NEW.organization_id
          AND t.provider_id=NEW.provider_id AND t.action='ENABLE'
          AND (t.outcome_json->'candidate'->>'version')::bigint=NEW.version) THEN
        RAISE EXCEPTION 'identity provider enable receipt is required' USING ERRCODE='23514';
    ELSIF NEW.state='DISABLED' AND NOT EXISTS (
        SELECT 1 FROM public.web_identity_provider_transitions t WHERE t.organization_id=NEW.organization_id
          AND ((t.action='ENABLE' AND t.outcome_json->'replaced_candidate'->>'provider_id'=NEW.provider_id
                AND (t.outcome_json->'replaced_candidate'->>'version')::bigint=NEW.version)
            OR (t.action='ROLLBACK' AND t.provider_id=NEW.provider_id
                AND (t.outcome_json->'candidate'->>'version')::bigint=NEW.version))) THEN
        RAISE EXCEPTION 'identity provider disable receipt is required' USING ERRCODE='23514';
    ELSIF NEW.state='ACTIVE' AND OLD.state='DISABLED' AND NOT EXISTS (
        SELECT 1 FROM public.web_identity_provider_transitions t WHERE t.organization_id=NEW.organization_id
          AND t.action='ROLLBACK' AND t.outcome_json->'restored_candidate'->>'provider_id'=NEW.provider_id
          AND (t.outcome_json->'restored_candidate'->>'version')::bigint=NEW.version) THEN
        RAISE EXCEPTION 'identity provider restore receipt is required' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION pqcscan_require_identity_provider_binding_transition()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.web_identity_provider_transitions t
        WHERE t.organization_id=NEW.organization_id AND t.access_plane=NEW.access_plane
          AND (t.outcome_json->'binding'->>'version')::bigint=NEW.version
          AND t.outcome_json->'binding'->>'provider_id'=NEW.provider_id
          AND t.action IN ('ENABLE','ROLLBACK')) THEN
        RAISE EXCEPTION 'identity provider binding transition receipt is required' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

GRANT UPDATE (state,version,latest_test_id,updated_at,activated_at,disabled_at) ON web_identity_provider_candidates TO pqcscan_app;
GRANT UPDATE (provider_id,provider_version,version,previous_provider_id,previous_provider_version,previous_source,activated_at,rollback_expires_at)
    ON web_identity_provider_bindings TO pqcscan_app;

COMMENT ON COLUMN web_identity_provider_bindings.previous_source IS
    'Distinguishes installed managed-local rollback from one exact disabled external candidate; never an outage fallback selector';
