CREATE OR REPLACE FUNCTION pqcscan_validate_identity_provider_arrays()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE values_text text[]; refs_text text[];
BEGIN
    IF TG_TABLE_NAME='web_identity_provider_candidates' THEN
        IF EXISTS (SELECT 1 FROM jsonb_array_elements(NEW.required_amr_json) value WHERE jsonb_typeof(value)<>'string') THEN
            RAISE EXCEPTION 'provider AMR values must be strings' USING ERRCODE='23514';
        END IF;
        SELECT array_agg(value ORDER BY ordinality) INTO values_text
        FROM jsonb_array_elements_text(NEW.required_amr_json) WITH ORDINALITY AS x(value,ordinality);
        IF EXISTS (SELECT 1 FROM unnest(values_text) v WHERE char_length(v) NOT BETWEEN 1 AND 128 OR v ~ '[[:cntrl:]]')
           OR values_text <> (SELECT array_agg(v ORDER BY v) FROM unnest(values_text) v)
           OR cardinality(values_text) <> (SELECT count(DISTINCT v) FROM unnest(values_text) v) THEN
            RAISE EXCEPTION 'provider AMR values are not canonical' USING ERRCODE='23514';
        END IF;
    ELSIF TG_TABLE_NAME='web_identity_provider_tests' THEN
        IF EXISTS (SELECT 1 FROM jsonb_array_elements(NEW.amr_json) value WHERE jsonb_typeof(value)<>'string') THEN
            RAISE EXCEPTION 'provider test AMR values must be strings' USING ERRCODE='23514';
        END IF;
        SELECT array_agg(value ORDER BY ordinality) INTO values_text
        FROM jsonb_array_elements_text(NEW.amr_json) WITH ORDINALITY AS x(value,ordinality);
        IF EXISTS (SELECT 1 FROM unnest(values_text) v WHERE char_length(v) NOT BETWEEN 1 AND 128 OR v ~ '[[:cntrl:]]')
           OR values_text <> (SELECT array_agg(v ORDER BY v) FROM unnest(values_text) v)
           OR cardinality(values_text) <> (SELECT count(DISTINCT v) FROM unnest(values_text) v) THEN
            RAISE EXCEPTION 'provider test AMR values are not canonical' USING ERRCODE='23514';
        END IF;
    ELSE
        IF EXISTS (SELECT 1 FROM jsonb_array_elements(NEW.requirements_json) value WHERE jsonb_typeof(value)<>'string')
           OR EXISTS (SELECT 1 FROM jsonb_array_elements(NEW.evidence_references_json) value WHERE jsonb_typeof(value)<>'string') THEN
            RAISE EXCEPTION 'provider policy evidence values must be strings' USING ERRCODE='23514';
        END IF;
        SELECT array_agg(value ORDER BY ordinality) INTO values_text
        FROM jsonb_array_elements_text(NEW.requirements_json) WITH ORDINALITY AS x(value,ordinality);
        SELECT array_agg(value ORDER BY ordinality) INTO refs_text
        FROM jsonb_array_elements_text(NEW.evidence_references_json) WITH ORDINALITY AS x(value,ordinality);
        IF EXISTS (SELECT 1 FROM unnest(values_text) v WHERE v NOT IN ('FRESH_ASSURANCE','SECOND_SUBJECT','DUAL_APPROVAL','CHANGE_WINDOW'))
           OR values_text <> (SELECT array_agg(v ORDER BY v) FROM unnest(values_text) v)
           OR cardinality(values_text) <> (SELECT count(DISTINCT v) FROM unnest(values_text) v)
           OR EXISTS (SELECT 1 FROM unnest(refs_text) v WHERE v !~ '^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$') THEN
            RAISE EXCEPTION 'provider policy evidence is not canonical' USING ERRCODE='23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION pqcscan_validate_identity_provider_arrays() FROM PUBLIC;

CREATE FUNCTION pqcscan_require_identity_provider_test_transition()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.state<>'TESTED' OR OLD.state NOT IN ('DRAFT','STAGED','TESTED')
       OR NEW.version<>OLD.version+1 OR NEW.latest_test_id IS NULL
       OR NEW.updated_at<=OLD.updated_at
       OR NEW.activated_at IS NOT NULL OR NEW.disabled_at IS NOT NULL OR NEW.revoked_at IS NOT NULL
       OR NOT EXISTS (
           SELECT 1 FROM public.web_identity_provider_tests t
           WHERE t.organization_id=OLD.organization_id AND t.provider_id=OLD.provider_id
             AND t.test_id=NEW.latest_test_id AND t.provider_version=OLD.version
             AND t.configuration_digest=OLD.configuration_digest AND t.access_plane=OLD.access_plane
             AND t.identity_profile=OLD.identity_profile AND t.tested_at=NEW.updated_at
       ) THEN
        RAISE EXCEPTION 'identity provider candidate transition is not an exact test transition' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION pqcscan_require_identity_provider_test_transition() FROM PUBLIC;

CREATE TRIGGER web_identity_provider_candidates_test_transition
    BEFORE UPDATE ON web_identity_provider_candidates
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_identity_provider_test_transition();

REVOKE UPDATE ON web_identity_provider_candidates FROM pqcscan_app;
GRANT UPDATE (state,version,latest_test_id,updated_at) ON web_identity_provider_candidates TO pqcscan_app;

COMMENT ON FUNCTION pqcscan_require_identity_provider_test_transition() IS
    'Before atomic cutover exists, the application may advance a candidate only through one exact persisted provider test';
