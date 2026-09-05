CREATE FUNCTION pqcscan_require_identity_provider_candidate_receipt()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.web_identity_provider_receipts r
        WHERE r.organization_id=NEW.organization_id AND r.provider_id=NEW.provider_id AND r.action='CREATE'
          AND r.outcome_json->>'provider_id'=NEW.provider_id
          AND (r.outcome_json->>'version')::bigint=NEW.version
    ) OR NOT EXISTS (
        SELECT 1 FROM public.audit_events a
        WHERE a.organization_id=NEW.organization_id AND a.action='identity_provider.candidate_created'
          AND a.object_type='identity_provider' AND a.object_id=NEW.provider_id
          AND a.details->>'configuration_digest'=NEW.configuration_digest
    ) THEN
        RAISE EXCEPTION 'identity provider candidate receipt and audit are required' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION pqcscan_require_identity_provider_test_receipt()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.web_identity_provider_candidates c
        WHERE c.organization_id=NEW.organization_id AND c.provider_id=NEW.provider_id
          AND c.state='TESTED' AND c.version=NEW.provider_version+1
          AND c.latest_test_id=NEW.test_id AND c.updated_at=NEW.tested_at
    ) OR NOT EXISTS (
        SELECT 1 FROM public.web_identity_provider_receipts r
        WHERE r.organization_id=NEW.organization_id AND r.request_id=NEW.request_id
          AND r.provider_id=NEW.provider_id AND r.action='TEST'
          AND r.outcome_json->>'latest_test_id'=NEW.test_id
    ) OR NOT EXISTS (
        SELECT 1 FROM public.audit_events a
        WHERE a.organization_id=NEW.organization_id AND a.action='identity_provider.test_recorded'
          AND a.object_type='identity_provider' AND a.object_id=NEW.provider_id
          AND a.details->>'test_id'=NEW.test_id
    ) THEN
        RAISE EXCEPTION 'identity provider test receipt, candidate transition and audit are required' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION pqcscan_require_identity_provider_policy_receipt()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.web_identity_provider_receipts r
        WHERE r.organization_id=NEW.organization_id AND r.request_id=NEW.evidence_id
          AND r.provider_id=NEW.provider_id AND r.action='POLICY_EVIDENCE'
          AND r.outcome_json->>'evidence_id'=NEW.evidence_id
    ) OR NOT EXISTS (
        SELECT 1 FROM public.audit_events a
        WHERE a.organization_id=NEW.organization_id AND a.action='identity_provider.policy_evidence_recorded'
          AND a.object_type='identity_provider' AND a.object_id=NEW.provider_id
          AND a.details->>'evidence_id'=NEW.evidence_id
    ) THEN
        RAISE EXCEPTION 'identity provider policy receipt and audit are required' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION pqcscan_require_identity_provider_candidate_receipt() FROM PUBLIC;
REVOKE ALL ON FUNCTION pqcscan_require_identity_provider_test_receipt() FROM PUBLIC;
REVOKE ALL ON FUNCTION pqcscan_require_identity_provider_policy_receipt() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER web_identity_provider_candidates_receipt_required
    AFTER INSERT ON web_identity_provider_candidates DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_identity_provider_candidate_receipt();
CREATE CONSTRAINT TRIGGER web_identity_provider_tests_receipt_required
    AFTER INSERT ON web_identity_provider_tests DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_identity_provider_test_receipt();
CREATE CONSTRAINT TRIGGER web_identity_provider_policy_receipt_required
    AFTER INSERT ON web_identity_provider_policy_evidence DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_identity_provider_policy_receipt();

COMMENT ON FUNCTION pqcscan_require_identity_provider_candidate_receipt() IS
    'Prevents direct candidate creation without the matching immutable request receipt and safe audit event';
COMMENT ON FUNCTION pqcscan_require_identity_provider_test_receipt() IS
    'Prevents orphan provider tests or candidate transitions without matching receipt and audit';
COMMENT ON FUNCTION pqcscan_require_identity_provider_policy_receipt() IS
    'Prevents optional policy evidence insertion without matching receipt and audit';
