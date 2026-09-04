CREATE TABLE web_identity_provider_bindings (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    access_plane text NOT NULL CHECK (access_plane IN ('ADMINISTRATION','USER')),
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    provider_id text NOT NULL CHECK (provider_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    provider_version bigint NOT NULL CHECK (provider_version > 0),
    version bigint NOT NULL CHECK (version > 0),
    previous_provider_id text NOT NULL CHECK (previous_provider_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    previous_provider_version bigint NOT NULL CHECK (previous_provider_version > 0),
    activated_at timestamptz NOT NULL,
    rollback_expires_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,access_plane),
    CHECK (provider_id<>previous_provider_id),
    CHECK (rollback_expires_at>activated_at AND rollback_expires_at<=activated_at+interval '30 minutes')
);

CREATE TABLE web_identity_provider_transitions (
    organization_id text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    provider_id text NOT NULL,
    access_plane text NOT NULL CHECK (access_plane IN ('ADMINISTRATION','USER')),
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    action text NOT NULL CHECK (action IN ('ENABLE','ROLLBACK')),
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json)='object' AND octet_length(request_json::text)<=32768),
    outcome_json jsonb NOT NULL CHECK (jsonb_typeof(outcome_json)='object' AND octet_length(outcome_json::text)<=32768),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id),
    FOREIGN KEY (organization_id,provider_id) REFERENCES web_identity_provider_candidates(organization_id,provider_id) ON DELETE RESTRICT
);

CREATE OR REPLACE FUNCTION pqcscan_require_identity_provider_test_transition()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.version<>OLD.version+1 OR NEW.updated_at<=OLD.updated_at THEN
        RAISE EXCEPTION 'identity provider candidate version transition is invalid' USING ERRCODE='23514';
    END IF;
    IF NEW.state='TESTED' AND OLD.state IN ('DRAFT','STAGED','TESTED')
       AND NEW.latest_test_id IS NOT NULL AND NEW.activated_at IS NULL AND NEW.disabled_at IS NULL AND NEW.revoked_at IS NULL
       AND EXISTS (SELECT 1 FROM public.web_identity_provider_tests t
           WHERE t.organization_id=OLD.organization_id AND t.provider_id=OLD.provider_id
             AND t.test_id=NEW.latest_test_id AND t.provider_version=OLD.version
             AND t.configuration_digest=OLD.configuration_digest AND t.access_plane=OLD.access_plane
             AND t.identity_profile=OLD.identity_profile AND t.tested_at=NEW.updated_at) THEN
        RETURN NEW;
    END IF;
    IF NEW.state='ACTIVE' AND OLD.state='TESTED' AND NEW.latest_test_id=OLD.latest_test_id
       AND NEW.activated_at=NEW.updated_at AND NEW.disabled_at IS NULL AND NEW.revoked_at IS NULL THEN
        RETURN NEW;
    END IF;
    IF NEW.state='DISABLED' AND OLD.state='ACTIVE' AND NEW.latest_test_id=OLD.latest_test_id
       AND NEW.activated_at=OLD.activated_at AND NEW.disabled_at=NEW.updated_at AND NEW.revoked_at IS NULL THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'identity provider candidate transition is not governed' USING ERRCODE='23514';
END;
$$;

CREATE FUNCTION pqcscan_require_identity_provider_transition_receipt()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.state IN ('ACTIVE','DISABLED') AND NOT EXISTS (
        SELECT 1 FROM public.web_identity_provider_transitions t
        WHERE t.organization_id=NEW.organization_id AND t.provider_id=NEW.provider_id
          AND t.action=CASE NEW.state WHEN 'ACTIVE' THEN 'ENABLE' ELSE 'ROLLBACK' END
          AND (t.outcome_json->'candidate'->>'version')::bigint=NEW.version
    ) THEN
        RAISE EXCEPTION 'identity provider transition receipt is required' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION pqcscan_reject_identity_provider_transition_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF current_user='pqcscan_app' THEN
        RAISE EXCEPTION 'identity provider transition is immutable' USING ERRCODE='55000';
    END IF;
    RETURN OLD;
END;
$$;

CREATE FUNCTION pqcscan_require_identity_provider_binding_transition()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.web_identity_provider_transitions t
        WHERE t.organization_id=NEW.organization_id AND t.access_plane=NEW.access_plane
          AND (t.outcome_json->'binding'->>'version')::bigint=NEW.version
          AND t.outcome_json->'binding'->>'provider_id'=NEW.provider_id
          AND t.action=CASE TG_OP WHEN 'INSERT' THEN 'ENABLE' ELSE 'ROLLBACK' END
    ) THEN
        RAISE EXCEPTION 'identity provider binding transition receipt is required' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION pqcscan_require_identity_provider_test_transition() FROM PUBLIC;
REVOKE ALL ON FUNCTION pqcscan_require_identity_provider_transition_receipt() FROM PUBLIC;
REVOKE ALL ON FUNCTION pqcscan_reject_identity_provider_transition_mutation() FROM PUBLIC;
REVOKE ALL ON FUNCTION pqcscan_require_identity_provider_binding_transition() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER web_identity_provider_candidates_transition_receipt
    AFTER UPDATE ON web_identity_provider_candidates DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_identity_provider_transition_receipt();
CREATE TRIGGER web_identity_provider_transitions_immutable BEFORE UPDATE OR DELETE ON web_identity_provider_transitions
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_identity_provider_transition_mutation();
CREATE CONSTRAINT TRIGGER web_identity_provider_bindings_transition_required
    AFTER INSERT OR UPDATE ON web_identity_provider_bindings DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_identity_provider_binding_transition();

ALTER TABLE web_identity_provider_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_identity_provider_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY web_identity_provider_bindings_tenant_isolation ON web_identity_provider_bindings
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));
ALTER TABLE web_identity_provider_transitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_identity_provider_transitions FORCE ROW LEVEL SECURITY;
CREATE POLICY web_identity_provider_transitions_tenant_isolation ON web_identity_provider_transitions
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

GRANT SELECT,INSERT,UPDATE ON web_identity_provider_bindings TO pqcscan_app;
REVOKE DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_identity_provider_bindings FROM pqcscan_app;
GRANT SELECT,INSERT ON web_identity_provider_transitions TO pqcscan_app;
REVOKE UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_identity_provider_transitions FROM pqcscan_app;
GRANT UPDATE (state,version,latest_test_id,updated_at,activated_at,disabled_at) ON web_identity_provider_candidates TO pqcscan_app;

COMMENT ON TABLE web_identity_provider_bindings IS 'One governed current identity provider per organization access plane with a bounded explicit rollback target';
COMMENT ON TABLE web_identity_provider_transitions IS 'Immutable atomic provider enablement and explicit rollback receipts; no provider credential body is stored';
