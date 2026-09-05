CREATE TABLE web_identity_provider_candidates (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    provider_id text NOT NULL CHECK (provider_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128 AND display_name !~ '[[:cntrl:]]'),
    access_plane text NOT NULL CHECK (access_plane IN ('ADMINISTRATION','USER')),
    state text NOT NULL CHECK (state IN ('DRAFT','STAGED','TESTED','ACTIVE','DISABLED','REVOKED')),
    version bigint NOT NULL CHECK (version > 0),
    configuration_digest text NOT NULL CHECK (configuration_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    identity_profile text NOT NULL CHECK (identity_profile IN ('oidc_v1','saml_brokered_v1')),
    mfa_profile text NOT NULL CHECK (mfa_profile IN ('none','identity_provider_mfa_v1','identity_provider_phishing_resistant_v1')),
    assurance_policy text NOT NULL CHECK (assurance_policy IN ('baseline','enhanced','high_assurance')),
    authority_url text NOT NULL CHECK (authority_url ~ '^https://[^[:space:]]{1,2039}$'),
    relying_party_id text NOT NULL CHECK (char_length(relying_party_id) BETWEEN 1 AND 256 AND relying_party_id !~ '[[:cntrl:]]'),
    callback_url text NOT NULL CHECK (callback_url ~ '^https://[^[:space:]]{1,2039}$'),
    metadata_url text CHECK (metadata_url ~ '^https://[^[:space:]]{1,2039}$'),
    group_claim text NOT NULL CHECK (group_claim ~ '^[A-Za-z][A-Za-z0-9_-]{0,63}$'),
    external_group_id text NOT NULL CHECK (char_length(external_group_id) BETWEEN 1 AND 512 AND external_group_id !~ '[[:cntrl:]]'),
    required_acr text NOT NULL CHECK (char_length(required_acr) BETWEEN 1 AND 256 AND required_acr !~ '[[:cntrl:]]'),
    required_amr_json jsonb NOT NULL CHECK (jsonb_typeof(required_amr_json)='array' AND jsonb_array_length(required_amr_json) BETWEEN 1 AND 16),
    maximum_authentication_age_seconds integer NOT NULL CHECK (maximum_authentication_age_seconds BETWEEN 60 AND 600),
    public_trust_reference text NOT NULL CHECK (public_trust_reference ~ '^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$'),
    credential_reference text CHECK (credential_reference ~ '^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$'),
    latest_test_id text CHECK (latest_test_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    activated_at timestamptz,
    disabled_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (organization_id,provider_id),
    CHECK (updated_at >= created_at),
    CHECK ((state IN ('DRAFT','STAGED') AND latest_test_id IS NULL AND activated_at IS NULL AND disabled_at IS NULL AND revoked_at IS NULL)
        OR (state='TESTED' AND latest_test_id IS NOT NULL AND activated_at IS NULL AND disabled_at IS NULL AND revoked_at IS NULL)
        OR (state='ACTIVE' AND latest_test_id IS NOT NULL AND activated_at IS NOT NULL AND disabled_at IS NULL AND revoked_at IS NULL)
        OR (state='DISABLED' AND latest_test_id IS NOT NULL AND activated_at IS NOT NULL AND disabled_at IS NOT NULL AND revoked_at IS NULL)
        OR (state='REVOKED' AND revoked_at IS NOT NULL AND disabled_at IS NULL)),
    CHECK (activated_at IS NULL OR (activated_at >= created_at AND activated_at <= updated_at)),
    CHECK (disabled_at IS NULL OR (activated_at IS NOT NULL AND disabled_at >= activated_at AND disabled_at <= updated_at)),
    CHECK (revoked_at IS NULL OR (revoked_at >= created_at AND revoked_at <= updated_at))
);

CREATE TABLE web_identity_provider_tests (
    organization_id text NOT NULL,
    provider_id text NOT NULL,
    test_id text NOT NULL CHECK (test_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    provider_version bigint NOT NULL CHECK (provider_version > 0),
    configuration_digest text NOT NULL CHECK (configuration_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    access_plane text NOT NULL CHECK (access_plane IN ('ADMINISTRATION','USER')),
    identity_profile text NOT NULL CHECK (identity_profile IN ('oidc_v1','saml_brokered_v1')),
    issuer text NOT NULL CHECK (issuer ~ '^https://[^[:space:]]{1,2039}$'),
    immutable_subject text NOT NULL CHECK (char_length(immutable_subject) BETWEEN 1 AND 512 AND immutable_subject !~ '[[:cntrl:]]'),
    external_group_id text NOT NULL CHECK (char_length(external_group_id) BETWEEN 1 AND 512 AND external_group_id !~ '[[:cntrl:]]'),
    acr text NOT NULL CHECK (char_length(acr) BETWEEN 1 AND 256 AND acr !~ '[[:cntrl:]]'),
    amr_json jsonb NOT NULL CHECK (jsonb_typeof(amr_json)='array' AND jsonb_array_length(amr_json) BETWEEN 1 AND 16),
    authentication_strength text NOT NULL CHECK (authentication_strength IN ('AAL1','AAL2','AAL3')),
    authenticated_at timestamptz NOT NULL,
    tested_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,test_id),
    UNIQUE (organization_id,request_id),
    FOREIGN KEY (organization_id,provider_id) REFERENCES web_identity_provider_candidates(organization_id,provider_id) ON DELETE RESTRICT,
    CHECK (authenticated_at <= tested_at AND expires_at > tested_at AND expires_at <= tested_at + interval '10 minutes')
);

CREATE TABLE web_identity_provider_policy_evidence (
    organization_id text NOT NULL,
    evidence_id text NOT NULL CHECK (evidence_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    provider_id text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    provider_version bigint NOT NULL CHECK (provider_version > 0),
    test_id text NOT NULL,
    access_plane text NOT NULL CHECK (access_plane IN ('ADMINISTRATION','USER')),
    policy_id text NOT NULL CHECK (policy_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    policy_version bigint NOT NULL CHECK (policy_version > 0),
    policy_digest text NOT NULL CHECK (policy_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    requirements_json jsonb NOT NULL CHECK (jsonb_typeof(requirements_json)='array' AND jsonb_array_length(requirements_json) BETWEEN 1 AND 8),
    evidence_references_json jsonb NOT NULL CHECK (jsonb_typeof(evidence_references_json)='array' AND jsonb_array_length(evidence_references_json) BETWEEN 1 AND 8),
    evaluated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,evidence_id),
    FOREIGN KEY (organization_id,provider_id) REFERENCES web_identity_provider_candidates(organization_id,provider_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,test_id) REFERENCES web_identity_provider_tests(organization_id,test_id) ON DELETE RESTRICT,
    CHECK (expires_at > evaluated_at AND expires_at <= evaluated_at + interval '24 hours'),
    CHECK (jsonb_array_length(requirements_json)=jsonb_array_length(evidence_references_json))
);

CREATE TABLE web_identity_provider_receipts (
    organization_id text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    provider_id text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    action text NOT NULL CHECK (action IN ('CREATE','TEST','POLICY_EVIDENCE')),
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json)='object' AND octet_length(request_json::text) <= 32768),
    outcome_json jsonb NOT NULL CHECK (jsonb_typeof(outcome_json)='object' AND octet_length(outcome_json::text) <= 32768),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id),
    FOREIGN KEY (organization_id,provider_id) REFERENCES web_identity_provider_candidates(organization_id,provider_id) ON DELETE RESTRICT
);

CREATE OR REPLACE FUNCTION pqcscan_validate_identity_provider_arrays()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE values_text text[]; refs_text text[];
BEGIN
    IF TG_TABLE_NAME='web_identity_provider_candidates' THEN
        SELECT array_agg(value ORDER BY ordinality) INTO values_text
        FROM jsonb_array_elements_text(NEW.required_amr_json) WITH ORDINALITY AS x(value,ordinality);
        IF EXISTS (SELECT 1 FROM unnest(values_text) v WHERE char_length(v) NOT BETWEEN 1 AND 128 OR v ~ '[[:cntrl:]]')
           OR values_text <> (SELECT array_agg(v ORDER BY v) FROM unnest(values_text) v)
           OR cardinality(values_text) <> (SELECT count(DISTINCT v) FROM unnest(values_text) v) THEN
            RAISE EXCEPTION 'provider AMR values are not canonical' USING ERRCODE='23514';
        END IF;
    ELSIF TG_TABLE_NAME='web_identity_provider_tests' THEN
        SELECT array_agg(value ORDER BY ordinality) INTO values_text
        FROM jsonb_array_elements_text(NEW.amr_json) WITH ORDINALITY AS x(value,ordinality);
        IF EXISTS (SELECT 1 FROM unnest(values_text) v WHERE char_length(v) NOT BETWEEN 1 AND 128 OR v ~ '[[:cntrl:]]')
           OR values_text <> (SELECT array_agg(v ORDER BY v) FROM unnest(values_text) v)
           OR cardinality(values_text) <> (SELECT count(DISTINCT v) FROM unnest(values_text) v) THEN
            RAISE EXCEPTION 'provider test AMR values are not canonical' USING ERRCODE='23514';
        END IF;
    ELSE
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

CREATE TRIGGER web_identity_provider_candidates_arrays BEFORE INSERT ON web_identity_provider_candidates
    FOR EACH ROW EXECUTE FUNCTION pqcscan_validate_identity_provider_arrays();
CREATE TRIGGER web_identity_provider_tests_arrays BEFORE INSERT ON web_identity_provider_tests
    FOR EACH ROW EXECUTE FUNCTION pqcscan_validate_identity_provider_arrays();
CREATE TRIGGER web_identity_provider_policy_evidence_arrays BEFORE INSERT ON web_identity_provider_policy_evidence
    FOR EACH ROW EXECUTE FUNCTION pqcscan_validate_identity_provider_arrays();

CREATE OR REPLACE FUNCTION pqcscan_reject_identity_provider_immutable_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'identity provider record is immutable' USING ERRCODE='55000';
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_reject_identity_provider_immutable_mutation() FROM PUBLIC;

CREATE TRIGGER web_identity_provider_tests_immutable BEFORE UPDATE OR DELETE ON web_identity_provider_tests
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_identity_provider_immutable_mutation();
CREATE TRIGGER web_identity_provider_policy_evidence_immutable BEFORE UPDATE OR DELETE ON web_identity_provider_policy_evidence
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_identity_provider_immutable_mutation();
CREATE TRIGGER web_identity_provider_receipts_immutable BEFORE UPDATE OR DELETE ON web_identity_provider_receipts
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_identity_provider_immutable_mutation();

ALTER TABLE web_identity_provider_candidates ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_identity_provider_candidates FORCE ROW LEVEL SECURITY;
CREATE POLICY web_identity_provider_candidates_tenant_isolation ON web_identity_provider_candidates
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));
ALTER TABLE web_identity_provider_tests ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_identity_provider_tests FORCE ROW LEVEL SECURITY;
CREATE POLICY web_identity_provider_tests_tenant_isolation ON web_identity_provider_tests
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));
ALTER TABLE web_identity_provider_policy_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_identity_provider_policy_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY web_identity_provider_policy_evidence_tenant_isolation ON web_identity_provider_policy_evidence
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));
ALTER TABLE web_identity_provider_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_identity_provider_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_identity_provider_receipts_tenant_isolation ON web_identity_provider_receipts
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

GRANT SELECT,INSERT ON web_identity_provider_candidates TO pqcscan_app;
GRANT UPDATE (state,version,latest_test_id,updated_at,activated_at,disabled_at,revoked_at) ON web_identity_provider_candidates TO pqcscan_app;
REVOKE DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_identity_provider_candidates FROM pqcscan_app;
GRANT SELECT,INSERT ON web_identity_provider_tests,web_identity_provider_policy_evidence,web_identity_provider_receipts TO pqcscan_app;
REVOKE UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_identity_provider_tests,web_identity_provider_policy_evidence,web_identity_provider_receipts FROM pqcscan_app;

COMMENT ON TABLE web_identity_provider_candidates IS 'Secret-free versioned OIDC/SAML candidates; credential bodies, tokens, assertions, passwords and private keys are forbidden';
COMMENT ON TABLE web_identity_provider_tests IS 'Immutable minimized one-subject provider tests; raw provider authentication artifacts are forbidden';
COMMENT ON TABLE web_identity_provider_policy_evidence IS 'Immutable optional policy evidence references bound to one tenant/provider/version/test/plane';
COMMENT ON TABLE web_identity_provider_receipts IS 'Immutable exact-replay receipts for provider management before atomic enablement';
