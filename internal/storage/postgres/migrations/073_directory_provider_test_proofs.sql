ALTER TABLE web_identity_provider_tests
    DROP CONSTRAINT web_identity_provider_tests_identity_profile_check,
    DROP CONSTRAINT web_identity_provider_tests_issuer_check,
    ALTER COLUMN issuer DROP NOT NULL,
    ALTER COLUMN acr DROP NOT NULL,
    ADD COLUMN directory_stable_id_kind text,
    ADD COLUMN directory_group_id_kind text;

ALTER TABLE web_identity_provider_tests
    ADD CONSTRAINT web_identity_provider_tests_identity_profile_check
        CHECK (identity_profile IN ('oidc_v1','saml_brokered_v1','ldap_v1')),
    ADD CONSTRAINT web_identity_provider_tests_issuer_check
        CHECK (issuer IS NULL OR (char_length(issuer) BETWEEN 9 AND 2048 AND issuer ~ '^https://[^[:space:]]+$')),
    ADD CONSTRAINT web_identity_provider_tests_profile_shape_check CHECK (
        (
            identity_profile IN ('oidc_v1','saml_brokered_v1')
            AND issuer IS NOT NULL
            AND acr IS NOT NULL
            AND directory_stable_id_kind IS NULL
            AND directory_group_id_kind IS NULL
        ) OR (
            identity_profile='ldap_v1'
            AND issuer IS NULL
            AND acr IS NULL
            AND immutable_subject ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND immutable_subject <> '00000000-0000-0000-0000-000000000000'
            AND external_group_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND external_group_id <> '00000000-0000-0000-0000-000000000000'
            AND amr_json='["pwd"]'::jsonb
            AND authentication_strength='AAL1'
            AND directory_stable_id_kind='ENTRY_UUID'
            AND directory_group_id_kind='ENTRY_UUID'
        )
    );

CREATE TABLE web_directory_provider_test_attempts (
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
    confirmation_profile text NOT NULL CHECK(confirmation_profile='opaque-random-sha3-384-v1'),
    confirmation_purpose text NOT NULL CHECK(confirmation_purpose='provider-mutation'),
    confirmation_digest text NOT NULL CHECK(confirmation_digest ~ '^[0-9a-f]{96}$'),
    claimed_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK(expires_at>claimed_at AND expires_at<=claimed_at+interval '5 minutes'),
    completed_at timestamptz,
    completion_digest text,
    PRIMARY KEY(organization_id,test_id),
    UNIQUE(organization_id,request_id),
    UNIQUE(organization_id,confirmation_digest),
    FOREIGN KEY(organization_id,provider_id) REFERENCES web_identity_provider_candidates(organization_id,provider_id) ON DELETE RESTRICT,
    CHECK ((completed_at IS NULL AND completion_digest IS NULL) OR
      (completed_at IS NOT NULL AND completion_digest IS NOT NULL AND completed_at>=claimed_at
       AND completed_at<expires_at AND completion_digest ~ '^sha3-384:[0-9a-f]{96}$'))
);

ALTER TABLE web_directory_provider_test_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_directory_provider_test_attempts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_directory_provider_test_attempts_tenant ON web_directory_provider_test_attempts
    USING(organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK(organization_id=nullif(current_setting('app.organization_id',true),''));

CREATE FUNCTION pqcscan_immutable_directory_provider_test_attempt() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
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
REVOKE ALL ON FUNCTION pqcscan_immutable_directory_provider_test_attempt() FROM PUBLIC;
CREATE TRIGGER web_directory_provider_test_attempts_immutable BEFORE UPDATE OR DELETE ON web_directory_provider_test_attempts
    FOR EACH ROW EXECUTE FUNCTION pqcscan_immutable_directory_provider_test_attempt();

CREATE FUNCTION pqcscan_require_directory_provider_test_completion() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.completed_at IS NOT NULL AND (NOT EXISTS (
        SELECT 1 FROM public.web_identity_provider_tests t WHERE t.organization_id=NEW.organization_id
        AND t.test_id=NEW.test_id AND t.request_id=NEW.request_id AND t.provider_id=NEW.provider_id
        AND t.provider_version=NEW.provider_version AND t.configuration_digest=NEW.configuration_digest
        AND t.tested_at=NEW.completed_at AND t.access_plane=NEW.access_plane AND t.identity_profile='ldap_v1'
    ) OR NOT EXISTS (
        SELECT 1 FROM public.web_provider_browser_intents i WHERE i.organization_id=NEW.organization_id
        AND i.request_id=NEW.request_id AND i.command_digest=NEW.command_digest AND i.action='test'
        AND i.session_profile=NEW.session_profile AND i.session_digest=NEW.session_digest
        AND i.intent_profile=NEW.confirmation_profile AND i.intent_purpose=NEW.confirmation_purpose
        AND i.intent_digest=NEW.confirmation_digest AND i.consumed_at=NEW.completed_at
        AND i.outcome_json->'candidate'->>'latest_test_id'=NEW.test_id
    )) THEN
        RAISE EXCEPTION 'verified directory test and confirmation receipt required' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_require_directory_provider_test_completion() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER web_directory_provider_test_completion_required
    AFTER UPDATE ON web_directory_provider_test_attempts DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_directory_provider_test_completion();

REVOKE ALL ON web_directory_provider_test_attempts FROM PUBLIC,pqcscan_app;
GRANT SELECT,INSERT,UPDATE(completed_at,completion_digest) ON web_directory_provider_test_attempts TO pqcscan_app;

COMMENT ON TABLE web_directory_provider_test_attempts IS
    'One-use private LDAP candidate-test claims; login, password, raw peer address and directory response bodies are forbidden';
COMMENT ON CONSTRAINT web_identity_provider_tests_profile_shape_check ON web_identity_provider_tests IS
    'Federated and LDAP minimized proofs have disjoint exact shapes; Active Directory remains unavailable';
