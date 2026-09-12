CREATE TABLE web_provider_change_policies (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    access_plane text NOT NULL CHECK (access_plane IN ('ADMINISTRATION','USER')),
    version bigint NOT NULL CHECK (version = 1),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    minimum_strength text NOT NULL CHECK (minimum_strength = 'AAL1'),
    maximum_authentication_age_seconds integer NOT NULL CHECK (maximum_authentication_age_seconds = 900),
    require_approval boolean NOT NULL CHECK (require_approval = false),
    policy_digest text NOT NULL CHECK (policy_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    actor_subject text NOT NULL CHECK (actor_subject = 'system:organization-provisioning'),
    created_at timestamptz NOT NULL CHECK (created_at = date_trunc('second',created_at)),
    PRIMARY KEY (organization_id,access_plane,version),
    UNIQUE (organization_id,access_plane),
    UNIQUE (organization_id,access_plane,policy_digest)
);

CREATE TABLE web_provider_change_approvals (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    approval_id text NOT NULL CHECK (approval_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    access_plane text NOT NULL CHECK (access_plane IN ('ADMINISTRATION','USER')),
    actor_subject text NOT NULL CHECK (char_length(actor_subject) BETWEEN 1 AND 512 AND actor_subject=btrim(actor_subject) AND actor_subject !~ '[[:cntrl:]]'),
    approver_subject text NOT NULL CHECK (char_length(approver_subject) BETWEEN 1 AND 512 AND approver_subject=btrim(approver_subject) AND approver_subject !~ '[[:cntrl:]]' AND approver_subject<>actor_subject),
    command_digest text NOT NULL CHECK (command_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    policy_digest text NOT NULL CHECK (policy_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    approved_at timestamptz NOT NULL CHECK (approved_at = date_trunc('second',approved_at)),
    expires_at timestamptz NOT NULL CHECK (expires_at = date_trunc('second',expires_at) AND expires_at>approved_at AND expires_at<=approved_at+interval '5 minutes'),
    PRIMARY KEY (organization_id,approval_id),
    UNIQUE (organization_id,actor_subject,approver_subject,command_digest,policy_digest),
    FOREIGN KEY (organization_id,access_plane,policy_digest)
        REFERENCES web_provider_change_policies(organization_id,access_plane,policy_digest) ON DELETE RESTRICT
);

CREATE FUNCTION pqcscan_reject_provider_change_governance_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP='DELETE' AND current_user<>'pqcscan_app' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'provider change governance records are immutable' USING ERRCODE='55000';
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_reject_provider_change_governance_mutation() FROM PUBLIC;

CREATE TRIGGER web_provider_change_policies_immutable
    BEFORE UPDATE OR DELETE ON web_provider_change_policies
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_provider_change_governance_mutation();
CREATE TRIGGER web_provider_change_approvals_immutable
    BEFORE UPDATE OR DELETE ON web_provider_change_approvals
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_provider_change_governance_mutation();

CREATE FUNCTION pqcscan_require_provider_change_policy_audit() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.audit_events a
        WHERE a.organization_id=NEW.organization_id
          AND a.action='identity_provider.change_policy_initialized'
          AND a.object_type='identity_provider_change_policy'
          AND a.object_id=NEW.access_plane
          AND a.details->>'version'=NEW.version::text
          AND a.details->>'policy_digest'=NEW.policy_digest
    ) THEN
        RAISE EXCEPTION 'provider change policy requires matching audit' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_require_provider_change_policy_audit() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER web_provider_change_policies_audit
    AFTER INSERT ON web_provider_change_policies DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_provider_change_policy_audit();

ALTER TABLE web_provider_change_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_provider_change_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY web_provider_change_policies_tenant ON web_provider_change_policies
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

ALTER TABLE web_provider_change_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_provider_change_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY web_provider_change_approvals_tenant ON web_provider_change_approvals
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

REVOKE ALL ON web_provider_change_policies,web_provider_change_approvals FROM PUBLIC,pqcscan_app;
GRANT SELECT,INSERT ON web_provider_change_policies TO pqcscan_app;
GRANT SELECT ON web_provider_change_approvals TO pqcscan_app;

COMMENT ON TABLE web_provider_change_policies IS
    'Append-only provider-change policy; migration 075 permits only the explicit product baseline until the guarded authoring lifecycle is added';
COMMENT ON TABLE web_provider_change_approvals IS
    'Immutable exact actor/approver/command/current-policy approval metadata; no browser bearer, credential, token or provider body';
