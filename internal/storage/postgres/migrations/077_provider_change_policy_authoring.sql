ALTER TABLE web_provider_change_policies
    DROP CONSTRAINT web_provider_change_policies_organization_id_access_plane_key,
    DROP CONSTRAINT web_provider_change_policies_version_check,
    DROP CONSTRAINT web_provider_change_policies_minimum_strength_check,
    DROP CONSTRAINT web_provider_change_policies_maximum_authentication_age_s_check,
    DROP CONSTRAINT web_provider_change_policies_require_approval_check,
    DROP CONSTRAINT web_provider_change_policies_actor_subject_check;

ALTER TABLE web_provider_change_policies
    ADD CONSTRAINT web_provider_change_policies_version_positive CHECK (version > 0),
    ADD CONSTRAINT web_provider_change_policies_strength_closed CHECK (minimum_strength IN ('AAL1','AAL2','AAL3')),
    ADD CONSTRAINT web_provider_change_policies_authentication_age_bounded
        CHECK (maximum_authentication_age_seconds BETWEEN 60 AND 86400),
    ADD CONSTRAINT web_provider_change_policies_initial_baseline CHECK (
        version > 1 OR (minimum_strength='AAL1' AND maximum_authentication_age_seconds=900 AND require_approval=false)
    ),
    ADD CONSTRAINT web_provider_change_policies_actor_subject_bounded CHECK (
        char_length(actor_subject) BETWEEN 1 AND 512 AND actor_subject=btrim(actor_subject) AND actor_subject !~ '[[:cntrl:]]'
    ),
    ADD CONSTRAINT web_provider_change_policies_exact_identity
        UNIQUE (organization_id,access_plane,version,policy_digest);

CREATE TABLE web_provider_change_policy_proposals (
    organization_id text NOT NULL,
    proposal_id text NOT NULL CHECK (proposal_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    access_plane text NOT NULL CHECK (access_plane IN ('ADMINISTRATION','USER')),
    actor_subject text NOT NULL CHECK (char_length(actor_subject) BETWEEN 1 AND 512 AND actor_subject=btrim(actor_subject) AND actor_subject !~ '[[:cntrl:]]'),
    current_policy_version bigint NOT NULL CHECK (current_policy_version > 0),
    current_policy_digest text NOT NULL CHECK (current_policy_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    current_minimum_strength text NOT NULL CHECK (current_minimum_strength IN ('AAL1','AAL2','AAL3')),
    current_maximum_authentication_age_seconds integer NOT NULL CHECK (current_maximum_authentication_age_seconds BETWEEN 60 AND 86400),
    current_require_approval boolean NOT NULL,
    proposed_policy_version bigint NOT NULL CHECK (proposed_policy_version=current_policy_version+1),
    proposed_policy_digest text NOT NULL CHECK (proposed_policy_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    proposed_minimum_strength text NOT NULL CHECK (proposed_minimum_strength IN ('AAL1','AAL2','AAL3')),
    proposed_maximum_authentication_age_seconds integer NOT NULL CHECK (proposed_maximum_authentication_age_seconds BETWEEN 60 AND 86400),
    proposed_require_approval boolean NOT NULL,
    command_digest text NOT NULL CHECK (command_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    impact text NOT NULL CHECK (impact IN ('TIGHTENING','RELAXING','MIXED')),
    created_at timestamptz NOT NULL CHECK (created_at=date_trunc('second',created_at)),
    expires_at timestamptz NOT NULL CHECK (expires_at=created_at+interval '15 minutes'),
    PRIMARY KEY (organization_id,proposal_id),
    UNIQUE (organization_id,actor_subject,command_digest,current_policy_digest),
    CONSTRAINT web_provider_change_policy_proposals_current_policy_fkey
        FOREIGN KEY (organization_id,access_plane,current_policy_version,current_policy_digest)
        REFERENCES web_provider_change_policies(organization_id,access_plane,version,policy_digest) ON DELETE CASCADE,
    CONSTRAINT web_provider_change_policy_proposals_organization_fkey
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE web_provider_change_policy_apply_receipts (
    organization_id text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    proposal_id text NOT NULL,
    access_plane text NOT NULL CHECK (access_plane IN ('ADMINISTRATION','USER')),
    actor_subject text NOT NULL CHECK (char_length(actor_subject) BETWEEN 1 AND 512 AND actor_subject=btrim(actor_subject) AND actor_subject !~ '[[:cntrl:]]'),
    command_digest text NOT NULL CHECK (command_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    previous_policy_version bigint NOT NULL CHECK (previous_policy_version > 0),
    previous_policy_digest text NOT NULL CHECK (previous_policy_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    policy_version bigint NOT NULL CHECK (policy_version=previous_policy_version+1),
    policy_digest text NOT NULL CHECK (policy_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    applied_at timestamptz NOT NULL CHECK (applied_at=date_trunc('second',applied_at)),
    PRIMARY KEY (organization_id,request_id),
    UNIQUE (organization_id,proposal_id),
    CONSTRAINT web_provider_change_policy_apply_receipts_proposal_fkey
        FOREIGN KEY (organization_id,proposal_id) REFERENCES web_provider_change_policy_proposals(organization_id,proposal_id) ON DELETE CASCADE,
    CONSTRAINT web_provider_change_policy_apply_receipts_previous_policy_fkey
        FOREIGN KEY (organization_id,access_plane,previous_policy_version,previous_policy_digest)
        REFERENCES web_provider_change_policies(organization_id,access_plane,version,policy_digest) ON DELETE CASCADE,
    CONSTRAINT web_provider_change_policy_apply_receipts_policy_fkey
        FOREIGN KEY (organization_id,access_plane,policy_version,policy_digest)
        REFERENCES web_provider_change_policies(organization_id,access_plane,version,policy_digest) ON DELETE CASCADE,
    CONSTRAINT web_provider_change_policy_apply_receipts_organization_fkey
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE web_provider_change_policy_initializations (
    organization_id text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    actor_subject text NOT NULL CHECK (char_length(actor_subject) BETWEEN 1 AND 512 AND actor_subject=btrim(actor_subject) AND actor_subject !~ '[[:cntrl:]]'),
    administration_access_plane text NOT NULL DEFAULT 'ADMINISTRATION' CHECK (administration_access_plane='ADMINISTRATION'),
    administration_policy_version bigint NOT NULL CHECK (administration_policy_version > 0),
    administration_policy_digest text NOT NULL CHECK (administration_policy_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    user_access_plane text NOT NULL DEFAULT 'USER' CHECK (user_access_plane='USER'),
    user_policy_version bigint NOT NULL CHECK (user_policy_version > 0),
    user_policy_digest text NOT NULL CHECK (user_policy_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    initialized_at timestamptz NOT NULL CHECK (initialized_at=date_trunc('second',initialized_at)),
    PRIMARY KEY (organization_id,request_id),
    CONSTRAINT web_provider_change_policy_initializations_administration_fkey
        FOREIGN KEY (organization_id,administration_access_plane,administration_policy_version,administration_policy_digest)
        REFERENCES web_provider_change_policies(organization_id,access_plane,version,policy_digest) ON DELETE CASCADE,
    CONSTRAINT web_provider_change_policy_initializations_user_fkey
        FOREIGN KEY (organization_id,user_access_plane,user_policy_version,user_policy_digest)
        REFERENCES web_provider_change_policies(organization_id,access_plane,version,policy_digest) ON DELETE CASCADE,
    CONSTRAINT web_provider_change_policy_initializations_organization_fkey
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);

ALTER TABLE web_provider_change_approvals
    ADD COLUMN proposal_id text CHECK (proposal_id IS NULL OR proposal_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    ADD CONSTRAINT web_provider_change_approvals_proposal_fkey
        FOREIGN KEY (organization_id,proposal_id)
        REFERENCES web_provider_change_policy_proposals(organization_id,proposal_id) ON DELETE CASCADE NOT VALID;

CREATE FUNCTION pqcscan_require_provider_change_proposal_audit() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.audit_events a WHERE a.organization_id=NEW.organization_id
          AND a.action='identity_provider.change_policy_proposed'
          AND a.object_type='identity_provider_change_policy_proposal' AND a.object_id=NEW.proposal_id
          AND a.actor_id=NEW.actor_subject AND a.details->>'command_digest'=NEW.command_digest
          AND a.details->>'current_policy_digest'=NEW.current_policy_digest
          AND a.details->>'proposed_policy_digest'=NEW.proposed_policy_digest
    ) THEN
        RAISE EXCEPTION 'provider change policy proposal requires matching audit' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_require_provider_change_proposal_audit() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER web_provider_change_policy_proposals_audit
    AFTER INSERT ON web_provider_change_policy_proposals DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_provider_change_proposal_audit();

CREATE FUNCTION pqcscan_require_provider_change_approval_audit() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.proposal_id IS NULL AND current_user='pqcscan_app' THEN
        RAISE EXCEPTION 'provider change approval requires proposal identity' USING ERRCODE='23514';
    END IF;
    IF NEW.proposal_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.audit_events a WHERE a.organization_id=NEW.organization_id
          AND a.action='identity_provider.change_policy_approved'
          AND a.object_type='identity_provider_change_policy_proposal' AND a.object_id=NEW.proposal_id
          AND a.actor_id=NEW.approver_subject AND a.details->>'command_digest'=NEW.command_digest
          AND a.details->>'policy_digest'=NEW.policy_digest
    ) THEN
        RAISE EXCEPTION 'provider change approval requires matching audit' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_require_provider_change_approval_audit() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER web_provider_change_approvals_audit
    AFTER INSERT ON web_provider_change_approvals DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_provider_change_approval_audit();

CREATE OR REPLACE FUNCTION pqcscan_require_provider_change_policy_audit() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.version=1 AND NOT EXISTS (
        SELECT 1 FROM public.audit_events a WHERE a.organization_id=NEW.organization_id
          AND a.action='identity_provider.change_policy_initialized'
          AND a.object_type='identity_provider_change_policy' AND a.object_id=NEW.access_plane
          AND a.details->>'version'=NEW.version::text AND a.details->>'policy_digest'=NEW.policy_digest
    ) THEN
        RAISE EXCEPTION 'provider change policy requires matching initialization audit' USING ERRCODE='23514';
    END IF;
    IF NEW.version>1 AND NOT EXISTS (
        SELECT 1 FROM public.web_provider_change_policy_apply_receipts r
        JOIN public.audit_events a ON a.organization_id=r.organization_id
          AND a.action='identity_provider.change_policy_applied'
          AND a.object_type='identity_provider_change_policy' AND a.object_id=NEW.access_plane
          AND a.actor_id=NEW.actor_subject AND a.details->>'policy_digest'=NEW.policy_digest
        WHERE r.organization_id=NEW.organization_id AND r.access_plane=NEW.access_plane
          AND r.actor_subject=NEW.actor_subject AND r.policy_version=NEW.version
          AND r.policy_digest=NEW.policy_digest
    ) THEN
        RAISE EXCEPTION 'provider change policy requires matching apply receipt and audit' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION pqcscan_require_provider_change_initialization_audit() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.audit_events a WHERE a.organization_id=NEW.organization_id
          AND a.action='identity_provider.change_policy_existing_tenant_initialized'
          AND a.object_type='identity_provider_change_policy' AND a.object_id=NEW.request_id
          AND a.actor_id=NEW.actor_subject
          AND a.details->>'administration_policy_digest'=NEW.administration_policy_digest
          AND a.details->>'user_policy_digest'=NEW.user_policy_digest
    ) THEN
        RAISE EXCEPTION 'provider change policy initialization requires matching audit' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_require_provider_change_initialization_audit() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER web_provider_change_policy_initializations_audit
    AFTER INSERT ON web_provider_change_policy_initializations DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_provider_change_initialization_audit();

ALTER TABLE web_provider_change_policy_proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_provider_change_policy_proposals FORCE ROW LEVEL SECURITY;
CREATE POLICY web_provider_change_policy_proposals_tenant ON web_provider_change_policy_proposals
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

ALTER TABLE web_provider_change_policy_apply_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_provider_change_policy_apply_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_provider_change_policy_apply_receipts_tenant ON web_provider_change_policy_apply_receipts
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

ALTER TABLE web_provider_change_policy_initializations ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_provider_change_policy_initializations FORCE ROW LEVEL SECURITY;
CREATE POLICY web_provider_change_policy_initializations_tenant ON web_provider_change_policy_initializations
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

REVOKE ALL ON web_provider_change_policy_proposals,web_provider_change_policy_apply_receipts,
    web_provider_change_policy_initializations FROM PUBLIC,pqcscan_app;
GRANT SELECT,INSERT ON web_provider_change_policy_proposals,web_provider_change_policy_apply_receipts,
    web_provider_change_policy_initializations TO pqcscan_app;
GRANT INSERT ON web_provider_change_approvals TO pqcscan_app;

CREATE TRIGGER web_provider_change_policy_proposals_immutable
    BEFORE UPDATE OR DELETE ON web_provider_change_policy_proposals
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_provider_change_governance_mutation();
CREATE TRIGGER web_provider_change_policy_apply_receipts_immutable
    BEFORE UPDATE OR DELETE ON web_provider_change_policy_apply_receipts
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_provider_change_governance_mutation();
CREATE TRIGGER web_provider_change_policy_initializations_immutable
    BEFORE UPDATE OR DELETE ON web_provider_change_policy_initializations
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_provider_change_governance_mutation();

COMMENT ON TABLE web_provider_change_policy_proposals IS
    'Immutable current-policy-bound provider policy proposals; no credentials, browser bearers or provider payloads';
COMMENT ON TABLE web_provider_change_policy_apply_receipts IS
    'Immutable exact policy apply receipts used for replay and audit atomicity';
COMMENT ON TABLE web_provider_change_policy_initializations IS
    'Authenticated exact-baseline initialization receipts for organizations predating migration 075';
