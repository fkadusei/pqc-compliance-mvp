CREATE TABLE web_provider_change_policy_proposal_withdrawals (
    organization_id text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    proposal_id text NOT NULL,
    access_plane text NOT NULL CHECK (access_plane IN ('ADMINISTRATION','USER')),
    actor_subject text NOT NULL CHECK (char_length(actor_subject) BETWEEN 1 AND 512 AND actor_subject=btrim(actor_subject) AND actor_subject !~ '[[:cntrl:]]'),
    command_digest text NOT NULL CHECK (command_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    current_policy_digest text NOT NULL CHECK (current_policy_digest ~ '^sha3-384:[0-9a-f]{96}$'),
    withdrawn_at timestamptz NOT NULL CHECK (withdrawn_at=date_trunc('second',withdrawn_at)),
    PRIMARY KEY (organization_id,request_id),
    UNIQUE (organization_id,proposal_id),
    CONSTRAINT web_provider_change_policy_withdrawals_exact_proposal_fkey
        FOREIGN KEY (organization_id,proposal_id,access_plane,actor_subject,command_digest,current_policy_digest)
        REFERENCES web_provider_change_policy_proposals(
            organization_id,proposal_id,access_plane,actor_subject,command_digest,current_policy_digest
        ) ON DELETE CASCADE,
    CONSTRAINT web_provider_change_policy_withdrawals_organization_fkey
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE FUNCTION pqcscan_require_provider_change_policy_withdrawal_audit() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.audit_events a WHERE a.organization_id=NEW.organization_id
          AND a.action='identity_provider.change_policy_proposal_withdrawn'
          AND a.object_type='identity_provider_change_policy_proposal' AND a.object_id=NEW.proposal_id
          AND a.actor_id=NEW.actor_subject AND a.details->>'request_id'=NEW.request_id
          AND a.details->>'command_digest'=NEW.command_digest
          AND a.details->>'current_policy_digest'=NEW.current_policy_digest
    ) THEN
        RAISE EXCEPTION 'provider change policy withdrawal requires matching audit' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_require_provider_change_policy_withdrawal_audit() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER web_provider_change_policy_proposal_withdrawals_audit
    AFTER INSERT ON web_provider_change_policy_proposal_withdrawals DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_provider_change_policy_withdrawal_audit();

ALTER TABLE web_provider_change_policy_proposal_withdrawals ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_provider_change_policy_proposal_withdrawals FORCE ROW LEVEL SECURITY;
CREATE POLICY web_provider_change_policy_proposal_withdrawals_tenant ON web_provider_change_policy_proposal_withdrawals
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

REVOKE ALL ON web_provider_change_policy_proposal_withdrawals FROM PUBLIC,pqcscan_app;
GRANT SELECT,INSERT ON web_provider_change_policy_proposal_withdrawals TO pqcscan_app;


CREATE TRIGGER web_provider_change_policy_proposal_withdrawals_immutable
    BEFORE UPDATE OR DELETE ON web_provider_change_policy_proposal_withdrawals
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_provider_change_governance_mutation();

COMMENT ON TABLE web_provider_change_policy_proposal_withdrawals IS
    'Append-only actor-authorized proposal withdrawal; proposal and audit history are never deleted';
