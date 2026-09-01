CREATE TABLE web_production_local_user_invitations (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    invitation_id text NOT NULL CHECK (invitation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    provision_request_id text NOT NULL CHECK (provision_request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    actor_account_id text NOT NULL CHECK (actor_account_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    actor_subject text NOT NULL CHECK (actor_subject ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,255}$'),
    expected_actor_credential_version bigint NOT NULL CHECK (expected_actor_credential_version > 0),
    expected_actor_lifecycle_version bigint NOT NULL CHECK (expected_actor_lifecycle_version > 0),
    expected_actor_revocation_version bigint NOT NULL CHECK (expected_actor_revocation_version > 0),
    account_id text NOT NULL CHECK (account_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' AND account_id <> actor_account_id),
    username text NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._@-]{2,63}$'),
    application_subject text NOT NULL CHECK (application_subject ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,255}$'),
    roles_json jsonb NOT NULL CHECK (
        jsonb_typeof(roles_json)='array' AND jsonb_array_length(roles_json) BETWEEN 1 AND 4
        AND roles_json <@ '["security-analyst","auditor","asset-owner","executive-viewer"]'::jsonb
    ),
    digest_profile text NOT NULL CHECK (digest_profile = 'opaque-random-sha3-384-v1'),
    digest_purpose text NOT NULL CHECK (digest_purpose = 'local-user-activation'),
    digest_value text NOT NULL CHECK (digest_value ~ '^[0-9a-f]{96}$'),
    state text NOT NULL CHECK (state IN ('ACTIVE','CONSUMED','EXPIRED','REVOKED')),
    version bigint NOT NULL CHECK (version > 0),
    expires_at timestamptz NOT NULL,
    closed_at timestamptz,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,invitation_id),
    UNIQUE (organization_id,provision_request_id),
    UNIQUE (organization_id,digest_profile,digest_purpose,digest_value),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours'),
    CHECK ((state='ACTIVE' AND version=1 AND closed_at IS NULL)
        OR (state='CONSUMED' AND version=2 AND closed_at IS NOT NULL AND closed_at >= created_at AND closed_at <= expires_at)
        OR (state='EXPIRED' AND version=2 AND closed_at IS NOT NULL AND closed_at >= expires_at)
        OR (state='REVOKED' AND version=2 AND closed_at IS NOT NULL AND closed_at >= created_at AND closed_at < expires_at))
);

CREATE UNIQUE INDEX web_production_local_user_invitations_active_account
    ON web_production_local_user_invitations (organization_id,account_id) WHERE state='ACTIVE';
CREATE UNIQUE INDEX web_production_local_user_invitations_active_username
    ON web_production_local_user_invitations (organization_id,username) WHERE state='ACTIVE';
CREATE UNIQUE INDEX web_production_local_user_invitations_active_subject
    ON web_production_local_user_invitations (organization_id,application_subject) WHERE state='ACTIVE';

CREATE TABLE web_production_local_user_activation_receipts (
    organization_id text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    invitation_id text NOT NULL,
    account_id text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json)='object' AND octet_length(request_json::text) <= 4096),
    outcome_json jsonb NOT NULL CHECK (jsonb_typeof(outcome_json)='object' AND octet_length(outcome_json::text) <= 8192),
    activated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id),
    UNIQUE (organization_id,invitation_id),
    FOREIGN KEY (organization_id,invitation_id)
        REFERENCES web_production_local_user_invitations(organization_id,invitation_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,account_id)
        REFERENCES web_production_local_accounts(organization_id,account_id) ON DELETE RESTRICT
);

CREATE TABLE web_production_local_user_invitation_receipts (
    organization_id text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    invitation_id text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    action text NOT NULL CHECK (action='REVOKE'),
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json)='object' AND octet_length(request_json::text) <= 4096),
    outcome_json jsonb NOT NULL CHECK (jsonb_typeof(outcome_json)='object' AND octet_length(outcome_json::text) <= 8192),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id),
    FOREIGN KEY (organization_id,invitation_id)
        REFERENCES web_production_local_user_invitations(organization_id,invitation_id) ON DELETE RESTRICT
);

CREATE OR REPLACE FUNCTION pqcscan_validate_ordinary_user_invitation_roles()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    role_count integer;
    distinct_count integer;
BEGIN
    SELECT count(*),count(DISTINCT value) INTO role_count,distinct_count
    FROM jsonb_array_elements_text(NEW.roles_json);
    IF role_count <> distinct_count THEN
        RAISE EXCEPTION 'ordinary user invitation roles are not canonical' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER web_production_local_user_invitations_roles
    BEFORE INSERT OR UPDATE OF roles_json ON web_production_local_user_invitations
    FOR EACH ROW EXECUTE FUNCTION pqcscan_validate_ordinary_user_invitation_roles();

CREATE OR REPLACE FUNCTION pqcscan_reject_ordinary_user_activation_receipt_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_user='pqcscan_app' THEN
        RAISE EXCEPTION 'ordinary user activation receipts are immutable' USING ERRCODE='55000';
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER web_production_local_user_activation_receipts_immutable
    BEFORE UPDATE OR DELETE ON web_production_local_user_activation_receipts
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_ordinary_user_activation_receipt_mutation();

CREATE TRIGGER web_production_local_user_invitation_receipts_immutable
    BEFORE UPDATE OR DELETE ON web_production_local_user_invitation_receipts
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_ordinary_user_activation_receipt_mutation();

CREATE OR REPLACE FUNCTION pqcscan_require_ordinary_user_activation_receipt()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state='CONSUMED' AND NOT EXISTS (
        SELECT 1
        FROM web_production_local_user_activation_receipts r
        JOIN web_production_local_accounts a
          ON a.organization_id=r.organization_id AND a.account_id=r.account_id
        JOIN web_production_local_principals p
          ON p.organization_id=a.organization_id AND p.account_id=a.account_id
        WHERE r.organization_id=NEW.organization_id AND r.invitation_id=NEW.invitation_id
          AND r.account_id=NEW.account_id AND r.activated_at=NEW.closed_at
          AND a.username=NEW.username AND a.state='ACTIVE' AND a.activated_at=NEW.closed_at
          AND p.application_subject=NEW.application_subject AND p.roles_json=NEW.roles_json
    ) THEN
        RAISE EXCEPTION 'ordinary user activation receipt is required' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE CONSTRAINT TRIGGER web_production_local_user_invitations_activation_receipt
    AFTER UPDATE ON web_production_local_user_invitations
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_ordinary_user_activation_receipt();

ALTER TABLE web_production_local_user_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_local_user_invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_local_user_invitations_tenant_isolation ON web_production_local_user_invitations
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

ALTER TABLE web_production_local_user_activation_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_local_user_activation_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_local_user_activation_receipts_tenant_isolation ON web_production_local_user_activation_receipts
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

ALTER TABLE web_production_local_user_invitation_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_local_user_invitation_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_local_user_invitation_receipts_tenant_isolation ON web_production_local_user_invitation_receipts
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

GRANT SELECT,INSERT ON web_production_local_user_invitations TO pqcscan_app;
GRANT UPDATE (state,version,closed_at) ON web_production_local_user_invitations TO pqcscan_app;
REVOKE DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_production_local_user_invitations FROM pqcscan_app;

GRANT SELECT,INSERT ON web_production_local_user_activation_receipts TO pqcscan_app;
REVOKE UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_production_local_user_activation_receipts FROM pqcscan_app;

GRANT SELECT,INSERT ON web_production_local_user_invitation_receipts TO pqcscan_app;
REVOKE UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_production_local_user_invitation_receipts FROM pqcscan_app;

COMMENT ON TABLE web_production_local_user_invitations IS
    'Private-administrator ordinary-user invitation authority; capability and password bodies, email and security questions are forbidden';
COMMENT ON TABLE web_production_local_user_activation_receipts IS
    'Immutable safe receipt for one-use ordinary managed-local user activation; capability and password bodies are forbidden';
COMMENT ON TABLE web_production_local_user_invitation_receipts IS
    'Immutable private-administrator invitation revocation receipts; capability and password bodies are forbidden';
COMMENT ON FUNCTION pqcscan_reject_ordinary_user_activation_receipt_mutation() IS
    'Application receipts are append-only; the separately governed database administrator retains controlled tenant cleanup authority';
