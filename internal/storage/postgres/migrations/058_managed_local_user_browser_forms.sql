CREATE TABLE web_production_local_user_forms (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    form_profile text NOT NULL CHECK (form_profile = 'opaque-random-sha3-384-v1'),
    form_purpose text NOT NULL CHECK (form_purpose = 'local-form'),
    form_digest text NOT NULL CHECK (form_digest ~ '^[0-9a-f]{96}$'),
    binding_profile text NOT NULL CHECK (binding_profile = 'opaque-random-sha3-384-v1'),
    binding_purpose text NOT NULL CHECK (binding_purpose = 'login-binding'),
    binding_digest text NOT NULL CHECK (binding_digest ~ '^[0-9a-f]{96}$'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    kind text NOT NULL CHECK (kind IN ('LOGIN','ACTIVATION')),
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    requested_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (organization_id,form_profile,form_purpose,form_digest),
    UNIQUE (form_profile,form_purpose,form_digest),
    UNIQUE (organization_id,request_id),
    CHECK (requested_at < expires_at AND expires_at <= requested_at + interval '10 minutes'),
    CHECK (consumed_at IS NULL OR (consumed_at >= requested_at AND consumed_at <= expires_at))
);

CREATE INDEX web_production_local_user_forms_active
    ON web_production_local_user_forms (organization_id,expires_at) WHERE consumed_at IS NULL;

CREATE FUNCTION pqcscan_prevent_managed_user_form_reopen()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at THEN
        RAISE EXCEPTION 'managed user form consumption is immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.consumed_at IS NULL OR NEW.consumed_at < OLD.requested_at OR NEW.consumed_at > OLD.expires_at THEN
        RAISE EXCEPTION 'managed user form consumption is invalid' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION pqcscan_prevent_managed_user_form_reopen() FROM PUBLIC;

CREATE TRIGGER web_production_local_user_forms_no_reopen
    BEFORE UPDATE OF consumed_at ON web_production_local_user_forms
    FOR EACH ROW EXECUTE FUNCTION pqcscan_prevent_managed_user_form_reopen();

ALTER TABLE web_production_local_user_forms ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_production_local_user_forms FORCE ROW LEVEL SECURITY;
CREATE POLICY web_production_local_user_forms_tenant_isolation ON web_production_local_user_forms
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT,INSERT ON web_production_local_user_forms TO pqcscan_app;
GRANT UPDATE(consumed_at) ON web_production_local_user_forms TO pqcscan_app;
REVOKE DELETE,TRUNCATE,REFERENCES,TRIGGER ON web_production_local_user_forms FROM pqcscan_app;

COMMENT ON TABLE web_production_local_user_forms IS
    'One-use production ordinary-user form and browser-binding digests only; cookies, passwords, activation capabilities, usernames and request bodies are forbidden';
COMMENT ON FUNCTION pqcscan_prevent_managed_user_form_reopen() IS
    'Prevents consumed production ordinary-user browser authority from being cleared, moved or reused';
