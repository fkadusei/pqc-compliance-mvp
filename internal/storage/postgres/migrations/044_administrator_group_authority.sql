CREATE TABLE web_administrator_groups (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    group_id text NOT NULL CHECK (group_id = 'organization-administrators'),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128 AND display_name !~ '[\r\n]'),
    source_kind text NOT NULL CHECK (source_kind IN ('LOCAL_MEMBERSHIP','EXTERNAL_PROVIDER_GROUP')),
    provider_id text NOT NULL CHECK (provider_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    external_group_id text CHECK (char_length(external_group_id) BETWEEN 1 AND 512 AND external_group_id !~ '[\r\n]'),
    role text NOT NULL CHECK (role = 'organization-admin'),
    state text NOT NULL CHECK (state IN ('STAGED','ACTIVE','RETIRED')),
    version bigint NOT NULL CHECK (version > 0),
    membership_version bigint NOT NULL CHECK (membership_version >= 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    activated_at timestamptz,
    retired_at timestamptz,
    PRIMARY KEY (organization_id,group_id),
    UNIQUE (organization_id,role),
    CHECK (
        (source_kind = 'LOCAL_MEMBERSHIP' AND provider_id = 'local-managed' AND external_group_id IS NULL AND membership_version > 0)
        OR
        (source_kind = 'EXTERNAL_PROVIDER_GROUP' AND provider_id <> 'local-managed' AND external_group_id IS NOT NULL AND membership_version = 0)
    ),
    CHECK (
        (state = 'STAGED' AND activated_at IS NULL AND retired_at IS NULL)
        OR
        (state = 'ACTIVE' AND activated_at IS NOT NULL AND retired_at IS NULL)
        OR
        (state = 'RETIRED' AND activated_at IS NOT NULL AND retired_at IS NOT NULL)
    ),
    CHECK (updated_at >= created_at),
    CHECK (activated_at IS NULL OR activated_at >= created_at),
    CHECK (retired_at IS NULL OR retired_at >= activated_at)
);

ALTER TABLE web_production_local_principals
    ADD CONSTRAINT web_production_local_principals_membership_identity_key
    UNIQUE (organization_id,account_id,application_subject);

CREATE TABLE web_administrator_group_memberships (
    organization_id text NOT NULL,
    group_id text NOT NULL,
    account_id text NOT NULL,
    application_subject text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    state text NOT NULL CHECK (state IN ('ACTIVE','REMOVED')),
    version bigint NOT NULL CHECK (version > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    removed_at timestamptz,
    PRIMARY KEY (organization_id,group_id,account_id),
    UNIQUE (organization_id,group_id,application_subject),
    FOREIGN KEY (organization_id,group_id) REFERENCES web_administrator_groups(organization_id,group_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id,account_id,application_subject)
        REFERENCES web_production_local_principals(organization_id,account_id,application_subject) ON DELETE RESTRICT,
    CHECK ((state = 'ACTIVE' AND removed_at IS NULL) OR (state = 'REMOVED' AND removed_at IS NOT NULL)),
    CHECK (updated_at >= created_at),
    CHECK (removed_at IS NULL OR removed_at >= created_at)
);

CREATE TABLE web_administrator_group_receipts (
    organization_id text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    group_id text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    action text NOT NULL CHECK (action IN ('STAGE_GROUP','ADD_MEMBER','REMOVE_MEMBER')),
    request_json jsonb NOT NULL CHECK (jsonb_typeof(request_json) = 'object' AND octet_length(request_json::text) <= 16384),
    outcome_json jsonb NOT NULL CHECK (jsonb_typeof(outcome_json) = 'object' AND octet_length(outcome_json::text) <= 16384),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,request_id),
    FOREIGN KEY (organization_id,group_id) REFERENCES web_administrator_groups(organization_id,group_id) ON DELETE RESTRICT
);

CREATE OR REPLACE FUNCTION pqcscan_require_local_administrator_group()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM web_administrator_groups g
        WHERE g.organization_id = NEW.organization_id
          AND g.group_id = NEW.group_id
          AND g.source_kind = 'LOCAL_MEMBERSHIP'
    ) THEN
        RAISE EXCEPTION 'administrator membership requires local group authority' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER web_administrator_group_memberships_local_source
    BEFORE INSERT OR UPDATE ON web_administrator_group_memberships
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_local_administrator_group();

CREATE OR REPLACE FUNCTION pqcscan_reject_administrator_group_receipt_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'administrator group receipts are immutable' USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER web_administrator_group_receipts_immutable
    BEFORE UPDATE OR DELETE ON web_administrator_group_receipts
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_administrator_group_receipt_mutation();

ALTER TABLE web_administrator_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_administrator_groups FORCE ROW LEVEL SECURITY;
CREATE POLICY web_administrator_groups_tenant_isolation ON web_administrator_groups
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE web_administrator_group_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_administrator_group_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY web_administrator_group_memberships_tenant_isolation ON web_administrator_group_memberships
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE web_administrator_group_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_administrator_group_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_administrator_group_receipts_tenant_isolation ON web_administrator_group_receipts
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON web_administrator_groups TO pqcscan_app;
GRANT UPDATE (version,membership_version,updated_at) ON web_administrator_groups TO pqcscan_app;
REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_administrator_groups FROM pqcscan_app;

GRANT SELECT, INSERT ON web_administrator_group_memberships TO pqcscan_app;
GRANT UPDATE (state,version,updated_at,removed_at) ON web_administrator_group_memberships TO pqcscan_app;
REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_administrator_group_memberships FROM pqcscan_app;

GRANT SELECT, INSERT ON web_administrator_group_receipts TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_administrator_group_receipts FROM pqcscan_app;

COMMENT ON TABLE web_administrator_groups IS
    'Organization-scoped administrator role authority; names and target/provider claims cannot grant authority';
COMMENT ON TABLE web_administrator_group_memberships IS
    'Versioned production local membership in the one governed organization-administrator group';
COMMENT ON TABLE web_administrator_group_receipts IS
    'Append-only secret-free idempotency outcomes for administrator group staging and membership changes';
