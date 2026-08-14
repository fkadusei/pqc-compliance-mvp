CREATE TABLE IF NOT EXISTS asset_attribute_sets (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 2147483647),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    valid_from timestamptz NOT NULL,
    valid_until timestamptz CHECK (valid_until IS NULL OR valid_until > valid_from),
    provenance_kind text NOT NULL CHECK (provenance_kind IN ('manual', 'import')),
    provenance_source_id text NOT NULL CHECK (length(provenance_source_id) BETWEEN 1 AND 256),
    digest text NOT NULL CHECK (
        digest ~ '^sha256:[0-9a-f]{64}$'
        OR digest ~ '^sha384:[0-9a-f]{96}$'
        OR digest ~ '^sha3-384:[0-9a-f]{96}$'
        OR digest ~ '^sha3-512:[0-9a-f]{128}$'
    ),
    state text NOT NULL DEFAULT 'REGISTERED' CHECK (state = 'REGISTERED'),
    attribute_set_json jsonb NOT NULL CHECK (jsonb_typeof(attribute_set_json) = 'object'),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, asset_id, version),
    FOREIGN KEY (organization_id, asset_id) REFERENCES assets(organization_id, id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS asset_relationships (
    organization_id text NOT NULL,
    id text NOT NULL CHECK (id ~ '^[a-z0-9][a-z0-9._:-]{0,127}$'),
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 2147483647),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    source_asset_id text NOT NULL,
    target_asset_id text NOT NULL,
    type_id text NOT NULL CHECK (type_id ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    valid_from timestamptz NOT NULL,
    valid_until timestamptz CHECK (valid_until IS NULL OR valid_until > valid_from),
    provenance_kind text NOT NULL CHECK (provenance_kind IN ('manual', 'import')),
    provenance_source_id text NOT NULL CHECK (length(provenance_source_id) BETWEEN 1 AND 256),
    digest text NOT NULL CHECK (
        digest ~ '^sha256:[0-9a-f]{64}$'
        OR digest ~ '^sha384:[0-9a-f]{96}$'
        OR digest ~ '^sha3-384:[0-9a-f]{96}$'
        OR digest ~ '^sha3-512:[0-9a-f]{128}$'
    ),
    state text NOT NULL DEFAULT 'REGISTERED' CHECK (state = 'REGISTERED'),
    relationship_json jsonb NOT NULL CHECK (jsonb_typeof(relationship_json) = 'object'),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, id, version),
    CHECK (source_asset_id <> target_asset_id),
    FOREIGN KEY (organization_id, source_asset_id) REFERENCES assets(organization_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, target_asset_id) REFERENCES assets(organization_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS asset_relationships_source_lookup
    ON asset_relationships (organization_id, source_asset_id, type_id, valid_from, id, version);
CREATE INDEX IF NOT EXISTS asset_relationships_target_lookup
    ON asset_relationships (organization_id, target_asset_id, type_id, valid_from, id, version);

ALTER TABLE asset_attribute_sets ENABLE ROW LEVEL SECURITY;
ALTER TABLE asset_attribute_sets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS asset_attribute_sets_tenant_isolation ON asset_attribute_sets;
CREATE POLICY asset_attribute_sets_tenant_isolation ON asset_attribute_sets
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE asset_relationships ENABLE ROW LEVEL SECURITY;
ALTER TABLE asset_relationships FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS asset_relationships_tenant_isolation ON asset_relationships;
CREATE POLICY asset_relationships_tenant_isolation ON asset_relationships
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON asset_attribute_sets, asset_relationships TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON asset_attribute_sets, asset_relationships FROM pqcscan_app;
