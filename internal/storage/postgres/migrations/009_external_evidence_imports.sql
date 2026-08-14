CREATE TABLE IF NOT EXISTS evidence_imports (
    organization_id text NOT NULL,
    import_id text NOT NULL CHECK (import_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    asset_id text NOT NULL,
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    acquisition_type text NOT NULL CHECK (acquisition_type = 'EXTERNAL_EVIDENCE_IMPORT'),
    format text NOT NULL CHECK (format IN ('pqcscan-report-1.4-json','sarif-2.1.0-json','cyclonedx-1.6-json')),
    source_name text NOT NULL CHECK (length(source_name) BETWEEN 1 AND 128),
    source_version text NOT NULL CHECK (length(source_version) BETWEEN 1 AND 256),
    integration_id text NOT NULL CHECK (integration_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    collected_at timestamptz NOT NULL,
    trust text NOT NULL CHECK (trust = 'CUSTOMER_ATTESTED'),
    visibility text NOT NULL CHECK (visibility = 'PARTIAL'),
    readiness_status text NOT NULL CHECK (readiness_status IN ('RED','YELLOW','GRAY')),
    classical_status text NOT NULL CHECK (classical_status IN ('RED','YELLOW','GRAY')),
    standards_status text NOT NULL CHECK (standards_status IN ('RED','YELLOW','GRAY')),
    payload_digest text NOT NULL CHECK (
        payload_digest ~ '^sha256:[0-9a-f]{64}$'
        OR payload_digest ~ '^sha384:[0-9a-f]{96}$'
        OR payload_digest ~ '^sha3-384:[0-9a-f]{96}$'
        OR payload_digest ~ '^sha3-512:[0-9a-f]{128}$'
    ),
    normalization_digest text NOT NULL CHECK (
        normalization_digest ~ '^sha256:[0-9a-f]{64}$'
        OR normalization_digest ~ '^sha384:[0-9a-f]{96}$'
        OR normalization_digest ~ '^sha3-384:[0-9a-f]{96}$'
        OR normalization_digest ~ '^sha3-512:[0-9a-f]{128}$'
    ),
    state text NOT NULL DEFAULT 'REGISTERED' CHECK (state = 'REGISTERED'),
    normalized_json jsonb NOT NULL CHECK (jsonb_typeof(normalized_json) = 'object'),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, import_id),
    FOREIGN KEY (organization_id, asset_id) REFERENCES assets(organization_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS evidence_imports_asset_time
    ON evidence_imports (organization_id, asset_id, collected_at DESC, import_id);

ALTER TABLE evidence_imports ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence_imports FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS evidence_imports_tenant_isolation ON evidence_imports;
CREATE POLICY evidence_imports_tenant_isolation ON evidence_imports
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON evidence_imports TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON evidence_imports FROM pqcscan_app;
