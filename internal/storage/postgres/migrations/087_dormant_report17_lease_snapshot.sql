-- Reserve an explicit durable lease-capability slot without enabling issuance.
-- Existing and newly created leases remain capability-free until a later
-- reviewed migration replaces the null-only constraint and the server
-- validates the exact job/profile/runner authority at lease write time.
ALTER TABLE scan_leases
    ADD COLUMN source_context_report_schema_version text,
    ADD COLUMN source_context_schema_version text,
    ADD COLUMN source_context_result_schema_version text;

ALTER TABLE scan_leases
    ADD CONSTRAINT scan_leases_source_context_capability_dormant CHECK (
        source_context_report_schema_version IS NULL AND
        source_context_schema_version IS NULL AND
        source_context_result_schema_version IS NULL
    );

COMMENT ON CONSTRAINT scan_leases_source_context_capability_dormant ON scan_leases IS
    'Report 1.7 source-context capability is reserved but cannot be issued or stored in this migration';
