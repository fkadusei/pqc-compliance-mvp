-- Pre-stage the exact report-1.7 lease tuple without enabling issuance.
-- Migration 087's all-NULL constraint remains in force. A later reviewed
-- activation migration may drop only that dormant constraint after the
-- operator/profile/runner and worker/receiver gates are ready.
ALTER TABLE scan_leases
    ADD CONSTRAINT scan_leases_source_context_capability_shape CHECK (
        (source_context_report_schema_version IS NULL AND
         source_context_schema_version IS NULL AND
         source_context_result_schema_version IS NULL)
        OR
        (source_context_report_schema_version IS NOT NULL AND
         source_context_schema_version IS NOT NULL AND
         source_context_result_schema_version IS NOT NULL AND
         source_context_report_schema_version = '1.7.0' AND
         source_context_schema_version = '1.0.0' AND
         source_context_result_schema_version = '1.1.0')
    ) NOT VALID;

ALTER TABLE scan_leases
    VALIDATE CONSTRAINT scan_leases_source_context_capability_shape;

COMMENT ON CONSTRAINT scan_leases_source_context_capability_shape ON scan_leases IS
    'Exact all-or-none report-1.7 lease tuple; migration 087 still forbids non-NULL issuance';
