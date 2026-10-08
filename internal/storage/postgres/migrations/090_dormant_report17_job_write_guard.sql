-- Keep job schema 1.3 non-queueable at the database boundary until a
-- separately reviewed operator/profile/runner issuer and compatible
-- worker/result path are ready. Match the immutable JSON schema marker to
-- the indexed column so a missing marker cannot pass via SQL UNKNOWN.
ALTER TABLE scan_jobs
    ADD CONSTRAINT scan_jobs_report17_dormant CHECK (
        job_schema_version IN ('1.0.0', '1.1.0', '1.2.0') AND
        COALESCE(job_json->>'schema_version', '') = job_schema_version
    ) NOT VALID;

ALTER TABLE scan_jobs VALIDATE CONSTRAINT scan_jobs_report17_dormant;

-- Current authenticated creation/dispatch inserts only these columns.
-- Lifecycle code updates only the eight fields below. Neither runtime
-- role may rewrite the immutable job body/schema/asset/actor references.
REVOKE INSERT, UPDATE, DELETE ON scan_jobs FROM pqcscan_app;

GRANT INSERT (
    organization_id, id, asset_id, state, execution_mode, requested_at,
    deadline, requested_by, job_schema_version, job_json
) ON scan_jobs TO pqcscan_app;

GRANT UPDATE (
    state, version, updated_at, cancel_requested_at, cancel_requested_by,
    terminal_reason_code, terminal_at, failure_count
) ON scan_jobs TO pqcscan_app;

COMMENT ON CONSTRAINT scan_jobs_report17_dormant ON scan_jobs IS
    'Report 1.7 job schema 1.3 is reserved but cannot be stored until reviewed activation';
