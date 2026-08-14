ALTER TABLE scan_jobs DROP CONSTRAINT scan_jobs_state_check;
ALTER TABLE scan_jobs ADD CONSTRAINT scan_jobs_state_check CHECK (
    state IN ('QUEUED', 'RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED', 'DEAD_LETTERED')
);

ALTER TABLE scan_jobs
    ADD COLUMN cancel_requested_at timestamptz,
    ADD COLUMN cancel_requested_by text,
    ADD COLUMN failure_count integer NOT NULL DEFAULT 0 CHECK (failure_count >= 0),
    ADD COLUMN terminal_reason_code text,
    ADD COLUMN terminal_at timestamptz,
    ADD CONSTRAINT scan_jobs_cancel_request_pair CHECK (
        (cancel_requested_at IS NULL) = (cancel_requested_by IS NULL)
    ),
    ADD CONSTRAINT scan_jobs_terminal_metadata_pair CHECK (
        (terminal_reason_code IS NULL) = (terminal_at IS NULL)
    );

ALTER TABLE scan_leases
    ADD COLUMN last_heartbeat_at timestamptz,
    ADD COLUMN renewal_count integer NOT NULL DEFAULT 0 CHECK (renewal_count >= 0);
UPDATE scan_leases SET last_heartbeat_at = acquired_at WHERE last_heartbeat_at IS NULL;
ALTER TABLE scan_leases
    ALTER COLUMN last_heartbeat_at SET NOT NULL,
    ADD CONSTRAINT scan_leases_heartbeat_chronology CHECK (
        last_heartbeat_at >= acquired_at AND expires_at > last_heartbeat_at
    );

CREATE TABLE scan_job_failures (
    organization_id text NOT NULL,
    report_id text NOT NULL CHECK (report_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    job_id text NOT NULL,
    lease_id text NOT NULL,
    lease_attempt bigint NOT NULL CHECK (lease_attempt > 0),
    runner_id text NOT NULL,
    stage text NOT NULL CHECK (stage IN (
        'ACQUIRE', 'SCAN', 'CLEANUP', 'CONSTRUCT_RESULT', 'SIGN_RESULT', 'PERSIST_OUTBOX'
    )),
    failure_code text NOT NULL CHECK (failure_code IN (
        'TARGET_ACQUISITION_FAILED', 'TARGET_IDENTITY_INVALID', 'SCAN_FAILED', 'CLEANUP_FAILED',
        'RESULT_INVALID', 'SIGNING_FAILED', 'OUTBOX_PERSIST_FAILED'
    )),
    retryable boolean NOT NULL,
    disposition text NOT NULL CHECK (disposition IN ('RETRY_QUEUED', 'FAILED', 'DEAD_LETTERED')),
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, report_id),
    UNIQUE (organization_id, job_id, lease_attempt),
    FOREIGN KEY (organization_id, job_id) REFERENCES scan_jobs(organization_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, lease_id, job_id, lease_attempt)
        REFERENCES scan_leases(organization_id, id, job_id, attempt) ON DELETE RESTRICT
);

ALTER TABLE scan_job_failures ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_job_failures FORCE ROW LEVEL SECURITY;
CREATE POLICY scan_job_failures_tenant_isolation ON scan_job_failures
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON scan_job_failures TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON scan_job_failures FROM pqcscan_app;
