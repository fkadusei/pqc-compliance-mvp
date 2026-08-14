ALTER TABLE scan_job_failures
    DROP CONSTRAINT scan_job_failures_disposition_check;
ALTER TABLE scan_job_failures
    ADD CONSTRAINT scan_job_failures_disposition_check CHECK (
        disposition IN ('RETRY_QUEUED', 'FAILED', 'DEAD_LETTERED', 'CANCELLED')
    );
