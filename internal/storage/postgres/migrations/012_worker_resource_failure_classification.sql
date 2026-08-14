ALTER TABLE scan_job_failures
    DROP CONSTRAINT scan_job_failures_stage_check,
    DROP CONSTRAINT scan_job_failures_failure_code_check;

ALTER TABLE scan_job_failures
    ADD CONSTRAINT scan_job_failures_stage_check CHECK (stage IN (
        'ACQUIRE', 'SCAN', 'CLEANUP', 'CONSTRUCT_RESULT', 'SIGN_RESULT', 'PERSIST_OUTBOX',
        'RESOURCE_GOVERNANCE'
    )),
    ADD CONSTRAINT scan_job_failures_failure_code_check CHECK (failure_code IN (
        'TARGET_ACQUISITION_FAILED', 'TARGET_IDENTITY_INVALID', 'SCAN_FAILED', 'CLEANUP_FAILED',
        'RESULT_INVALID', 'SIGNING_FAILED', 'OUTBOX_PERSIST_FAILED', 'JOB_RUNTIME_EXCEEDED'
    )),
    ADD CONSTRAINT scan_job_failures_resource_pair CHECK (
        (stage = 'RESOURCE_GOVERNANCE') = (failure_code = 'JOB_RUNTIME_EXCEEDED')
    );
