ALTER TABLE discovery_scan_dispatches
    DROP CONSTRAINT IF EXISTS discovery_scan_dispatches_state_check;
ALTER TABLE discovery_scan_dispatches
    DROP CONSTRAINT IF EXISTS discovery_scan_dispatches_rejection_code_check;
ALTER TABLE discovery_scan_dispatches
    DROP CONSTRAINT IF EXISTS discovery_scan_dispatches_check;

ALTER TABLE discovery_scan_dispatches
    ADD CONSTRAINT discovery_scan_dispatches_state_check
    CHECK (state IN ('JOB_CREATED','REJECTED','DEAD_LETTERED'));
ALTER TABLE discovery_scan_dispatches
    ADD CONSTRAINT discovery_scan_dispatches_rejection_code_check
    CHECK (rejection_code IN (
        'CONFIG_NOT_FOUND','CONFIG_DISABLED','TARGET_NOT_AUTHORIZED',
        'POLICY_NOT_FOUND','POLICY_INACTIVE','POLICY_INCOMPATIBLE','DUPLICATE_SCAN_JOB',
        'DISPATCH_RETRY_EXHAUSTED'
    ));
ALTER TABLE discovery_scan_dispatches
    ADD CONSTRAINT discovery_scan_dispatches_shape_check
    CHECK (
        (state = 'JOB_CREATED' AND rejection_code IS NULL AND job_id IS NOT NULL AND dispatch_key IS NOT NULL AND config_version IS NOT NULL AND config_digest IS NOT NULL)
        OR
        (state = 'REJECTED' AND rejection_code IS NOT NULL AND rejection_code <> 'DISPATCH_RETRY_EXHAUSTED' AND job_id IS NULL)
        OR
        (state = 'DEAD_LETTERED' AND rejection_code = 'DISPATCH_RETRY_EXHAUSTED' AND job_id IS NULL AND dispatch_key IS NULL AND config_version IS NULL AND config_digest IS NULL)
    );

CREATE TABLE IF NOT EXISTS discovery_dispatch_attempts (
    organization_id text NOT NULL,
    observation_digest text NOT NULL,
    attempt integer NOT NULL CHECK (attempt BETWEEN 1 AND 10),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    failure_code text NOT NULL CHECK (failure_code = 'DISPATCH_INTERNAL_ERROR'),
    disposition text NOT NULL CHECK (disposition IN ('RETRY_SCHEDULED','DEAD_LETTERED')),
    next_attempt_at timestamptz,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, observation_digest, attempt),
    CHECK (
        (disposition = 'RETRY_SCHEDULED' AND next_attempt_at IS NOT NULL AND next_attempt_at > created_at)
        OR
        (disposition = 'DEAD_LETTERED' AND next_attempt_at IS NULL)
    ),
    FOREIGN KEY (organization_id, observation_digest)
        REFERENCES discovery_scan_intents(organization_id, observation_digest) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS discovery_dispatch_attempts_schedule
    ON discovery_dispatch_attempts (organization_id, next_attempt_at, observation_digest)
    WHERE disposition = 'RETRY_SCHEDULED';

ALTER TABLE discovery_dispatch_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE discovery_dispatch_attempts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS discovery_dispatch_attempts_tenant_isolation ON discovery_dispatch_attempts;
CREATE POLICY discovery_dispatch_attempts_tenant_isolation ON discovery_dispatch_attempts
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON discovery_dispatch_attempts TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_dispatch_attempts FROM pqcscan_app;
