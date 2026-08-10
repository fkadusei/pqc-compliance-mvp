CREATE TABLE IF NOT EXISTS organizations (
    id text PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS assets (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    id text NOT NULL CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
    type text NOT NULL CHECK (type IN ('repository', 'tls-endpoint')),
    platform text NOT NULL CHECK (length(platform) BETWEEN 1 AND 128),
    owner_directory_id text NOT NULL CHECK (length(owner_directory_id) BETWEEN 1 AND 256),
    owner_name text NOT NULL CHECK (length(owner_name) BETWEEN 1 AND 256),
    owner_email text NOT NULL CHECK (length(owner_email) BETWEEN 3 AND 320 AND position('@' IN owner_email) > 1),
    owner_team text NOT NULL DEFAULT '' CHECK (length(owner_team) <= 256),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, id)
);

CREATE UNIQUE INDEX IF NOT EXISTS assets_org_id_case_insensitive
    ON assets (organization_id, lower(id));

CREATE TABLE IF NOT EXISTS scan_jobs (
    organization_id text NOT NULL,
    id text NOT NULL CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    asset_id text NOT NULL,
    state text NOT NULL CHECK (state IN ('QUEUED', 'RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')),
    execution_mode text NOT NULL CHECK (execution_mode IN ('managed', 'connector', 'ci')),
    requested_at timestamptz NOT NULL,
    deadline timestamptz NOT NULL CHECK (deadline > requested_at),
    requested_by text NOT NULL,
    job_schema_version text NOT NULL,
    job_json jsonb NOT NULL,
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, id),
    FOREIGN KEY (organization_id, asset_id) REFERENCES assets(organization_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS scan_jobs_queue
    ON scan_jobs (organization_id, execution_mode, requested_at, id)
    WHERE state = 'QUEUED';

CREATE TABLE IF NOT EXISTS runner_keys (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    runner_id text NOT NULL CHECK (runner_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    key_id text NOT NULL CHECK (key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    algorithm text NOT NULL CHECK (algorithm IN ('Ed25519')),
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    valid_from timestamptz NOT NULL,
    valid_until timestamptz NOT NULL CHECK (valid_until > valid_from),
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, runner_id, key_id)
);

CREATE TABLE IF NOT EXISTS scan_leases (
    organization_id text NOT NULL,
    id text NOT NULL CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    job_id text NOT NULL,
    runner_id text NOT NULL,
    attempt bigint NOT NULL CHECK (attempt > 0),
    acquired_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > acquired_at),
    active boolean NOT NULL DEFAULT true,
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, id),
    UNIQUE (organization_id, job_id, attempt),
    UNIQUE (organization_id, id, job_id, attempt),
    FOREIGN KEY (organization_id, job_id) REFERENCES scan_jobs(organization_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS scan_leases_one_active_job
    ON scan_leases (organization_id, job_id)
    WHERE active;

CREATE INDEX IF NOT EXISTS scan_leases_expiry
    ON scan_leases (expires_at)
    WHERE active;

CREATE TABLE IF NOT EXISTS scan_results (
    organization_id text NOT NULL,
    job_id text NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('COMPLETED', 'PARTIAL')),
    result_schema_version text NOT NULL,
    report_schema_version text NOT NULL,
    runner_id text NOT NULL,
    key_id text NOT NULL,
    envelope_digest text NOT NULL CHECK (envelope_digest ~ '^sha256:[0-9a-f]{64}$'),
    submission_json jsonb NOT NULL,
    envelope_json jsonb NOT NULL,
    report_json jsonb NOT NULL,
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, job_id),
    FOREIGN KEY (organization_id, job_id) REFERENCES scan_jobs(organization_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, runner_id, key_id) REFERENCES runner_keys(organization_id, runner_id, key_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS result_receipts (
    organization_id text NOT NULL,
    job_id text NOT NULL,
    idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{31,127}$'),
    runner_id text NOT NULL,
    lease_id text NOT NULL,
    lease_attempt bigint NOT NULL CHECK (lease_attempt > 0),
    key_id text NOT NULL,
    submission_digest text NOT NULL CHECK (submission_digest ~ '^sha256:[0-9a-f]{64}$'),
    envelope_digest text NOT NULL CHECK (envelope_digest ~ '^sha256:[0-9a-f]{64}$'),
    outcome text NOT NULL CHECK (outcome IN ('COMPLETED', 'PARTIAL')),
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, job_id, idempotency_key),
    FOREIGN KEY (organization_id, job_id) REFERENCES scan_results(organization_id, job_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, lease_id, job_id, lease_attempt) REFERENCES scan_leases(organization_id, id, job_id, attempt) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, runner_id, key_id) REFERENCES runner_keys(organization_id, runner_id, key_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS audit_events (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_type text NOT NULL CHECK (actor_type IN ('user', 'runner', 'system')),
    actor_id text NOT NULL,
    action text NOT NULL,
    object_type text NOT NULL,
    object_id text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS audit_events_tenant_time
    ON audit_events (organization_id, occurred_at DESC, sequence DESC);

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS organizations_tenant_isolation ON organizations;
CREATE POLICY organizations_tenant_isolation ON organizations
    USING (id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE assets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS assets_tenant_isolation ON assets;
CREATE POLICY assets_tenant_isolation ON assets
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE scan_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS scan_jobs_tenant_isolation ON scan_jobs;
CREATE POLICY scan_jobs_tenant_isolation ON scan_jobs
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE runner_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE runner_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS runner_keys_tenant_isolation ON runner_keys;
CREATE POLICY runner_keys_tenant_isolation ON runner_keys
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE scan_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_leases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS scan_leases_tenant_isolation ON scan_leases;
CREATE POLICY scan_leases_tenant_isolation ON scan_leases
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE scan_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_results FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS scan_results_tenant_isolation ON scan_results;
CREATE POLICY scan_results_tenant_isolation ON scan_results
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE result_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE result_receipts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS result_receipts_tenant_isolation ON result_receipts;
CREATE POLICY result_receipts_tenant_isolation ON result_receipts
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_events_tenant_isolation ON audit_events;
CREATE POLICY audit_events_tenant_isolation ON audit_events
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));
