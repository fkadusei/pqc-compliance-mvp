CREATE TABLE IF NOT EXISTS collector_credential_revocation_events (
    organization_id text NOT NULL,
    credential_id text NOT NULL CHECK (credential_id ~ '^credential-[0-9a-f]{96}$'),
    event_sequence smallint NOT NULL CHECK (event_sequence BETWEEN 1 AND 3),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    event_type text NOT NULL CHECK (event_type IN ('AUTHORIZED','ISSUED','NOT_ISSUED','CLEANUP_CONFIRMED')),
    broker_id text NOT NULL CHECK (broker_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    provider text NOT NULL CHECK (provider = 'github'),
    collector_id text NOT NULL CHECK (collector_id ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$'),
    run_id text NOT NULL CHECK (run_id ~ '^run-[0-9a-f]{32}$'),
    integration_id text NOT NULL CHECK (integration_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    scope_id text NOT NULL CHECK (scope_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    asset_id text NOT NULL,
    repository_id text NOT NULL CHECK (length(repository_id) BETWEEN 1 AND 256),
    repository_ref text NOT NULL CHECK (length(repository_ref) BETWEEN 12 AND 256),
    credential_fingerprint text CHECK (credential_fingerprint IS NULL OR credential_fingerprint ~ '^sha3-384:[0-9a-f]{96}$'),
    authorized_until timestamptz NOT NULL,
    provider_expires_at timestamptz,
    quarantine_until timestamptz NOT NULL,
    event_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, credential_id, event_sequence),
    FOREIGN KEY (organization_id, run_id)
        REFERENCES discovery_collector_run_authorities(organization_id, run_id) ON DELETE CASCADE,
    CHECK (quarantine_until >= event_at),
    CHECK (
        (event_type = 'AUTHORIZED' AND event_sequence = 1 AND credential_fingerprint IS NULL AND provider_expires_at IS NULL
            AND authorized_until > event_at AND authorized_until <= event_at + interval '65 minutes'
            AND quarantine_until = event_at + interval '65 minutes')
        OR
        (event_type = 'ISSUED' AND event_sequence = 2 AND credential_fingerprint IS NOT NULL
            AND provider_expires_at > event_at AND provider_expires_at <= event_at + interval '65 minutes'
            AND quarantine_until = provider_expires_at)
        OR
        (event_type = 'NOT_ISSUED' AND event_sequence = 2 AND credential_fingerprint IS NULL
            AND provider_expires_at IS NULL AND quarantine_until = event_at)
        OR
        (event_type = 'CLEANUP_CONFIRMED' AND event_sequence = 3 AND credential_fingerprint IS NOT NULL
            AND provider_expires_at IS NOT NULL AND quarantine_until = event_at)
    )
);

CREATE INDEX IF NOT EXISTS collector_credential_revocation_scope
    ON collector_credential_revocation_events
    (organization_id, provider, integration_id, repository_id, credential_id, event_sequence DESC);

CREATE INDEX IF NOT EXISTS collector_credential_revocation_quarantine
    ON collector_credential_revocation_events (organization_id, quarantine_until DESC, event_type);

ALTER TABLE collector_credential_revocation_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE collector_credential_revocation_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS collector_credential_revocation_tenant_isolation ON collector_credential_revocation_events;
CREATE POLICY collector_credential_revocation_tenant_isolation ON collector_credential_revocation_events
    USING (organization_id = nullif(current_setting('app.organization_id', true), ''))
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), ''));

GRANT SELECT, INSERT ON collector_credential_revocation_events TO pqcscan_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON collector_credential_revocation_events FROM pqcscan_app;

COMMENT ON TABLE collector_credential_revocation_events IS
    'Append-only secret-free collector credential lifecycle; fingerprints cannot authenticate provider revocation';
