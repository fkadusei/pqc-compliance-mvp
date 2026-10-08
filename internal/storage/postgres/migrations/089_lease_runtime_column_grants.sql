-- The runtime role must not gain capability write authority merely because
-- migration 087's dormant all-NULL constraint is removed in a later rollout.
-- Current lease code inserts only these immutable issuance fields and updates
-- only the six lifecycle counters/state fields below.
REVOKE INSERT, UPDATE, DELETE ON scan_leases FROM pqcscan_app;

GRANT INSERT (
    organization_id, id, job_id, runner_id, attempt, acquired_at, expires_at,
    signature_profile, ml_dsa_key_id, ed25519_key_id, last_heartbeat_at,
    acquisition_grant_digest
) ON scan_leases TO pqcscan_app;

GRANT UPDATE (
    active, version, credential_authorization_count, expires_at,
    last_heartbeat_at, renewal_count
) ON scan_leases TO pqcscan_app;

-- The three source-context capability columns remain unwritable by this
-- role, and migration 087 still rejects every non-NULL tuple for all roles.
