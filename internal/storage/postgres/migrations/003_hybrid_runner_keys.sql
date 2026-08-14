ALTER TABLE runner_keys
    DROP CONSTRAINT IF EXISTS runner_keys_algorithm_check,
    DROP CONSTRAINT IF EXISTS runner_keys_public_key_check;

ALTER TABLE runner_keys
    ADD CONSTRAINT runner_keys_algorithm_check
        CHECK (algorithm IN ('Ed25519', 'ML-DSA-65')),
    ADD CONSTRAINT runner_keys_public_key_check
        CHECK (
            (algorithm = 'Ed25519' AND octet_length(public_key) = 32)
            OR
            (algorithm = 'ML-DSA-65' AND octet_length(public_key) = 1952)
        );

CREATE INDEX IF NOT EXISTS runner_keys_active_algorithm_lookup
    ON runner_keys (organization_id, runner_id, algorithm, valid_from, valid_until)
    WHERE revoked_at IS NULL;
