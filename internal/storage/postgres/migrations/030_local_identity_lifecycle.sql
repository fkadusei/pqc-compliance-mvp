ALTER TABLE web_local_accounts
    ADD COLUMN IF NOT EXISTS lifecycle_version bigint NOT NULL DEFAULT 1 CHECK (lifecycle_version > 0),
    ADD COLUMN IF NOT EXISTS recovery_profile text,
    ADD COLUMN IF NOT EXISTS recovery_purpose text,
    ADD COLUMN IF NOT EXISTS recovery_digest text,
    ADD COLUMN IF NOT EXISTS recovery_expires_at timestamptz,
    ADD COLUMN IF NOT EXISTS recovery_failures integer NOT NULL DEFAULT 0 CHECK (recovery_failures BETWEEN 0 AND 10),
    ADD COLUMN IF NOT EXISTS removed_at timestamptz;

ALTER TABLE web_local_accounts DROP CONSTRAINT web_local_accounts_state_check;
ALTER TABLE web_local_accounts ADD CONSTRAINT web_local_accounts_state_check
    CHECK (state IN ('PENDING_ACTIVATION','ACTIVE','DISABLED','RECOVERY_PENDING','REMOVED'));

ALTER TABLE web_local_accounts DROP CONSTRAINT web_local_accounts_check;
ALTER TABLE web_local_accounts ADD CONSTRAINT web_local_accounts_check CHECK (
    (state = 'PENDING_ACTIVATION' AND credential_version = 0
        AND verifier_profile IS NULL AND verifier_salt IS NULL AND verifier_digest IS NULL
        AND verifier_memory_kib IS NULL AND verifier_iterations IS NULL AND verifier_parallelism IS NULL AND verifier_key_bytes IS NULL
        AND activation_profile = 'opaque-random-sha3-384-v1' AND activation_purpose = 'local-activation'
        AND activation_digest ~ '^[0-9a-f]{96}$' AND activation_expires_at IS NOT NULL AND activated_at IS NULL
        AND recovery_profile IS NULL AND recovery_purpose IS NULL AND recovery_digest IS NULL AND recovery_expires_at IS NULL AND removed_at IS NULL)
    OR
    (state IN ('ACTIVE','DISABLED') AND credential_version > 0
        AND verifier_profile = 'argon2id-rfc9106-evaluation-v1' AND octet_length(verifier_salt) = 16 AND octet_length(verifier_digest) = 32
        AND verifier_memory_kib = 19456 AND verifier_iterations = 2 AND verifier_parallelism = 1 AND verifier_key_bytes = 32
        AND activation_profile IS NULL AND activation_purpose IS NULL AND activation_digest IS NULL AND activation_expires_at IS NULL
        AND recovery_profile IS NULL AND recovery_purpose IS NULL AND recovery_digest IS NULL AND recovery_expires_at IS NULL
        AND activated_at IS NOT NULL AND removed_at IS NULL)
    OR
    (state = 'RECOVERY_PENDING' AND credential_version > 0
        AND verifier_profile = 'argon2id-rfc9106-evaluation-v1' AND octet_length(verifier_salt) = 16 AND octet_length(verifier_digest) = 32
        AND verifier_memory_kib = 19456 AND verifier_iterations = 2 AND verifier_parallelism = 1 AND verifier_key_bytes = 32
        AND activation_profile IS NULL AND activation_purpose IS NULL AND activation_digest IS NULL AND activation_expires_at IS NULL
        AND recovery_profile = 'opaque-random-sha3-384-v1' AND recovery_purpose = 'local-recovery'
        AND recovery_digest ~ '^[0-9a-f]{96}$' AND recovery_expires_at IS NOT NULL AND activated_at IS NOT NULL AND removed_at IS NULL)
    OR
    (state = 'REMOVED' AND credential_version > 0
        AND verifier_profile IS NULL AND verifier_salt IS NULL AND verifier_digest IS NULL
        AND verifier_memory_kib IS NULL AND verifier_iterations IS NULL AND verifier_parallelism IS NULL AND verifier_key_bytes IS NULL
        AND activation_profile IS NULL AND activation_purpose IS NULL AND activation_digest IS NULL AND activation_expires_at IS NULL
        AND recovery_profile IS NULL AND recovery_purpose IS NULL AND recovery_digest IS NULL AND recovery_expires_at IS NULL
        AND activated_at IS NOT NULL AND removed_at IS NOT NULL)
);

REVOKE UPDATE ON web_local_principals FROM pqcscan_app;
GRANT UPDATE (revocation_version) ON web_local_principals TO pqcscan_app;

COMMENT ON COLUMN web_local_accounts.lifecycle_version IS
    'Optimistic lifecycle version for recovery, password, disable and removal mutations';
COMMENT ON COLUMN web_local_accounts.recovery_digest IS
    'Purpose-labelled one-use local recovery digest; recovery bearer bodies are forbidden';
COMMENT ON COLUMN web_local_accounts.removed_at IS
    'Terminal removal time; removed local verifier material is erased and cannot be restored';
