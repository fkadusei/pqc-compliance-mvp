ALTER TABLE policy_profiles
    DROP CONSTRAINT IF EXISTS policy_profiles_digest_check;

ALTER TABLE policy_profiles
    ADD CONSTRAINT policy_profiles_digest_check CHECK (
        digest ~ '^sha256:[0-9a-f]{64}$'
        OR digest ~ '^sha384:[0-9a-f]{96}$'
        OR digest ~ '^sha3-384:[0-9a-f]{96}$'
        OR digest ~ '^sha3-512:[0-9a-f]{128}$'
    ) NOT VALID;

ALTER TABLE policy_profiles
    VALIDATE CONSTRAINT policy_profiles_digest_check;
