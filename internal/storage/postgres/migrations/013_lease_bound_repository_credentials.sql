ALTER TABLE scan_leases
    ADD COLUMN acquisition_grant_digest bytea,
    ADD COLUMN credential_authorization_count integer NOT NULL DEFAULT 0,
    ADD CONSTRAINT scan_leases_acquisition_grant_digest_check CHECK (
        acquisition_grant_digest IS NULL OR octet_length(acquisition_grant_digest) = 48
    ),
    ADD CONSTRAINT scan_leases_credential_authorization_count_check CHECK (
        credential_authorization_count >= 0 AND credential_authorization_count <= 32
    );

COMMENT ON COLUMN scan_leases.acquisition_grant_digest IS
    'SHA3-384 digest of the ephemeral lease acquisition capability; plaintext is never stored';
