ALTER TABLE runner_keys
    ADD CONSTRAINT runner_keys_identity_algorithm_unique
        UNIQUE (organization_id, runner_id, key_id, algorithm);

ALTER TABLE scan_leases
    ADD COLUMN signature_profile text,
    ADD COLUMN ml_dsa_key_id text,
    ADD COLUMN ed25519_key_id text,
    ADD COLUMN ml_dsa_algorithm text GENERATED ALWAYS AS ('ML-DSA-65'::text) STORED,
    ADD COLUMN ed25519_algorithm text GENERATED ALWAYS AS ('Ed25519'::text) STORED;

UPDATE scan_leases SET signature_profile = 'Ed25519-v1';

ALTER TABLE scan_leases
    ALTER COLUMN signature_profile SET NOT NULL,
    ADD CONSTRAINT scan_leases_signature_profile_check CHECK (
        (signature_profile = 'Ed25519-v1' AND ml_dsa_key_id IS NULL AND ed25519_key_id IS NULL)
        OR
        (signature_profile = 'ML-DSA-65+Ed25519-v1' AND ml_dsa_key_id IS NOT NULL
            AND ed25519_key_id IS NOT NULL AND ml_dsa_key_id <> ed25519_key_id)
    ),
    ADD CONSTRAINT scan_leases_ml_dsa_key_fk
        FOREIGN KEY (organization_id, runner_id, ml_dsa_key_id, ml_dsa_algorithm)
        REFERENCES runner_keys(organization_id, runner_id, key_id, algorithm) ON DELETE RESTRICT,
    ADD CONSTRAINT scan_leases_ed25519_key_fk
        FOREIGN KEY (organization_id, runner_id, ed25519_key_id, ed25519_algorithm)
        REFERENCES runner_keys(organization_id, runner_id, key_id, algorithm) ON DELETE RESTRICT;

ALTER TABLE scan_results
    ADD COLUMN signature_profile text,
    ADD COLUMN ml_dsa_key_id text,
    ADD COLUMN ed25519_key_id text,
    ADD COLUMN ml_dsa_algorithm text GENERATED ALWAYS AS ('ML-DSA-65'::text) STORED,
    ADD COLUMN ed25519_algorithm text GENERATED ALWAYS AS ('Ed25519'::text) STORED;

UPDATE scan_results SET signature_profile = 'Ed25519-v1';

ALTER TABLE scan_results
    ALTER COLUMN signature_profile SET NOT NULL,
    ALTER COLUMN key_id DROP NOT NULL,
    ADD CONSTRAINT scan_results_signature_profile_check CHECK (
        (signature_profile = 'Ed25519-v1' AND key_id IS NOT NULL
            AND ml_dsa_key_id IS NULL AND ed25519_key_id IS NULL)
        OR
        (signature_profile = 'ML-DSA-65+Ed25519-v1' AND key_id IS NULL
            AND ml_dsa_key_id IS NOT NULL AND ed25519_key_id IS NOT NULL
            AND ml_dsa_key_id <> ed25519_key_id)
    ),
    ADD CONSTRAINT scan_results_ml_dsa_key_fk
        FOREIGN KEY (organization_id, runner_id, ml_dsa_key_id, ml_dsa_algorithm)
        REFERENCES runner_keys(organization_id, runner_id, key_id, algorithm) ON DELETE RESTRICT,
    ADD CONSTRAINT scan_results_ed25519_key_fk
        FOREIGN KEY (organization_id, runner_id, ed25519_key_id, ed25519_algorithm)
        REFERENCES runner_keys(organization_id, runner_id, key_id, algorithm) ON DELETE RESTRICT;

ALTER TABLE result_receipts
    ADD COLUMN signature_profile text,
    ADD COLUMN ml_dsa_key_id text,
    ADD COLUMN ed25519_key_id text,
    ADD COLUMN ml_dsa_algorithm text GENERATED ALWAYS AS ('ML-DSA-65'::text) STORED,
    ADD COLUMN ed25519_algorithm text GENERATED ALWAYS AS ('Ed25519'::text) STORED;

UPDATE result_receipts SET signature_profile = 'Ed25519-v1';

ALTER TABLE result_receipts
    ALTER COLUMN signature_profile SET NOT NULL,
    ALTER COLUMN key_id DROP NOT NULL,
    ADD CONSTRAINT result_receipts_signature_profile_check CHECK (
        (signature_profile = 'Ed25519-v1' AND key_id IS NOT NULL
            AND ml_dsa_key_id IS NULL AND ed25519_key_id IS NULL)
        OR
        (signature_profile = 'ML-DSA-65+Ed25519-v1' AND key_id IS NULL
            AND ml_dsa_key_id IS NOT NULL AND ed25519_key_id IS NOT NULL
            AND ml_dsa_key_id <> ed25519_key_id)
    ),
    ADD CONSTRAINT result_receipts_ml_dsa_key_fk
        FOREIGN KEY (organization_id, runner_id, ml_dsa_key_id, ml_dsa_algorithm)
        REFERENCES runner_keys(organization_id, runner_id, key_id, algorithm) ON DELETE RESTRICT,
    ADD CONSTRAINT result_receipts_ed25519_key_fk
        FOREIGN KEY (organization_id, runner_id, ed25519_key_id, ed25519_algorithm)
        REFERENCES runner_keys(organization_id, runner_id, key_id, algorithm) ON DELETE RESTRICT;

CREATE INDEX scan_leases_signature_profile_lookup
    ON scan_leases (organization_id, runner_id, signature_profile, active);
