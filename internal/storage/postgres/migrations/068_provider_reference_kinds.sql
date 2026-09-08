ALTER TABLE web_identity_provider_candidates
    ADD COLUMN reference_status text GENERATED ALWAYS AS (
        CASE
            WHEN public_trust_reference ~ '^trust:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:v[1-9][0-9]{0,9}$'
             AND (credential_reference IS NULL OR credential_reference ~ '^custody:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:v[1-9][0-9]{0,9}$')
            THEN 'VALID'
            ELSE 'QUARANTINED'
        END
    ) STORED;

-- NOT VALID preserves pre-068 rows without rewriting their immutable
-- configuration identity. PostgreSQL still enforces this check for every new
-- or updated row, so quarantined history cannot be created or transitioned.
ALTER TABLE web_identity_provider_candidates
    ADD CONSTRAINT web_identity_provider_candidates_reference_kind_check
    CHECK (reference_status='VALID') NOT VALID;

COMMENT ON COLUMN web_identity_provider_candidates.reference_status IS
    'Generated classification only; QUARANTINED legacy rows are hidden from runtime reads and cannot transition';
COMMENT ON CONSTRAINT web_identity_provider_candidates_reference_kind_check ON web_identity_provider_candidates IS
    'New and changed candidates require trust:<id>:v<positive> and optional custody:<id>:v<positive>; legacy quarantine must be resolved before production validation';
