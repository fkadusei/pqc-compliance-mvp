ALTER TABLE web_authentication_intents
    DROP CONSTRAINT web_authentication_intents_custody_reference_check,
    ADD CONSTRAINT web_authentication_intents_custody_reference_bounded CHECK (
        char_length(custody_reference) BETWEEN 1 AND 512
        AND custody_reference ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]*$'
    );

COMMENT ON CONSTRAINT web_authentication_intents_custody_reference_bounded ON web_authentication_intents IS
    'Opaque safe reference grammar with an explicit length bound; PostgreSQL repetition bounds cannot exceed 255';
