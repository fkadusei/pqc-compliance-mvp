ALTER TABLE web_identity_provider_candidates
    DROP CONSTRAINT web_identity_provider_candidates_authority_url_check,
    DROP CONSTRAINT web_identity_provider_candidates_callback_url_check,
    DROP CONSTRAINT web_identity_provider_candidates_metadata_url_check;

ALTER TABLE web_identity_provider_candidates
    ADD CONSTRAINT web_identity_provider_candidates_authority_url_check
        CHECK (char_length(authority_url) BETWEEN 9 AND 2048 AND authority_url ~ '^https://[^[:space:]]+$'),
    ADD CONSTRAINT web_identity_provider_candidates_callback_url_check
        CHECK (char_length(callback_url) BETWEEN 9 AND 2048 AND callback_url ~ '^https://[^[:space:]]+$'),
    ADD CONSTRAINT web_identity_provider_candidates_metadata_url_check
        CHECK (metadata_url IS NULL OR (char_length(metadata_url) BETWEEN 9 AND 2048 AND metadata_url ~ '^https://[^[:space:]]+$'));

ALTER TABLE web_identity_provider_tests
    DROP CONSTRAINT web_identity_provider_tests_issuer_check;

ALTER TABLE web_identity_provider_tests
    ADD CONSTRAINT web_identity_provider_tests_issuer_check
        CHECK (char_length(issuer) BETWEEN 9 AND 2048 AND issuer ~ '^https://[^[:space:]]+$');

COMMENT ON CONSTRAINT web_identity_provider_candidates_authority_url_check ON web_identity_provider_candidates IS
    'PostgreSQL-compatible coarse HTTPS bound; application URL parsing remains authoritative';
COMMENT ON CONSTRAINT web_identity_provider_tests_issuer_check ON web_identity_provider_tests IS
    'PostgreSQL-compatible coarse HTTPS bound; application issuer parsing remains authoritative';
