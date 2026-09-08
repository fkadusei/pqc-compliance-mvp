ALTER TABLE web_identity_provider_candidates
    ADD COLUMN directory_schema_version text;

ALTER TABLE web_identity_provider_candidates
    ADD CONSTRAINT web_identity_provider_candidates_directory_schema_version_check CHECK (
        (identity_profile IN ('oidc_v1','saml_brokered_v1') AND directory_schema_version IS NULL)
        OR (identity_profile='ldap_v1' AND directory_schema_version='1.0.0')
    );

COMMENT ON COLUMN web_identity_provider_candidates.directory_schema_version IS
    'Version of the typed directory configuration; absent for federated candidates';
COMMENT ON CONSTRAINT web_identity_provider_candidates_directory_schema_version_check ON web_identity_provider_candidates IS
    'Directory configuration vocabulary is independently versioned without changing historical federated candidate digests';
