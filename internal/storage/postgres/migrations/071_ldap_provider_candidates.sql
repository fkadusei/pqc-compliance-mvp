ALTER TABLE web_identity_provider_candidates
    DROP CONSTRAINT web_identity_provider_candidates_identity_profile_check,
    ALTER COLUMN authority_url DROP NOT NULL,
    ALTER COLUMN relying_party_id DROP NOT NULL,
    ALTER COLUMN callback_url DROP NOT NULL,
    ALTER COLUMN group_claim DROP NOT NULL,
    ALTER COLUMN required_acr DROP NOT NULL,
    ALTER COLUMN required_amr_json DROP NOT NULL,
    ALTER COLUMN maximum_authentication_age_seconds DROP NOT NULL,
    ADD COLUMN directory_endpoint text,
    ADD COLUMN directory_transport_mode text,
    ADD COLUMN directory_tls_profile text,
    ADD COLUMN directory_server_name text,
    ADD COLUMN directory_base_dn text,
    ADD COLUMN directory_login_attribute text,
    ADD COLUMN directory_user_object_class text,
    ADD COLUMN directory_stable_id_attribute text,
    ADD COLUMN directory_stable_id_kind text,
    ADD COLUMN directory_group_strategy text,
    ADD COLUMN directory_maximum_groups integer,
    ADD COLUMN directory_operation_timeout_seconds integer;

ALTER TABLE web_identity_provider_candidates
    ADD CONSTRAINT web_identity_provider_candidates_identity_profile_check
        CHECK (identity_profile IN ('oidc_v1','saml_brokered_v1','ldap_v1')),
    ADD CONSTRAINT web_identity_provider_candidates_profile_shape_check CHECK (
        (
            identity_profile IN ('oidc_v1','saml_brokered_v1')
            AND authority_url IS NOT NULL
            AND relying_party_id IS NOT NULL
            AND callback_url IS NOT NULL
            AND group_claim IS NOT NULL
            AND required_acr IS NOT NULL
            AND required_amr_json IS NOT NULL
            AND maximum_authentication_age_seconds IS NOT NULL
            AND directory_endpoint IS NULL
            AND directory_transport_mode IS NULL
            AND directory_tls_profile IS NULL
            AND directory_server_name IS NULL
            AND directory_base_dn IS NULL
            AND directory_login_attribute IS NULL
            AND directory_user_object_class IS NULL
            AND directory_stable_id_attribute IS NULL
            AND directory_stable_id_kind IS NULL
            AND directory_group_strategy IS NULL
            AND directory_maximum_groups IS NULL
            AND directory_operation_timeout_seconds IS NULL
        ) OR (
            identity_profile='ldap_v1'
            AND mfa_profile='none'
            AND assurance_policy='baseline'
            AND authority_url IS NULL
            AND relying_party_id IS NULL
            AND callback_url IS NULL
            AND metadata_url IS NULL
            AND group_claim IS NULL
            AND required_acr IS NULL
            AND required_amr_json IS NULL
            AND maximum_authentication_age_seconds IS NULL
            AND credential_reference IS NOT NULL
            AND char_length(directory_endpoint) BETWEEN 12 AND 2048
            AND (
                (directory_transport_mode='LDAPS' AND directory_endpoint ~ '^ldaps://[^[:space:]]+$')
                OR (directory_transport_mode='STARTTLS' AND directory_endpoint ~ '^ldap://[^[:space:]]+$')
            )
            AND directory_tls_profile='directory-tls-server-auth-v1'
            AND directory_server_name ~ '^[a-z0-9][a-z0-9.-]{1,251}[a-z0-9]$'
            AND char_length(directory_base_dn) BETWEEN 3 AND 2048
            AND directory_login_attribute ~ '^([A-Za-z][A-Za-z0-9-]{0,63}|[0-9]+(\.[0-9]+)+)$'
            AND directory_user_object_class ~ '^([A-Za-z][A-Za-z0-9-]{0,63}|[0-9]+(\.[0-9]+)+)$'
            AND directory_stable_id_attribute='entryUUID'
            AND directory_stable_id_kind='ENTRY_UUID'
            AND directory_group_strategy='LDAP_MEMBEROF_ENTRY_UUID_V1'
            AND directory_maximum_groups BETWEEN 1 AND 256
            AND directory_operation_timeout_seconds BETWEEN 1 AND 15
        )
    );

COMMENT ON TABLE web_identity_provider_candidates IS
    'Secret-free versioned OIDC/SAML/LDAP candidates; credential bodies, tokens, assertions, passwords and private keys are forbidden';
COMMENT ON CONSTRAINT web_identity_provider_candidates_profile_shape_check ON web_identity_provider_candidates IS
    'Federated and generic LDAP candidates have disjoint exact public metadata shapes; Active Directory remains unavailable';
