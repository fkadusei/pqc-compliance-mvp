CREATE OR REPLACE FUNCTION pqcscan_validate_staged_identity_configuration_request()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF jsonb_typeof(NEW.request_json) <> 'object'
       OR jsonb_object_length(NEW.request_json) <> 11
       OR NOT (NEW.request_json ?& ARRAY[
           'schema_version','request_id','organization_id','identity_profile','provider_id',
           'provider_config_version','provider_config_digest','mfa_profile','assurance_policy','actor_id','requested_at'
       ])
       OR NEW.request_json->>'schema_version' <> NEW.schema_version
       OR NEW.request_json->>'request_id' <> NEW.request_id
       OR NEW.request_json->>'organization_id' <> NEW.organization_id
       OR NEW.request_json->>'identity_profile' <> NEW.identity_profile
       OR NEW.request_json->>'provider_id' <> NEW.provider_id
       OR (NEW.request_json->>'provider_config_version')::bigint <> NEW.provider_config_version
       OR NEW.request_json->>'provider_config_digest' <> NEW.provider_config_digest
       OR NEW.request_json->>'mfa_profile' <> NEW.mfa_profile
       OR NEW.request_json->>'assurance_policy' <> NEW.assurance_policy
       OR NEW.request_json->>'actor_id' !~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'
       OR (NEW.request_json->>'requested_at')::timestamptz <> NEW.created_at THEN
        RAISE EXCEPTION 'staged identity configuration request schema is invalid' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER web_staged_identity_configurations_request_schema
    BEFORE INSERT ON web_staged_identity_configurations
    FOR EACH ROW EXECUTE FUNCTION pqcscan_validate_staged_identity_configuration_request();

CREATE OR REPLACE FUNCTION pqcscan_validate_identity_proof_request_schema()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF jsonb_typeof(NEW.request_json) <> 'object'
       OR jsonb_object_length(NEW.request_json) <> 24
       OR NOT (NEW.request_json ?& ARRAY[
           'schema_version','request_id','proof_set_id','organization_id','provider_id','provider_config_version',
           'provider_config_digest','group_id','expected_group_version','expected_membership_version','account_id','subject',
           'expected_credential_version','expected_lifecycle_version','expected_revocation_version','recovery_account_id',
           'recovery_subject','expected_recovery_credential_version','expected_recovery_lifecycle_version',
           'expected_recovery_revocation_version','mfa_profile','assurance_policy','requested_at','expires_at'
       ])
       OR NEW.request_json->>'schema_version' <> NEW.schema_version
       OR NEW.request_json->>'request_id' <> NEW.request_id
       OR NEW.request_json->>'proof_set_id' <> NEW.proof_set_id
       OR NEW.request_json->>'organization_id' <> NEW.organization_id
       OR NEW.request_json->>'provider_id' <> NEW.provider_id
       OR (NEW.request_json->>'provider_config_version')::bigint <> NEW.provider_config_version
       OR NEW.request_json->>'provider_config_digest' <> NEW.provider_config_digest
       OR NEW.request_json->>'group_id' <> NEW.group_id
       OR (NEW.request_json->>'expected_group_version')::bigint <> NEW.group_version
       OR (NEW.request_json->>'expected_membership_version')::bigint <> NEW.membership_version
       OR NEW.request_json->>'account_id' <> NEW.account_id
       OR NEW.request_json->>'subject' <> NEW.application_subject
       OR (NEW.request_json->>'expected_credential_version')::bigint <> NEW.credential_version
       OR (NEW.request_json->>'expected_lifecycle_version')::bigint <> NEW.lifecycle_version
       OR (NEW.request_json->>'expected_revocation_version')::bigint <> NEW.revocation_version
       OR NEW.request_json->>'recovery_account_id' <> NEW.recovery_account_id
       OR NEW.request_json->>'recovery_subject' <> NEW.recovery_application_subject
       OR (NEW.request_json->>'expected_recovery_credential_version')::bigint <> NEW.recovery_credential_version
       OR (NEW.request_json->>'expected_recovery_lifecycle_version')::bigint <> NEW.recovery_lifecycle_version
       OR (NEW.request_json->>'expected_recovery_revocation_version')::bigint <> NEW.recovery_revocation_version
       OR NEW.request_json->>'mfa_profile' <> NEW.mfa_profile
       OR NEW.request_json->>'assurance_policy' <> NEW.assurance_policy
       OR (NEW.request_json->>'requested_at')::timestamptz <> NEW.issued_at
       OR (NEW.request_json->>'expires_at')::timestamptz <> NEW.expires_at THEN
        RAISE EXCEPTION 'identity proof request schema is invalid' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER web_identity_proof_sets_request_schema
    BEFORE INSERT ON web_identity_proof_sets
    FOR EACH ROW EXECUTE FUNCTION pqcscan_validate_identity_proof_request_schema();

CREATE OR REPLACE FUNCTION pqcscan_validate_identity_proof_revocation_request()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF jsonb_typeof(NEW.request_json) <> 'object'
       OR jsonb_object_length(NEW.request_json) <> 6
       OR NOT (NEW.request_json ?& ARRAY[
           'schema_version','request_id','organization_id','proof_set_id','reason','requested_at'
       ])
       OR NEW.request_json->>'schema_version' <> NEW.schema_version
       OR NEW.request_json->>'request_id' <> NEW.revocation_request_id
       OR NEW.request_json->>'organization_id' <> NEW.organization_id
       OR NEW.request_json->>'proof_set_id' <> NEW.proof_set_id
       OR NEW.request_json->>'reason' <> NEW.reason
       OR (NEW.request_json->>'requested_at')::timestamptz <> NEW.revoked_at THEN
        RAISE EXCEPTION 'identity proof revocation request schema is invalid' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER web_identity_proof_revocations_request_schema
    BEFORE INSERT ON web_identity_proof_revocations
    FOR EACH ROW EXECUTE FUNCTION pqcscan_validate_identity_proof_revocation_request();

COMMENT ON FUNCTION pqcscan_validate_identity_proof_request_schema() IS
    'Exact-key typed envelope prevents arbitrary or nested request content from entering proof persistence';
