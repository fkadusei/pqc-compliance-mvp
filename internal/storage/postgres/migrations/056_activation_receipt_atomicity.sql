CREATE OR REPLACE FUNCTION pqcscan_validate_identity_activation_receipt()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    proof jsonb;
BEGIN
    proof := NEW.request_json->'proof';
    IF NOT pqcscan_jsonb_has_exact_keys(NEW.request_json, ARRAY[
           'schema_version','request_id','organization_id','bootstrap_id','expected_bootstrap_version','proof','requested_at'
       ])
       OR NOT pqcscan_jsonb_has_exact_keys(proof, ARRAY[
           'organization_id','proof_set_id','provider_id','provider_config_version','provider_config_digest','group_id',
           'group_version','membership_version','account_id','subject','credential_version','lifecycle_version',
           'revocation_version','recovery_account_id','recovery_subject','recovery_credential_version',
           'recovery_lifecycle_version','recovery_revocation_version','mfa_profile','assurance_policy'
       ])
       OR NOT pqcscan_jsonb_has_exact_keys(NEW.outcome_json, ARRAY[
           'schema_version','request_id','organization_id','provider_config_version','proof_set_id','group_id','group_version',
           'primary_account_id','primary_lifecycle_version','primary_revocation_version','recovery_account_id',
           'recovery_lifecycle_version','recovery_revocation_version','bootstrap_id','bootstrap_version','activated_at','replayed'
       ])
       OR NEW.request_json->>'schema_version' <> NEW.schema_version
       OR NEW.request_json->>'request_id' <> NEW.request_id
       OR NEW.request_json->>'organization_id' <> NEW.organization_id
       OR NEW.request_json->>'bootstrap_id' <> NEW.bootstrap_id
       OR (NEW.request_json->>'requested_at')::timestamptz <> NEW.activated_at
       OR proof->>'organization_id' <> NEW.organization_id
       OR proof->>'proof_set_id' <> NEW.proof_set_id
       OR (proof->>'provider_config_version')::bigint <> NEW.provider_config_version
       OR proof->>'group_id' <> NEW.group_id
       OR proof->>'account_id' <> NEW.primary_account_id
       OR proof->>'recovery_account_id' <> NEW.recovery_account_id
       OR NEW.outcome_json->>'schema_version' <> NEW.schema_version
       OR NEW.outcome_json->>'request_id' <> NEW.request_id
       OR NEW.outcome_json->>'organization_id' <> NEW.organization_id
       OR (NEW.outcome_json->>'provider_config_version')::bigint <> NEW.provider_config_version
       OR NEW.outcome_json->>'proof_set_id' <> NEW.proof_set_id
       OR NEW.outcome_json->>'group_id' <> NEW.group_id
       OR NEW.outcome_json->>'primary_account_id' <> NEW.primary_account_id
       OR NEW.outcome_json->>'recovery_account_id' <> NEW.recovery_account_id
       OR NEW.outcome_json->>'bootstrap_id' <> NEW.bootstrap_id
       OR (NEW.outcome_json->>'activated_at')::timestamptz <> NEW.activated_at
       OR (NEW.outcome_json->>'replayed')::boolean THEN
        RAISE EXCEPTION 'production identity activation receipt schema is invalid' USING ERRCODE = '23514';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM web_identity_proof_sets p
        JOIN web_staged_identity_configurations c
          ON c.organization_id=p.organization_id AND c.provider_config_version=p.provider_config_version
        JOIN web_administrator_groups g
          ON g.organization_id=p.organization_id AND g.group_id=p.group_id
        JOIN web_production_local_accounts primary_account
          ON primary_account.organization_id=p.organization_id AND primary_account.account_id=p.account_id
        JOIN web_production_local_principals primary_principal
          ON primary_principal.organization_id=primary_account.organization_id AND primary_principal.account_id=primary_account.account_id
        JOIN web_production_local_accounts recovery_account
          ON recovery_account.organization_id=p.organization_id AND recovery_account.account_id=p.recovery_account_id
        JOIN web_production_local_principals recovery_principal
          ON recovery_principal.organization_id=recovery_account.organization_id AND recovery_principal.account_id=recovery_account.account_id
        JOIN web_production_bootstrap_authorities b
          ON b.organization_id=p.organization_id AND b.bootstrap_id=NEW.bootstrap_id
        WHERE p.organization_id=NEW.organization_id
          AND p.proof_set_id=NEW.proof_set_id
          AND p.issued_at <= NEW.activated_at AND NEW.activated_at < p.expires_at
          AND NOT EXISTS (SELECT 1 FROM web_identity_proof_revocations r
              WHERE r.organization_id=p.organization_id AND r.proof_set_id=p.proof_set_id)
          AND c.state='PRODUCTION_ACTIVE' AND c.activated_at=NEW.activated_at
          AND c.provider_config_digest=p.provider_config_digest
          AND c.provider_config_version=(SELECT max(latest.provider_config_version)
              FROM web_staged_identity_configurations latest WHERE latest.organization_id=p.organization_id)
          AND g.state='ACTIVE' AND g.version=p.group_version+1 AND g.activated_at=NEW.activated_at
          AND primary_account.state='ACTIVE' AND primary_account.lifecycle_version=p.lifecycle_version+1
          AND primary_account.activated_at=NEW.activated_at
          AND primary_principal.revocation_version=p.revocation_version+1
          AND recovery_account.state='ACTIVE' AND recovery_account.lifecycle_version=p.recovery_lifecycle_version+1
          AND recovery_account.activated_at=NEW.activated_at
          AND recovery_principal.revocation_version=p.recovery_revocation_version+1
          AND b.state='CONSUMED' AND b.version=(NEW.request_json->>'expected_bootstrap_version')::bigint+1
          AND b.consumed_at=NEW.activated_at
          AND (NEW.outcome_json->>'group_version')::bigint=g.version
          AND (NEW.outcome_json->>'primary_lifecycle_version')::bigint=primary_account.lifecycle_version
          AND (NEW.outcome_json->>'primary_revocation_version')::bigint=primary_principal.revocation_version
          AND (NEW.outcome_json->>'recovery_lifecycle_version')::bigint=recovery_account.lifecycle_version
          AND (NEW.outcome_json->>'recovery_revocation_version')::bigint=recovery_principal.revocation_version
          AND (NEW.outcome_json->>'bootstrap_version')::bigint=b.version
    ) THEN
        RAISE EXCEPTION 'production identity activation outcome is incomplete or substituted' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER web_production_identity_activations_schema
    BEFORE INSERT ON web_production_identity_activations
    FOR EACH ROW EXECUTE FUNCTION pqcscan_validate_identity_activation_receipt();

CREATE OR REPLACE FUNCTION pqcscan_require_identity_activation_receipt()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (TG_TABLE_NAME='web_staged_identity_configurations' AND NEW.state='PRODUCTION_ACTIVE')
       OR (TG_TABLE_NAME='web_production_bootstrap_authorities' AND NEW.state='CONSUMED') THEN
        IF NOT EXISTS (
            SELECT 1 FROM web_production_identity_activations a
            WHERE a.organization_id=NEW.organization_id
        ) THEN
            RAISE EXCEPTION 'production identity activation receipt is required' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE CONSTRAINT TRIGGER web_staged_identity_configurations_activation_receipt
    AFTER UPDATE ON web_staged_identity_configurations
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_identity_activation_receipt();

CREATE CONSTRAINT TRIGGER web_production_bootstrap_activation_receipt
    AFTER UPDATE ON web_production_bootstrap_authorities
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_identity_activation_receipt();

COMMENT ON FUNCTION pqcscan_validate_identity_activation_receipt() IS
    'Binds exact request/outcome envelopes to current proof, active rows and consumed bootstrap before activation receipt insertion';
COMMENT ON FUNCTION pqcscan_require_identity_activation_receipt() IS
    'Deferred closure prevents committing active configuration or consumed bootstrap without one immutable activation receipt';
