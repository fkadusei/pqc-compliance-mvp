ALTER TABLE web_identity_proof_sets
    ADD COLUMN recovery_account_id text,
    ADD COLUMN recovery_application_subject text,
    ADD COLUMN recovery_credential_version bigint,
    ADD COLUMN recovery_lifecycle_version bigint,
    ADD COLUMN recovery_revocation_version bigint;

ALTER TABLE web_identity_proof_sets
    ALTER COLUMN recovery_account_id SET NOT NULL,
    ALTER COLUMN recovery_application_subject SET NOT NULL,
    ALTER COLUMN recovery_credential_version SET NOT NULL,
    ALTER COLUMN recovery_lifecycle_version SET NOT NULL,
    ALTER COLUMN recovery_revocation_version SET NOT NULL,
    ADD CONSTRAINT web_identity_proof_sets_recovery_credential_version_check CHECK (recovery_credential_version > 0),
    ADD CONSTRAINT web_identity_proof_sets_recovery_lifecycle_version_check CHECK (recovery_lifecycle_version > 0),
    ADD CONSTRAINT web_identity_proof_sets_recovery_revocation_version_check CHECK (recovery_revocation_version > 0),
    ADD CONSTRAINT web_identity_proof_sets_distinct_recovery_identity_check
        CHECK (recovery_account_id <> account_id AND recovery_application_subject <> application_subject),
    ADD CONSTRAINT web_identity_proof_sets_recovery_principal_fkey
        FOREIGN KEY (organization_id,recovery_account_id,recovery_application_subject)
        REFERENCES web_production_local_principals(organization_id,account_id,application_subject) ON DELETE RESTRICT;

CREATE OR REPLACE FUNCTION pqcscan_validate_identity_proof_set_authority()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.request_json ?| ARRAY[
        'username','recovery_username','source_digest','recovery_source_digest','password','recovery_password',
        'password_body','token','access_token','id_token','assertion','saml_assertion','cookie',
        'recovery_capability','recovery_bearer','private_key'
    ] THEN
        RAISE EXCEPTION 'identity proof request contains forbidden fields' USING ERRCODE = '23514';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM web_administrator_groups g
        JOIN web_administrator_group_memberships m
          ON m.organization_id=g.organization_id AND m.group_id=g.group_id
        JOIN web_production_local_accounts a
          ON a.organization_id=m.organization_id AND a.account_id=m.account_id
        JOIN web_production_local_principals p
          ON p.organization_id=a.organization_id AND p.account_id=a.account_id
        WHERE g.organization_id=NEW.organization_id
          AND g.group_id=NEW.group_id
          AND g.state='STAGED'
          AND g.source_kind='LOCAL_MEMBERSHIP'
          AND g.provider_id=NEW.provider_id
          AND g.version=NEW.group_version
          AND g.membership_version=NEW.membership_version
          AND m.account_id=NEW.account_id
          AND m.application_subject=NEW.application_subject
          AND m.state='ACTIVE'
          AND a.state='STAGED'
          AND a.credential_version=NEW.credential_version
          AND a.lifecycle_version=NEW.lifecycle_version
          AND p.application_subject=NEW.application_subject
          AND p.revocation_version=NEW.revocation_version
    ) OR NOT EXISTS (
        SELECT 1
        FROM web_administrator_group_memberships m
        JOIN web_production_local_accounts a
          ON a.organization_id=m.organization_id AND a.account_id=m.account_id
        JOIN web_production_local_principals p
          ON p.organization_id=a.organization_id AND p.account_id=a.account_id
        WHERE m.organization_id=NEW.organization_id
          AND m.group_id=NEW.group_id
          AND m.account_id=NEW.recovery_account_id
          AND m.application_subject=NEW.recovery_application_subject
          AND m.state='ACTIVE'
          AND a.state='STAGED'
          AND a.credential_version=NEW.recovery_credential_version
          AND a.lifecycle_version=NEW.recovery_lifecycle_version
          AND p.application_subject=NEW.recovery_application_subject
          AND p.revocation_version=NEW.recovery_revocation_version
    ) THEN
        RAISE EXCEPTION 'identity proof authority is stale or substituted' USING ERRCODE = '23514';
    END IF;

    IF (
        SELECT count(*)
        FROM web_administrator_group_memberships m
        JOIN web_production_local_accounts a
          ON a.organization_id=m.organization_id AND a.account_id=m.account_id
        WHERE m.organization_id=NEW.organization_id
          AND m.group_id=NEW.group_id
          AND m.state='ACTIVE'
          AND a.state='STAGED'
    ) < 2 THEN
        RAISE EXCEPTION 'identity proof recovery readiness is insufficient' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

COMMENT ON COLUMN web_identity_proof_sets.recovery_account_id IS
    'Distinct staged peer administrator whose real credential control was proven for managed-local recovery readiness';
