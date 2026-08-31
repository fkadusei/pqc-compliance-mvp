CREATE OR REPLACE FUNCTION pqcscan_validate_identity_proof_set_authority()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.request_json ?| ARRAY[
        'username','source_digest','password','password_body','token','access_token','id_token',
        'assertion','saml_assertion','cookie','recovery_capability','recovery_bearer','private_key'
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

CREATE TRIGGER web_identity_proof_sets_authority
    BEFORE INSERT ON web_identity_proof_sets
    FOR EACH ROW EXECUTE FUNCTION pqcscan_validate_identity_proof_set_authority();

CREATE OR REPLACE FUNCTION pqcscan_require_complete_identity_proof_set()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    receipt_count integer;
    kind_count integer;
BEGIN
    SELECT count(*),count(DISTINCT proof_kind)
      INTO receipt_count,kind_count
      FROM web_identity_proof_receipts
     WHERE organization_id=NEW.organization_id AND proof_set_id=NEW.proof_set_id
       AND expires_at=NEW.expires_at AND observed_at <= NEW.issued_at;
    IF receipt_count <> 5 OR kind_count <> 5 THEN
        RAISE EXCEPTION 'identity proof set is incomplete' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE CONSTRAINT TRIGGER web_identity_proof_sets_complete
    AFTER INSERT ON web_identity_proof_sets
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_complete_identity_proof_set();

COMMENT ON FUNCTION pqcscan_validate_identity_proof_set_authority() IS
    'Closes direct-SQL proof issuance unless exact staged local group, account, versions and peer recovery readiness are current';
COMMENT ON FUNCTION pqcscan_require_complete_identity_proof_set() IS
    'Rejects commit unless all five same-expiry proof kinds exist and were observed no later than issuance';
