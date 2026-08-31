CREATE OR REPLACE FUNCTION pqcscan_require_next_staged_identity_configuration()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    latest_version bigint;
BEGIN
    SELECT coalesce(max(provider_config_version),0)
      INTO latest_version
      FROM web_staged_identity_configurations
     WHERE organization_id=NEW.organization_id;
    IF NEW.provider_config_version <> latest_version + 1 THEN
        RAISE EXCEPTION 'staged identity configuration version is not the next version' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER web_staged_identity_configurations_monotonic
    BEFORE INSERT ON web_staged_identity_configurations
    FOR EACH ROW EXECUTE FUNCTION pqcscan_require_next_staged_identity_configuration();

COMMENT ON FUNCTION pqcscan_require_next_staged_identity_configuration() IS
    'Rejects rollback, duplicate and gapped staged configuration versions even when insertion bypasses application orchestration';
