CREATE OR REPLACE FUNCTION pqcscan_reject_identity_provider_immutable_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF current_user='pqcscan_app' THEN
        RAISE EXCEPTION 'identity provider record is immutable' USING ERRCODE='55000';
    END IF;
    RETURN OLD;
END;
$$;

REVOKE ALL ON FUNCTION pqcscan_reject_identity_provider_immutable_mutation() FROM PUBLIC;

COMMENT ON FUNCTION pqcscan_reject_identity_provider_immutable_mutation() IS
    'Application history is immutable; the separately governed database administrator retains controlled cleanup authority';
