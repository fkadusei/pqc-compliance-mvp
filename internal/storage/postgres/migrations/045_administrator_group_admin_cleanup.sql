CREATE OR REPLACE FUNCTION pqcscan_reject_administrator_group_receipt_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_user = 'pqcscan_app' THEN
        RAISE EXCEPTION 'administrator group receipts are immutable' USING ERRCODE = '55000';
    END IF;
    RETURN OLD;
END;
$$;

COMMENT ON FUNCTION pqcscan_reject_administrator_group_receipt_mutation() IS
    'Application receipts are append-only; the separately governed database administrator retains controlled tenant cleanup authority';
