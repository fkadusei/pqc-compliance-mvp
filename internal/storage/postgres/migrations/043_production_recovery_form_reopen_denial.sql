CREATE FUNCTION pqcscan_prevent_production_recovery_form_reopen()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at THEN
        RAISE EXCEPTION 'production recovery form consumption is immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.consumed_at IS NULL OR NEW.consumed_at < OLD.requested_at THEN
        RAISE EXCEPTION 'production recovery form consumption is invalid' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION pqcscan_prevent_production_recovery_form_reopen() FROM PUBLIC;

CREATE TRIGGER web_production_recovery_forms_no_reopen
    BEFORE UPDATE OF consumed_at ON web_production_recovery_forms
    FOR EACH ROW EXECUTE FUNCTION pqcscan_prevent_production_recovery_form_reopen();

COMMENT ON FUNCTION pqcscan_prevent_production_recovery_form_reopen() IS
    'Prevents consumed production recovery form authority from being cleared or rewritten';
