ALTER TABLE web_provider_browser_intents ADD COLUMN outcome_json jsonb
    CHECK(outcome_json IS NULL OR (jsonb_typeof(outcome_json)='object' AND octet_length(outcome_json::text)<=32768));
CREATE OR REPLACE FUNCTION pqcscan_provider_intent_consumption() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF OLD.consumed_at IS NOT NULL OR NEW.consumed_at IS NULL OR OLD.outcome_json IS NOT NULL OR NEW.outcome_json IS NULL
       OR (to_jsonb(NEW)-'consumed_at'-'outcome_json') IS DISTINCT FROM (to_jsonb(OLD)-'consumed_at'-'outcome_json') THEN
        RAISE EXCEPTION 'provider confirmation and receipt are immutable and one-use' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
GRANT UPDATE(outcome_json) ON web_provider_browser_intents TO pqcscan_app;
COMMENT ON COLUMN web_provider_browser_intents.outcome_json IS 'Bounded safe committed domain result for exact current-session retries only; never a request or bearer body';
