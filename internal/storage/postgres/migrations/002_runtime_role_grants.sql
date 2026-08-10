DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pqcscan_app') THEN
        RAISE EXCEPTION 'required runtime role pqcscan_app does not exist';
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO pqcscan_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    organizations,
    assets,
    scan_jobs,
    runner_keys,
    scan_leases,
    scan_results,
    result_receipts,
    audit_events
TO pqcscan_app;
GRANT USAGE, SELECT ON SEQUENCE audit_events_sequence_seq TO pqcscan_app;
REVOKE ALL ON schema_migrations FROM pqcscan_app;
