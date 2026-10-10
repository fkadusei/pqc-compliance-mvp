-- These NOLOGIN roles carry creation-service authority, not human approval.
-- Provision distinct restricted login principals outside migrations. Never
-- grant either role to pqcscan_app. Existing dormant constraints stay intact.
DO $$
DECLARE role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['pqcscan_job_issuer','pqcscan_result_receiver'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=role_name) THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS',role_name);
        END IF;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=role_name AND
            (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolbypassrls)) OR
            EXISTS (SELECT 1 FROM pg_auth_members WHERE member=(SELECT oid FROM pg_roles WHERE rolname=role_name)) THEN
            RAISE EXCEPTION 'creation role has unexpected authority';
        END IF;
        IF pg_has_role('pqcscan_app',role_name,'MEMBER') THEN
            RAISE EXCEPTION 'runtime role must not possess creation authority';
        END IF;
    END LOOP;
END
$$;

-- Table and column grants are independent: revoke BOTH (090 granted columns).
REVOKE INSERT ON scan_jobs,scan_results,result_receipts FROM pqcscan_app;
REVOKE INSERT (organization_id,id,asset_id,state,execution_mode,requested_at,
    deadline,requested_by,job_schema_version,job_json) ON scan_jobs FROM pqcscan_app;

GRANT USAGE ON SCHEMA public TO pqcscan_job_issuer,pqcscan_result_receiver;
GRANT USAGE ON SEQUENCE audit_events_sequence_seq TO pqcscan_job_issuer,pqcscan_result_receiver;
GRANT INSERT ON audit_events TO pqcscan_job_issuer,pqcscan_result_receiver;

GRANT SELECT ON assets,scan_jobs,policy_profiles,asset_observations,
    discovery_scan_intents,discovery_scan_dispatches,discovery_dispatch_attempts,
    discovery_dispatch_configs,discovery_lifecycle_events TO pqcscan_job_issuer;
GRANT INSERT (organization_id,id,asset_id,state,execution_mode,requested_at,
    deadline,requested_by,job_schema_version,job_json) ON scan_jobs TO pqcscan_job_issuer;
GRANT INSERT ON discovery_scan_dispatches TO pqcscan_job_issuer;
-- PostgreSQL FOR SHARE requires UPDATE privilege. Only the non-content
-- updated_at column is available; the issuer cannot change owner/asset data.
GRANT UPDATE (updated_at) ON assets TO pqcscan_job_issuer;

GRANT SELECT ON scan_jobs,scan_leases,runner_keys,policy_profiles,
    scan_results,result_receipts TO pqcscan_result_receiver;
GRANT INSERT (organization_id,job_id,outcome,result_schema_version,report_schema_version,
    runner_id,signature_profile,key_id,ml_dsa_key_id,ed25519_key_id,envelope_digest,
    submission_json,envelope_json,report_json,accepted_at) ON scan_results TO pqcscan_result_receiver;
GRANT INSERT (organization_id,job_id,idempotency_key,runner_id,lease_id,lease_attempt,
    signature_profile,key_id,ml_dsa_key_id,ed25519_key_id,submission_digest,
    envelope_digest,outcome,accepted_at) ON result_receipts TO pqcscan_result_receiver;
GRANT UPDATE (active,version) ON scan_leases TO pqcscan_result_receiver;
GRANT UPDATE (state,version,updated_at) ON scan_jobs TO pqcscan_result_receiver;

-- No SECURITY DEFINER or app-callable SQL wrapper grants creation authority.
-- Runtime SELECT/lifecycle UPDATE remain; all prior SQL constraints/RLS remain.
