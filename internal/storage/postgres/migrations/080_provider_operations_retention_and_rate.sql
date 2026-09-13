CREATE TABLE web_provider_ingress_rate_windows (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    actor_subject text NOT NULL CHECK (
        char_length(actor_subject) BETWEEN 1 AND 512
        AND actor_subject=btrim(actor_subject)
        AND actor_subject !~ '[[:cntrl:]]'
    ),
    operation text NOT NULL CHECK (operation IN (
        'PROVIDER_READ','PROVIDER_MUTATION','PROVIDER_TEST_START','PROVIDER_TEST_SAVE',
        'DIRECTORY_TEST','POLICY_READ','POLICY_MUTATION'
    )),
    window_started_at timestamptz NOT NULL CHECK (window_started_at=date_trunc('second',window_started_at)),
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 1 AND 60),
    request_count integer NOT NULL CHECK (request_count BETWEEN 1 AND 300),
    last_seen_at timestamptz NOT NULL CHECK (
        last_seen_at=date_trunc('second',last_seen_at)
        AND last_seen_at>=window_started_at
        AND last_seen_at<window_started_at+make_interval(secs=>window_seconds)
    ),
    PRIMARY KEY (organization_id,actor_subject,operation)
);

ALTER TABLE web_provider_ingress_rate_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_provider_ingress_rate_windows FORCE ROW LEVEL SECURITY;
CREATE POLICY web_provider_ingress_rate_windows_tenant ON web_provider_ingress_rate_windows
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

REVOKE ALL ON web_provider_ingress_rate_windows FROM PUBLIC,pqcscan_app;
GRANT SELECT,INSERT,UPDATE(window_started_at,window_seconds,request_count,last_seen_at)
    ON web_provider_ingress_rate_windows TO pqcscan_app;

COMMENT ON TABLE web_provider_ingress_rate_windows IS
    'Per-tenant current-administrator provider ingress windows shared by all replicas; no cookie, request body, credential or provider response';

CREATE TABLE web_provider_history_retention_receipts (
    organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    schema_version text NOT NULL CHECK (schema_version='1.0.0'),
    operational_retention_days integer NOT NULL CHECK (operational_retention_days BETWEEN 1 AND 90),
    proposal_retention_days integer NOT NULL CHECK (proposal_retention_days BETWEEN 30 AND 3650),
    batch_limit integer NOT NULL CHECK (batch_limit BETWEEN 1 AND 1000),
    operational_cutoff timestamptz NOT NULL CHECK (operational_cutoff=date_trunc('second',operational_cutoff)),
    proposal_cutoff timestamptz NOT NULL CHECK (proposal_cutoff=date_trunc('second',proposal_cutoff)),
    browser_intents_removed integer NOT NULL CHECK (browser_intents_removed BETWEEN 0 AND batch_limit),
    federated_attempts_removed integer NOT NULL CHECK (federated_attempts_removed BETWEEN 0 AND batch_limit),
    directory_attempts_removed integer NOT NULL CHECK (directory_attempts_removed BETWEEN 0 AND batch_limit),
    policy_proposals_removed integer NOT NULL CHECK (policy_proposals_removed BETWEEN 0 AND batch_limit),
    executed_at timestamptz NOT NULL CHECK (
        executed_at=date_trunc('second',executed_at)
        AND operational_cutoff=executed_at-make_interval(days=>operational_retention_days)
        AND proposal_cutoff=executed_at-make_interval(days=>proposal_retention_days)
    ),
    PRIMARY KEY (organization_id,request_id)
);

ALTER TABLE web_provider_history_retention_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_provider_history_retention_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY web_provider_history_retention_receipts_tenant ON web_provider_history_retention_receipts
    USING (organization_id=nullif(current_setting('app.organization_id',true),''))
    WITH CHECK (organization_id=nullif(current_setting('app.organization_id',true),''));

CREATE FUNCTION pqcscan_reject_provider_retention_receipt_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP='DELETE' AND current_user<>'pqcscan_app' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'provider retention receipts are immutable' USING ERRCODE='55000';
END;
$$;
REVOKE ALL ON FUNCTION pqcscan_reject_provider_retention_receipt_mutation() FROM PUBLIC;

CREATE TRIGGER web_provider_history_retention_receipts_immutable
    BEFORE UPDATE OR DELETE ON web_provider_history_retention_receipts
    FOR EACH ROW EXECUTE FUNCTION pqcscan_reject_provider_retention_receipt_mutation();

REVOKE ALL ON web_provider_history_retention_receipts FROM PUBLIC,pqcscan_app;

COMMENT ON TABLE web_provider_history_retention_receipts IS
    'Immutable database-operator retention receipts; audit history and current provider policies are retained';
