ALTER TABLE web_production_local_accounts
    DROP CONSTRAINT IF EXISTS web_production_local_accounts_account_id_key;

REVOKE UPDATE ON web_production_local_accounts, web_production_local_login_sources FROM pqcscan_app;
GRANT UPDATE (login_failures,login_window_started_at,blocked_until,updated_at)
    ON web_production_local_accounts TO pqcscan_app;
GRANT UPDATE (failures,window_started_at,blocked_until,updated_at)
    ON web_production_local_login_sources TO pqcscan_app;

COMMENT ON COLUMN web_production_local_accounts.account_id IS
    'Organization-bearing stable account identifier; global uniqueness is prohibited to avoid cross-tenant existence oracles';
