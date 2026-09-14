CREATE INDEX web_session_token_custody_reconciliation
    ON web_session_token_custody(organization_id,access_plane,state,authorized_at,ready_at,token_expires_at);

COMMENT ON INDEX web_session_token_custody_reconciliation IS
    'Bounds lookup for cleanup-required, abandoned AUTHORIZED/READY and expired BOUND session-token custody records';
