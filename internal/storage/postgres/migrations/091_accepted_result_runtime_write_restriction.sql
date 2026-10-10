-- Current result acceptance inserts one result and one immutable receipt.
-- The runtime role needs SELECT for exact receipt replay and dashboard reads,
-- but no code path updates, deletes, truncates or triggers these records.
-- Do not treat this grant reduction as authentication of direct INSERT:
-- a separate guarded receiver/issuer boundary remains required before
-- accepted rows can supply production-action review authority.
REVOKE ALL PRIVILEGES ON scan_results, result_receipts FROM pqcscan_app;
GRANT SELECT, INSERT ON scan_results, result_receipts TO pqcscan_app;
