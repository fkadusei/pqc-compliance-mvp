ALTER TABLE recovery_issuances ADD COLUMN capability_digest text CHECK (capability_digest ~ '^[0-9a-f]{96}$');
COMMENT ON COLUMN recovery_issuances.capability_digest IS 'Purpose-labelled non-bearer digest used for exact activation reconciliation';
