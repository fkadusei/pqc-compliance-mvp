ALTER TABLE recovery_issuances DROP CONSTRAINT recovery_issuances_state_check;
ALTER TABLE recovery_issuances ADD CONSTRAINT recovery_issuances_state_check
    CHECK (state IN ('AUTHORIZED','FILE_PUBLISHED','RECOVERY_ACTIVATED','RETRIEVED','CLEANUP_REQUIRED','DELETED','CLOSED'));

COMMENT ON COLUMN recovery_issuances.state IS
    'CLEANUP_REQUIRED forces verified bearer-file deletion before FAILED or EXPIRED closure';
