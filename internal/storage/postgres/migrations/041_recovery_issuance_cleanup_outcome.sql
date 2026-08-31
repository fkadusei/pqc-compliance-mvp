ALTER TABLE recovery_issuances DROP CONSTRAINT recovery_issuances_check;
ALTER TABLE recovery_issuances ADD CONSTRAINT recovery_issuances_state_outcome_check CHECK (
    (state='CLOSED' AND outcome IN ('SUCCESS','FAILED','EXPIRED')) OR
    (state='CLEANUP_REQUIRED' AND outcome IN ('FAILED','EXPIRED')) OR
    (state='DELETED' AND (outcome IS NULL OR outcome IN ('FAILED','EXPIRED'))) OR
    (state NOT IN ('CLOSED','CLEANUP_REQUIRED','DELETED') AND outcome IS NULL)
);
