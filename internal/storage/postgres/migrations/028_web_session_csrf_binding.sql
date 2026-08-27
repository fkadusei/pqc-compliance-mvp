ALTER TABLE web_sessions DROP CONSTRAINT IF EXISTS web_sessions_schema_version_check;
ALTER TABLE web_sessions ADD CONSTRAINT web_sessions_schema_version_check
    CHECK (schema_version IN ('1.0.0','1.1.0'));

ALTER TABLE web_sessions ADD COLUMN IF NOT EXISTS csrf_profile text;
ALTER TABLE web_sessions ADD COLUMN IF NOT EXISTS csrf_purpose text;
ALTER TABLE web_sessions ADD COLUMN IF NOT EXISTS csrf_value text;

ALTER TABLE web_sessions DROP CONSTRAINT IF EXISTS web_sessions_csrf_binding_check;
ALTER TABLE web_sessions ADD CONSTRAINT web_sessions_csrf_binding_check CHECK (
    (schema_version = '1.0.0' AND csrf_profile IS NULL AND csrf_purpose IS NULL AND csrf_value IS NULL)
    OR
    (schema_version = '1.1.0' AND csrf_profile = 'opaque-random-sha3-384-v1' AND csrf_purpose = 'csrf' AND csrf_value ~ '^[0-9a-f]{96}$')
);

CREATE UNIQUE INDEX IF NOT EXISTS web_sessions_csrf_unique
    ON web_sessions (csrf_profile,csrf_purpose,csrf_value)
    WHERE csrf_value IS NOT NULL;

COMMENT ON COLUMN web_sessions.csrf_value IS
    'Non-bearer SHA3-384 correlation digest only; the browser CSRF bearer value is never stored';
COMMENT ON CONSTRAINT web_sessions_schema_version_check ON web_sessions IS
    'Schema 1.0.0 sessions are retained for closed upgrade handling but cannot authenticate after the 1.1.0 CSRF boundary activates';
