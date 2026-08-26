ALTER TABLE web_sessions DROP CONSTRAINT web_sessions_organization_id_fkey;
ALTER TABLE web_sessions ADD CONSTRAINT web_sessions_organization_id_fkey
    FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE;

COMMENT ON CONSTRAINT web_sessions_organization_id_fkey ON web_sessions IS
    'Organization deletion removes only safe session metadata; token bodies remain in separately governed custody';
