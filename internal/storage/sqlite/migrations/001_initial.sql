CREATE TABLE assets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT '',
    owner_name TEXT NOT NULL DEFAULT '',
    owner_email TEXT NOT NULL DEFAULT '',
    owner_team TEXT NOT NULL DEFAULT '',
    last_scanned TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE scans (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    asset_name TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT '',
    owner_name TEXT NOT NULL DEFAULT '',
    owner_email TEXT NOT NULL DEFAULT '',
    owner_team TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL,
    readiness_status TEXT NOT NULL CHECK (readiness_status IN ('RED','YELLOW','GREEN','GRAY')),
    conclusion TEXT NOT NULL DEFAULT '',
    schema_version TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    finding_count INTEGER NOT NULL CHECK (finding_count >= 0),
    error_count INTEGER NOT NULL CHECK (error_count >= 0),
    report_json BLOB NOT NULL
);

CREATE INDEX scans_asset_generated_idx ON scans(asset_id, generated_at DESC);

CREATE TABLE findings (
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    finding_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    status TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    finding_json BLOB NOT NULL,
    PRIMARY KEY (scan_id, ordinal)
);

CREATE TABLE components (
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    path TEXT NOT NULL,
    component_json BLOB NOT NULL,
    PRIMARY KEY (scan_id, ordinal)
);
