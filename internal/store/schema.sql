CREATE TABLE IF NOT EXISTS trusted_hashes (
    sha256 TEXT PRIMARY KEY,
    verdict TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    approved_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blocked_hashes (
    sha256 TEXT PRIMARY KEY,
    reason TEXT NOT NULL DEFAULT '',
    blocked_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantine_items (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    channel TEXT NOT NULL,
    original_path TEXT NOT NULL,
    quarantine_path TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL,
    orig_perms_json TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    static_findings_json TEXT NOT NULL DEFAULT '',
    llm_verdict_json TEXT NOT NULL DEFAULT '',
    diff_text TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_quarantine_original_path_status
    ON quarantine_items(original_path, status);

CREATE INDEX IF NOT EXISTS idx_quarantine_status_original_path
    ON quarantine_items(status, original_path);

CREATE TABLE IF NOT EXISTS path_cache (
    path TEXT PRIMARY KEY,
    mtime_ns INTEGER NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_path_cache_path
    ON path_cache(path);

CREATE TABLE IF NOT EXISTS config_snapshots (
    path TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    content TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    artifact_path TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created_at
    ON audit_events(created_at);
