-- Trusted direct board wake, private local durable state. No prose.
CREATE TABLE IF NOT EXISTS direct_wake_grants (
    grant_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    grant_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_direct_wake_active_grant
    ON direct_wake_grants(project_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS direct_wake_projections (
    projection_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    grant_id TEXT NOT NULL REFERENCES direct_wake_grants(grant_id),
    project_id TEXT NOT NULL,
    msg_id TEXT NOT NULL UNIQUE,
    author_fp TEXT NOT NULL,
    author_signing_key TEXT NOT NULL,
    author_static_key TEXT NOT NULL,
    recipient_signing_key TEXT NOT NULL,
    recipient_static_key TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('owner','collaborator')),
    nonce TEXT NOT NULL,
    frame_digest TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','reserved','accepted','uncertain','denied')),
    claim_nonce TEXT UNIQUE,
    settled_at INTEGER,
    UNIQUE(project_id,author_signing_key,author_static_key,nonce)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_direct_wake_grant_cursor
    ON direct_wake_projections(grant_id,projection_seq);
