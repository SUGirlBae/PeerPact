-- M1 additive schema v3 (OD-01 approved allocation).
-- Local, bounded/redacted thread, turn, item, and provider-session projections.

CREATE TABLE IF NOT EXISTS thread_projections (
    owner_fp        TEXT NOT NULL,
    thread_id       TEXT NOT NULL,
    project_id      TEXT NOT NULL,
    worktree_id     TEXT,
    title           TEXT NOT NULL DEFAULT '',
    state           TEXT NOT NULL DEFAULT 'open',
    active_turn_id  TEXT,
    last_event_seq  INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    PRIMARY KEY (owner_fp, thread_id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_thread_projections_project
    ON thread_projections(project_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS turn_projections (
    owner_fp            TEXT NOT NULL,
    thread_id           TEXT NOT NULL,
    turn_id             TEXT NOT NULL,
    provider_session_id TEXT,
    ordinal             INTEGER NOT NULL,
    state               TEXT NOT NULL DEFAULT 'pending',
    baseline_checkpoint TEXT,
    final_checkpoint    TEXT,
    started_at          INTEGER NOT NULL,
    ended_at            INTEGER,
    last_event_seq      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (owner_fp, thread_id, turn_id),
    UNIQUE (owner_fp, thread_id, ordinal)
) STRICT;

CREATE TABLE IF NOT EXISTS turn_item_projections (
    owner_fp        TEXT NOT NULL,
    thread_id       TEXT NOT NULL,
    turn_id         TEXT NOT NULL,
    item_id         TEXT NOT NULL,
    item_kind       TEXT NOT NULL
        CHECK (item_kind IN ('message', 'tool', 'permission', 'checkpoint')),
    redacted_summary TEXT NOT NULL,
    native_ref      TEXT,
    payload_json    TEXT NOT NULL DEFAULT '{}',
    last_event_seq  INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (owner_fp, thread_id, turn_id, item_id)
) STRICT;

CREATE TABLE IF NOT EXISTS provider_session_projections (
    owner_fp            TEXT NOT NULL,
    provider_session_id TEXT NOT NULL,
    provider_name       TEXT NOT NULL,
    adapter_name        TEXT NOT NULL,
    sanitized_native_id TEXT,
    capabilities_json   TEXT NOT NULL DEFAULT '{}',
    state               TEXT NOT NULL DEFAULT 'idle',
    last_event_seq      INTEGER NOT NULL DEFAULT 0,
    updated_at          INTEGER NOT NULL,
    PRIMARY KEY (owner_fp, provider_session_id)
) STRICT;
