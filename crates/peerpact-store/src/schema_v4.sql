-- M2 additive schema v4 (OD-01 approved allocation: checkpoint_projections, worktree_projections).
-- Base v1 tables in schema.sql are frozen and byte-identical.

CREATE TABLE IF NOT EXISTS checkpoint_projections (
    owner_fp        TEXT NOT NULL,
    thread_id       TEXT NOT NULL,
    turn_id         TEXT NOT NULL,
    checkpoint_id   TEXT NOT NULL,
    baseline_turn_id TEXT,
    final_turn_id   TEXT,
    state           TEXT NOT NULL DEFAULT 'captured',
    captured_at     INTEGER NOT NULL,
    last_event_seq  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (owner_fp, thread_id, turn_id, checkpoint_id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_checkpoint_projections_thread
    ON checkpoint_projections(owner_fp, thread_id, turn_id);

CREATE TABLE IF NOT EXISTS worktree_projections (
    owner_fp        TEXT NOT NULL,
    project_id      TEXT NOT NULL,
    worktree_id     TEXT NOT NULL,
    branch          TEXT,
    head_checkpoint TEXT,
    state           TEXT NOT NULL DEFAULT 'active',
    last_event_seq  INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    PRIMARY KEY (owner_fp, project_id, worktree_id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_worktree_projections_project
    ON worktree_projections(project_id, updated_at DESC);
