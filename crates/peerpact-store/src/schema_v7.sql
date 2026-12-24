-- M1.0 additive schema v7:
-- 1) Partial index on outbox pending rows to eliminate O(N^2) full-table scans.
-- 2) Project-scoped timed membership ledger and monotonic clock watermarks.

CREATE INDEX IF NOT EXISTS idx_outbox_pending
    ON outbox (next_attempt_at, created_at)
    WHERE acked_at IS NULL;

CREATE TABLE IF NOT EXISTS project_memberships (
    project_id       TEXT NOT NULL,
    subject_pubkey   TEXT NOT NULL,
    subject_fp       TEXT NOT NULL,
    authority_pubkey TEXT NOT NULL,
    generation       INTEGER NOT NULL,
    op               TEXT NOT NULL CHECK (op IN ('grant', 'revoke', 'leave')),
    role             TEXT NOT NULL CHECK (role IN ('owner', 'collaborator', 'observer')),
    issued_at_ms     INTEGER NOT NULL,
    expires_at_ms    INTEGER,
    record_json      TEXT NOT NULL,
    signature_hex    TEXT NOT NULL,
    recorded_at_ms   INTEGER NOT NULL,
    PRIMARY KEY (project_id, subject_pubkey)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_project_memberships_fp
    ON project_memberships (project_id, subject_fp);

CREATE INDEX IF NOT EXISTS idx_project_memberships_expires
    ON project_memberships (project_id, expires_at_ms)
    WHERE expires_at_ms IS NOT NULL;

CREATE TABLE IF NOT EXISTS membership_watermarks (
    project_id          TEXT NOT NULL,
    subject_pubkey      TEXT NOT NULL,
    max_observed_at_ms  INTEGER NOT NULL,
    max_generation      INTEGER NOT NULL DEFAULT 0,
    updated_at_ms       INTEGER NOT NULL,
    PRIMARY KEY (project_id, subject_pubkey)
) STRICT;
