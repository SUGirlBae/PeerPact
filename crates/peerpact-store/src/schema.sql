-- PeerPact local replica schema (spec §7.2).
--
-- Thirteen STRICT tables, verbatim from the spec. Every timestamp column is
-- INTEGER milliseconds UTC. `workspace_bindings.abs_root`, `outbox`,
-- `audit_log` and `local_device` are local-only and are never replicated.
--
-- The per-channel sequencer counter lives in `local_device` under
-- `seq.<project_id>.<channel_id>`, so the replicated schema stays exactly as
-- specified while `next_seq` remains dense and gap-free per channel.

CREATE TABLE IF NOT EXISTS projects (
  project_id          TEXT PRIMARY KEY,
  name                TEXT NOT NULL,
  repo_url            TEXT,
  repo_owner          TEXT,
  repo_name           TEXT,
  content_key_wrapped BLOB,
  sequencer_peer      TEXT,
  last_seq            INTEGER NOT NULL DEFAULT 0,
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS peers (
  project_id      TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
  fingerprint     TEXT NOT NULL,
  display_name    TEXT NOT NULL,
  github_username TEXT,
  os_arch         TEXT NOT NULL,
  role            TEXT NOT NULL CHECK (role IN ('owner','collaborator','observer')),
  pubkey          BLOB NOT NULL,
  paired_at       INTEGER NOT NULL,
  last_seen_at    INTEGER,
  trust_state     TEXT NOT NULL CHECK (trust_state IN ('pinned','pending','revoked')),
  PRIMARY KEY (project_id, fingerprint)
) STRICT;

CREATE TABLE IF NOT EXISTS workspace_bindings (
  binding_id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
  device_fp  TEXT NOT NULL,
  abs_root   TEXT NOT NULL,
  rel_root   TEXT NOT NULL DEFAULT '.',
  is_default INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS channels (
  channel_id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (project_id, name)
) STRICT;

CREATE TABLE IF NOT EXISTS messages (
  msg_id      TEXT PRIMARY KEY,
  project_id  TEXT NOT NULL,
  channel_id  TEXT NOT NULL,
  seq         INTEGER,
  author_fp   TEXT NOT NULL,
  kind        TEXT NOT NULL,
  body_json   TEXT NOT NULL,
  ref_seq     INTEGER,
  created_at  INTEGER NOT NULL,
  received_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_messages_seq ON messages(project_id, channel_id, seq);

CREATE TABLE IF NOT EXISTS tasks (
  task_id       TEXT PRIMARY KEY,
  project_id    TEXT NOT NULL,
  title         TEXT NOT NULL,
  contract_json TEXT NOT NULL,
  state         TEXT NOT NULL CHECK (state IN
                  ('proposed','accepted','declined','active','blocked',
                   'submitted','verified','rejected','cancelled')),
  author_fp     TEXT NOT NULL,
  assignee_fp   TEXT,
  verifier_fp   TEXT,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS boost_sessions (
  boost_id     TEXT PRIMARY KEY,
  project_id   TEXT NOT NULL,
  requester_fp TEXT NOT NULL,
  responder_fp TEXT NOT NULL,
  question     TEXT NOT NULL,
  max_rounds   INTEGER NOT NULL,
  turn_budget  INTEGER NOT NULL,
  rounds_used  INTEGER NOT NULL DEFAULT 0,
  state        TEXT NOT NULL CHECK (state IN
                 ('open','active','concluded','declined','budget_exhausted')),
  conclusion   TEXT,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS file_leases (
  project_id  TEXT NOT NULL,
  rel_path    TEXT NOT NULL,
  holder_fp   TEXT NOT NULL,
  acquired_at INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  reason      TEXT,
  PRIMARY KEY (project_id, rel_path)
) STRICT;

CREATE TABLE IF NOT EXISTS artifact_blobs (
  hash          TEXT PRIMARY KEY,
  size_bytes    INTEGER NOT NULL,
  mime          TEXT,
  rel_path_hint TEXT,
  complete      INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS outbox (
  msg_id          TEXT PRIMARY KEY,
  project_id      TEXT NOT NULL,
  peer_fp         TEXT,
  frame_blob      BLOB NOT NULL,
  attempts        INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  acked_at        INTEGER,
  created_at      INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS telemetry_events (
  event_id    TEXT PRIMARY KEY,
  project_id  TEXT NOT NULL,
  kind        TEXT NOT NULL,
  severity    TEXT NOT NULL CHECK (severity IN ('info','warn','error','critical')),
  peer_fp     TEXT,
  detail_json TEXT,
  created_at  INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS audit_log (
  entry_id    INTEGER PRIMARY KEY AUTOINCREMENT,
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  target      TEXT,
  result      TEXT NOT NULL CHECK (result IN ('ok','denied','error')),
  detail_json TEXT,
  created_at  INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS local_device (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
) STRICT;
