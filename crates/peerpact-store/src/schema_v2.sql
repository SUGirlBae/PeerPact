-- M1 additive schema v2 (OD-01 approved allocation).
-- Base v1 tables in schema.sql are frozen and byte-identical.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    checksum   TEXT NOT NULL,
    applied_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS local_domain_events (
    sequence            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id            TEXT NOT NULL UNIQUE,
    schema_version      INTEGER NOT NULL,
    event_type          TEXT NOT NULL,
    occurred_at         INTEGER NOT NULL,
    recorded_at         INTEGER NOT NULL,
    origin_device_fp    TEXT NOT NULL,
    actor_fp            TEXT NOT NULL,
    team_session_id     TEXT NOT NULL DEFAULT '',
    stream_kind         TEXT NOT NULL,
    stream_id           TEXT NOT NULL,
    stream_version      INTEGER NOT NULL,
    causation_id        TEXT NOT NULL DEFAULT '',
    correlation_id      TEXT NOT NULL DEFAULT '',
    idempotency_key     TEXT NOT NULL DEFAULT '',
    policy_epoch        INTEGER NOT NULL DEFAULT 0,
    lifecycle_generation INTEGER NOT NULL DEFAULT 0,
    data_classification TEXT NOT NULL DEFAULT 'public_local'
        CHECK (data_classification IN ('public_local', 'sensitive_local', 'shareable_summary')),
    provenance          TEXT NOT NULL DEFAULT 'native'
        CHECK (provenance IN ('native', 'derived', 'lossy', 'synthetic_fixture')),
    durability          TEXT NOT NULL DEFAULT 'durable'
        CHECK (durability IN ('durable', 'ephemeral')),
    payload_json        TEXT NOT NULL,
    metadata_json       TEXT NOT NULL DEFAULT '{}',
    raw_hash            TEXT,
    UNIQUE(stream_kind, stream_id, stream_version)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_local_domain_events_stream
    ON local_domain_events(stream_kind, stream_id, stream_version);

CREATE INDEX IF NOT EXISTS idx_local_domain_events_type_seq
    ON local_domain_events(event_type, sequence);

CREATE UNIQUE INDEX IF NOT EXISTS idx_local_domain_events_idempotency
    ON local_domain_events(stream_kind, stream_id, idempotency_key)
    WHERE idempotency_key != '';

CREATE TABLE IF NOT EXISTS projection_cursors (
    projector_name           TEXT PRIMARY KEY,
    projection_schema_version INTEGER NOT NULL,
    projection_epoch         INTEGER NOT NULL DEFAULT 1,
    last_sequence            INTEGER NOT NULL DEFAULT 0,
    oldest_retained_sequence INTEGER NOT NULL DEFAULT 1,
    prune_marker             INTEGER NOT NULL DEFAULT 0,
    updated_at               INTEGER NOT NULL
) STRICT;
