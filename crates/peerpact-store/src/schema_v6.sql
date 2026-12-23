-- Separate legacy project grants from explicitly mapped conversation grants.
ALTER TABLE direct_wake_grants ADD COLUMN conversation_id TEXT;
ALTER TABLE direct_wake_projections ADD COLUMN conversation_id TEXT;
DROP INDEX idx_direct_wake_active_grant;
CREATE UNIQUE INDEX idx_direct_wake_active_legacy_grant
 ON direct_wake_grants(project_id) WHERE revoked_at IS NULL AND conversation_id IS NULL;
CREATE UNIQUE INDEX idx_direct_wake_active_conversation_grant
 ON direct_wake_grants(project_id,conversation_id) WHERE revoked_at IS NULL AND conversation_id IS NOT NULL;
