-- 3F Secure Share — Security Audit v2 Hardening Schema
-- Tracks live user email verification/deauthorization status, binds extension
-- sessions to their issuing extension origin, and records server-side download
-- receipt dispatch on download_grants.

ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1 CHECK (email_verified IN (0, 1));
ALTER TABLE users ADD COLUMN deauthorized_at INTEGER;

ALTER TABLE sessions ADD COLUMN extension_origin TEXT;

ALTER TABLE download_grants ADD COLUMN receipt_sent_at INTEGER;
ALTER TABLE download_grants ADD COLUMN recipient_hint TEXT;

CREATE INDEX idx_ext_codes_user ON extension_auth_codes(user_id);
CREATE INDEX idx_audit_actor_event_created ON audit_logs(actor_id, event, created_at);
