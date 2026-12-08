-- 3F Secure Share — Initial Cloudflare D1 Schema
-- All filenames, MIME types, sizes, and notes are encrypted client-side inside manifest_ciphertext_b64.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  domain TEXT NOT NULL,
  first_name TEXT,
  last_name TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  last_login_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,                           -- hex(SHA-256(rawToken))
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_type TEXT NOT NULL DEFAULT 'web',       -- 'web' | 'extension'
  refresh_token_hash TEXT UNIQUE,                -- hex(SHA-256(refreshToken)) for extension sessions
  refresh_expires_at INTEGER,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  last_seen_at INTEGER NOT NULL DEFAULT (unixepoch()),
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- Short-lived PKCE authorization codes for the companion browser extension
CREATE TABLE IF NOT EXISTS extension_auth_codes (
  code_hash TEXT PRIMARY KEY,                    -- hex(SHA-256(rawCode))
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_challenge TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_ext_codes_expires ON extension_auth_codes(expires_at);

CREATE TABLE IF NOT EXISTS shares (
  id TEXT PRIMARY KEY,                           -- 16-char URL-safe random ID (96 bits entropy)
  owner_id TEXT NOT NULL REFERENCES users(id),
  owner_email TEXT NOT NULL,

  -- Lifecycle
  status TEXT NOT NULL DEFAULT 'uploading',      -- 'uploading' | 'active' | 'exhausted' | 'expired' | 'revoked' | 'locked' | 'abandoned'
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  finalized_at INTEGER,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  r2_deleted_at INTEGER,

  -- Download limits
  max_downloads INTEGER,                         -- 1 for One-Click, NULL for unlimited until expires_at
  downloads_used INTEGER NOT NULL DEFAULT 0,
  last_downloaded_at INTEGER,

  -- Access control
  access_mode TEXT NOT NULL,                     -- 'unprotected' | 'password' | 'email_otp' | 'email_otp_and_password'
  password_verifier_hash TEXT,                   -- hex(SHA-256(K_auth)) when password enabled
  failed_auth_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER,

  -- Zero-knowledge crypto parameters (NEVER decryption keys)
  crypto_version INTEGER NOT NULL DEFAULT 1,
  share_salt_b64 TEXT NOT NULL,
  manifest_iv_b64 TEXT,
  manifest_ciphertext_b64 TEXT,
  sender_label TEXT,

  -- Aggregate stats
  file_count INTEGER NOT NULL DEFAULT 0,
  total_ciphertext_bytes INTEGER NOT NULL DEFAULT 0,
  notify_on_download INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_shares_owner ON shares(owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shares_cleanup ON shares(status, expires_at, r2_deleted_at);

CREATE TABLE IF NOT EXISTS share_files (
  id TEXT PRIMARY KEY,
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  file_index INTEGER NOT NULL,
  r2_object_key TEXT NOT NULL UNIQUE,            -- 'v1/<shareId>/<fileId>.enc'
  r2_upload_id TEXT,
  expected_ciphertext_size INTEGER NOT NULL DEFAULT 0,
  uploaded_bytes INTEGER NOT NULL DEFAULT 0,
  ciphertext_size INTEGER NOT NULL DEFAULT 0,
  chunk_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'uploading',      -- 'uploading' | 'ready' | 'deleted'
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_share_files_share ON share_files(share_id, file_index);

CREATE TABLE IF NOT EXISTS share_recipients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  match_type TEXT NOT NULL DEFAULT 'exact',      -- 'exact' | 'domain'
  email_hmac TEXT NOT NULL,
  masked_hint TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE(share_id, email_hmac)
);
CREATE INDEX IF NOT EXISTS idx_share_recipients_lookup ON share_recipients(share_id, email_hmac);

CREATE TABLE IF NOT EXISTS otp_challenges (
  id TEXT PRIMARY KEY,
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  email_hmac TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  code_salt TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_otp_share_email ON otp_challenges(share_id, email_hmac, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_otp_expires ON otp_challenges(expires_at);

CREATE TABLE IF NOT EXISTS download_grants (
  id TEXT PRIMARY KEY,                           -- hex(SHA-256(rawGrantToken))
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  recipient_email_hmac TEXT,
  expires_at INTEGER NOT NULL,
  completed_at INTEGER,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_grants_share_exp ON download_grants(share_id, expires_at);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  share_id TEXT,
  actor_type TEXT NOT NULL,                      -- 'sender' | 'recipient' | 'system'
  actor_id TEXT,
  event TEXT NOT NULL,
  ip_hash TEXT,
  meta_json TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_audit_share ON audit_logs(share_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
