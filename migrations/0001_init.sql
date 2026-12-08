-- 3F Secure Share — Initial Cloudflare D1 Schema
-- Filenames, MIME types, titles, and sender notes are encrypted client-side inside
-- manifest_ciphertext_b64. Aggregate ciphertext byte counts, chunk counts, owner email,
-- optional sender_label, and masked recipient hints are stored as operational metadata.
-- No decryption keys are ever stored in D1.

CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL COLLATE NOCASE,
  domain TEXT NOT NULL COLLATE NOCASE,
  first_name TEXT,
  last_name TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  last_login_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX idx_users_email ON users(email);

CREATE TABLE sessions (
  id TEXT PRIMARY KEY,                           -- hex(SHA-256(rawToken))
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_type TEXT NOT NULL DEFAULT 'web' CHECK (client_type IN ('web', 'extension')),
  refresh_token_hash TEXT UNIQUE,                -- hex(SHA-256(refreshToken)) for extension sessions
  refresh_expires_at INTEGER,
  absolute_expires_at INTEGER NOT NULL CHECK (absolute_expires_at > 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > 0),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  last_seen_at INTEGER NOT NULL DEFAULT (unixepoch()),
  user_agent TEXT
) STRICT;
CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);
CREATE INDEX idx_sessions_abs_expires ON sessions(absolute_expires_at);

-- Short-lived PKCE authorization codes for the companion browser extension
CREATE TABLE extension_auth_codes (
  code_hash TEXT PRIMARY KEY,                    -- hex(SHA-256(rawCode))
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_challenge TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > 0),
  consumed_at INTEGER,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX idx_ext_codes_expires ON extension_auth_codes(expires_at);

-- owner_id intentionally omits ON DELETE CASCADE so audit/storage cleanup happens explicitly
CREATE TABLE shares (
  id TEXT PRIMARY KEY,                           -- 16-char URL-safe random ID (96 bits entropy)
  owner_id TEXT NOT NULL REFERENCES users(id),
  owner_email TEXT NOT NULL,

  -- Lifecycle
  status TEXT NOT NULL DEFAULT 'uploading'
    CHECK (status IN ('uploading', 'active', 'exhausted', 'expired', 'revoked', 'locked', 'abandoned')),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  finalized_at INTEGER,
  expires_at INTEGER NOT NULL CHECK (expires_at > 0),
  revoked_at INTEGER,
  r2_deleted_at INTEGER,

  -- Download limits
  max_downloads INTEGER CHECK (max_downloads IS NULL OR max_downloads >= 1),
  downloads_used INTEGER NOT NULL DEFAULT 0 CHECK (downloads_used >= 0),
  last_downloaded_at INTEGER,

  -- Access control
  access_mode TEXT NOT NULL
    CHECK (access_mode IN ('unprotected', 'password', 'email_otp', 'email_otp_and_password')),
  password_verifier_hash TEXT,                   -- hex(SHA-256(K_auth)) when password enabled
  failed_auth_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_auth_attempts >= 0),
  locked_until INTEGER,

  -- Zero-knowledge crypto parameters (NEVER decryption keys)
  crypto_version INTEGER NOT NULL DEFAULT 1 CHECK (crypto_version >= 1),
  share_salt_b64 TEXT NOT NULL,
  manifest_iv_b64 TEXT,
  manifest_ciphertext_b64 TEXT,
  sender_label TEXT,

  -- Aggregate stats
  file_count INTEGER NOT NULL DEFAULT 0 CHECK (file_count >= 0),
  total_ciphertext_bytes INTEGER NOT NULL DEFAULT 0 CHECK (total_ciphertext_bytes >= 0),
  notify_on_download INTEGER NOT NULL DEFAULT 0 CHECK (notify_on_download IN (0, 1)),

  CHECK (max_downloads IS NULL OR downloads_used <= max_downloads),
  CHECK (
    (access_mode IN ('password', 'email_otp_and_password') AND password_verifier_hash IS NOT NULL) OR
    (access_mode IN ('unprotected', 'email_otp') AND password_verifier_hash IS NULL)
  )
) STRICT;
CREATE INDEX idx_shares_owner ON shares(owner_id, created_at DESC);
CREATE INDEX idx_shares_cleanup ON shares(status, expires_at, r2_deleted_at);

CREATE TABLE share_files (
  id TEXT PRIMARY KEY,
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  file_index INTEGER NOT NULL CHECK (file_index >= 0 AND file_index < 65536),
  r2_object_key TEXT NOT NULL UNIQUE,            -- 'v1/<shareId>/<fileId>.enc'
  r2_upload_id TEXT,
  expected_ciphertext_size INTEGER NOT NULL DEFAULT 0 CHECK (expected_ciphertext_size >= 0),
  uploaded_bytes INTEGER NOT NULL DEFAULT 0 CHECK (uploaded_bytes >= 0),
  ciphertext_size INTEGER NOT NULL DEFAULT 0 CHECK (ciphertext_size >= 0),
  chunk_count INTEGER NOT NULL DEFAULT 0 CHECK (chunk_count >= 0),
  status TEXT NOT NULL DEFAULT 'uploading' CHECK (status IN ('uploading', 'ready', 'deleted')),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE(share_id, file_index)
) STRICT;

CREATE TABLE share_recipients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  match_type TEXT NOT NULL DEFAULT 'exact' CHECK (match_type IN ('exact', 'domain')),
  email_hmac TEXT NOT NULL,
  masked_hint TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE(share_id, email_hmac)
) STRICT;

-- Short-lived Email OTP challenges (code_hmac uses HMAC-SHA256 keyed with Worker EMAIL_HMAC_SECRET)
CREATE TABLE otp_challenges (
  id TEXT PRIMARY KEY,
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  email_hmac TEXT NOT NULL,
  code_hmac TEXT NOT NULL,                       -- hex(HMAC-SHA256(EMAIL_HMAC_SECRET, 'otp:' || id || ':' || code_salt || ':' || otp))
  code_salt TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
  expires_at INTEGER NOT NULL CHECK (expires_at > 0),
  consumed_at INTEGER,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX idx_otp_share_email ON otp_challenges(share_id, email_hmac, created_at DESC);
CREATE INDEX idx_otp_expires ON otp_challenges(expires_at);

CREATE TABLE download_grants (
  id TEXT PRIMARY KEY,                           -- hex(SHA-256(rawGrantToken))
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  recipient_email_hmac TEXT,
  expires_at INTEGER NOT NULL CHECK (expires_at > 0),
  completed_at INTEGER,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX idx_grants_share_exp ON download_grants(share_id, expires_at);
CREATE INDEX idx_grants_expires ON download_grants(expires_at);

CREATE TABLE audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  share_id TEXT,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('sender', 'recipient', 'system')),
  actor_id TEXT,
  event TEXT NOT NULL,
  ip_hash TEXT,
  meta_json TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX idx_audit_share ON audit_logs(share_id, created_at DESC);
CREATE INDEX idx_audit_created ON audit_logs(created_at);
