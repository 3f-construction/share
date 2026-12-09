-- 3F Secure Share — One-Time 3rd-Party File Requests Schema
-- Supports both:
--   1. r2_ssec (default): Instant authenticated download, encrypted in transit + per-request R2 SSE-C at rest.
--   2. e2ee_passphrase (optional strict zero-knowledge): ECDH P-256 keypair wrapped with requester's PBKDF2-600k passphrase;
--      3rd party encrypts files + metadata in-browser with AES-256-GCM STREAM and wraps the file key to the public key.

CREATE TABLE file_requests (
  id TEXT PRIMARY KEY,                              -- 16-char URL-safe random ID (96 bits entropy)
  owner_id TEXT NOT NULL REFERENCES users(id),
  owner_email TEXT NOT NULL,
  owner_name TEXT,

  -- Lifecycle: one-time link transitions pending -> uploading -> fulfilled -> (burned | expired | revoked)
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'uploading', 'fulfilled', 'burned', 'expired', 'revoked')),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  link_expires_at INTEGER NOT NULL CHECK (link_expires_at > 0),
  retention_days INTEGER NOT NULL DEFAULT 14 CHECK (retention_days >= 1 AND retention_days <= 30),
  retention_expires_at INTEGER,
  fulfilled_at INTEGER,
  revoked_at INTEGER,
  r2_deleted_at INTEGER,

  -- Request details configured by requester
  title TEXT NOT NULL,
  instructions TEXT,
  recipient_email TEXT,
  burn_after_download INTEGER NOT NULL DEFAULT 0 CHECK (burn_after_download IN (0, 1)),
  notify_on_upload INTEGER NOT NULL DEFAULT 1 CHECK (notify_on_upload IN (0, 1)),

  -- Encryption mode & optional strict zero-knowledge ECDH P-256 parameters (NEVER plaintext keys/passphrases)
  encryption_mode TEXT NOT NULL DEFAULT 'r2_ssec'
    CHECK (encryption_mode IN ('r2_ssec', 'e2ee_passphrase')),
  public_key_jwk TEXT,                              -- Requester ECDH P-256 public key (JSON)
  wrapped_private_key_b64 TEXT,                     -- AES-256-GCM wrapped PKCS#8 private key
  private_key_iv_b64 TEXT,                          -- 12-byte IV for private key wrap
  passphrase_salt_b64 TEXT,                         -- 16-byte PBKDF2 salt for private key wrap

  -- Ephemeral 3rd-party E2EE envelope populated on finalize (e2ee_passphrase mode only)
  ephemeral_public_key_jwk TEXT,
  wrapped_file_key_b64 TEXT,
  wrapped_file_key_iv_b64 TEXT,
  share_salt_b64 TEXT,
  manifest_iv_b64 TEXT,
  manifest_ciphertext_b64 TEXT,

  -- Atomic one-time upload claim guard (cleared on finalize/abort)
  upload_claim_token_hash TEXT,
  upload_claimed_at INTEGER,

  -- 3rd-party submission fields (for r2_ssec; in e2ee_passphrase full details live inside manifest_ciphertext_b64)
  submitter_name TEXT,
  file_description TEXT,
  metadata_json TEXT,

  -- Aggregate stats
  file_count INTEGER NOT NULL DEFAULT 0 CHECK (file_count >= 0),
  total_bytes INTEGER NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
  downloads_used INTEGER NOT NULL DEFAULT 0 CHECK (downloads_used >= 0),
  last_downloaded_at INTEGER,

  CHECK (
    (encryption_mode = 'r2_ssec' AND public_key_jwk IS NULL AND wrapped_private_key_b64 IS NULL) OR
    (encryption_mode = 'e2ee_passphrase' AND public_key_jwk IS NOT NULL AND wrapped_private_key_b64 IS NOT NULL AND private_key_iv_b64 IS NOT NULL AND passphrase_salt_b64 IS NOT NULL)
  )
) STRICT;
CREATE INDEX idx_file_requests_owner ON file_requests(owner_id, created_at DESC);
CREATE INDEX idx_file_requests_cleanup ON file_requests(status, link_expires_at, retention_expires_at, r2_deleted_at);

CREATE TABLE file_request_files (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL REFERENCES file_requests(id) ON DELETE CASCADE,
  file_index INTEGER NOT NULL CHECK (file_index >= 0 AND file_index < 65536),
  r2_object_key TEXT NOT NULL UNIQUE,               -- 'req/v1/<requestId>/<fileId>'
  r2_upload_id TEXT,
  file_name TEXT,                                   -- Stored for r2_ssec; NULL for e2ee_passphrase (inside manifest)
  mime_type TEXT,
  expected_size INTEGER NOT NULL DEFAULT 0 CHECK (expected_size >= 0),
  actual_size INTEGER NOT NULL DEFAULT 0 CHECK (actual_size >= 0),
  chunk_count INTEGER NOT NULL DEFAULT 0 CHECK (chunk_count >= 0),
  status TEXT NOT NULL DEFAULT 'uploading' CHECK (status IN ('uploading', 'ready', 'deleted')),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE(request_id, file_index)
) STRICT;
