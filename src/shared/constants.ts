export const CRYPTO_VERSION = 1;

// 4 MiB plaintext frame -> 4 MiB + 16 B AES-256-GCM ciphertext frame
export const CRYPTO_FRAME_PLAINTEXT_BYTES = 4 * 1024 * 1024;
export const AES_GCM_TAG_BYTES = 16;
export const AES_GCM_IV_BYTES = 12;
export const STREAM_NONCE_PREFIX_BYTES = 7;
export const CRYPTO_FRAME_CIPHERTEXT_BYTES = CRYPTO_FRAME_PLAINTEXT_BYTES + AES_GCM_TAG_BYTES;

// 4 frames per R2 multipart part = 16 MiB + 64 B (well above R2's 5 MiB min, well below CF's 100 MiB cap)
export const FRAMES_PER_MULTIPART_PART = 4;
export const MULTIPART_PART_CIPHERTEXT_BYTES =
  CRYPTO_FRAME_CIPHERTEXT_BYTES * FRAMES_PER_MULTIPART_PART;
export const MAX_UPLOAD_PART_BYTES = 20 * 1024 * 1024; // 20 MiB hard ceiling per PUT part

// Share & quota defaults
export const DEFAULT_MAX_SHARE_BYTES = 1024 * 1024 * 1024; // 1 GiB
export const MAX_FILES_PER_SHARE = 50;
export const MAX_RECIPIENTS_PER_SHARE = 20;
export const DEFAULT_MAX_EXPIRY_DAYS = 30;
export const DEFAULT_ONE_CLICK_EXPIRY_DAYS = 7;

// Crypto KDF parameters
export const PBKDF2_ITERATIONS = 600_000;
export const SHARE_KEY_BYTES = 32; // 256-bit URL fragment root key
export const SHARE_SALT_BYTES = 16; // 128-bit per-share random salt

// Auth & grant lifetimes (seconds)
export const SESSION_TTL_SECONDS = 12 * 60 * 60; // 12 hours
export const EXTENSION_REFRESH_TTL_SECONDS = 14 * 24 * 60 * 60; // 14 days
export const EXTENSION_ABSOLUTE_SESSION_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days hard ceiling
export const DOWNLOAD_GRANT_TTL_SECONDS = 60 * 60; // 60 minutes (supports 1 GiB on slower links)
export const EMAIL_VERIFIED_COOKIE_TTL_SECONDS = 15 * 60; // 15 minutes
export const OTP_TTL_SECONDS = 10 * 60; // 10 minutes
export const OTP_MAX_ATTEMPTS = 5;
export const PASSWORD_MAX_FAILED_ATTEMPTS = 20;
export const PASSWORD_SOFT_LOCK_THRESHOLD = 5;
export const PASSWORD_SOFT_LOCK_SECONDS = 15 * 60;
export const STALE_UPLOAD_CLAIM_SECONDS = 2 * 60 * 60; // 2 hours
export const STALE_FINALIZE_CLAIM_SECONDS = 120; // 2 minutes

// HKDF info labels (protocol v1)
export const HKDF_INFO_META = '3f-share-v1-meta';
export const HKDF_INFO_AUTH = '3f-share-v1-auth';
export const HKDF_INFO_FILE_PREFIX = '3f-share-v1-file-';
export const HKDF_INFO_R2_SSEC = '3f-share-r2-ssec-v1';

// AAD prefixes
export const AAD_PREFIX_CHUNK = '3FSHARE-V1';
export const AAD_PREFIX_MANIFEST = '3FSHARE-V1-MANIFEST';
