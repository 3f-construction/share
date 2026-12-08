export interface Env {
  // Cloudflare resource bindings (using official @cloudflare/workers-types definitions)
  DB: D1Database;
  FILES_BUCKET: R2Bucket;
  ASSETS?: Fetcher;
  SEND_EMAIL?: SendEmail;
  RL_AUTH?: RateLimit;
  RL_OTP?: RateLimit;
  RL_GRANT?: RateLimit;

  // Non-secret vars (from wrangler.jsonc)
  APP_URL: string;
  APP_NAME: string;
  ALLOWED_SENDER_DOMAINS: string;
  EMAIL_FROM_ADDRESS: string;
  EMAIL_FROM_NAME: string;
  MAX_SHARE_BYTES: string;
  MAX_USER_ACTIVE_BYTES: string;
  MAX_USER_ACTIVE_SHARES: string;
  MAX_EXPIRY_DAYS: string;
  DEFAULT_ONE_CLICK_EXPIRY_DAYS: string;
  ALLOWED_EXTENSION_REDIRECT_ORIGINS?: string;
  WORKOS_REDIRECT_URI?: string;

  // Secrets (from wrangler secret / .dev.vars)
  WORKOS_API_KEY: string;
  WORKOS_CLIENT_ID: string;
  SESSION_SECRET: string;
  EMAIL_HMAC_SECRET: string;
  R2_SSEC_MASTER_KEY?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
}

/**
 * Parses ALLOWED_SENDER_DOMAINS strictly. Fails closed (empty list) when unset
 * so a misconfigured deployment can never silently authorize unintended domains.
 */
export function parseAllowedDomains(env: Pick<Env, 'ALLOWED_SENDER_DOMAINS'>): string[] {
  if (!env.ALLOWED_SENDER_DOMAINS) {
    return [];
  }
  return env.ALLOWED_SENDER_DOMAINS.split(',')
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);
}

export function parsePositiveInt(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;

/**
 * Validates that a cryptographic hex secret is configured and exactly 32 bytes (64 hex chars).
 */
export function requireHexSecret(value: string | undefined, name: string): string {
  if (!value || !HEX_64_RE.test(value)) {
    throw new Error(`${name} must be configured as a 64-character hex string (32 random bytes)`);
  }
  return value;
}
