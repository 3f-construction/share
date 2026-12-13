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

export function isHttpsOrigin(appUrl: string): boolean {
  try {
    return new URL(appUrl).protocol === 'https:';
  } catch {
    return true;
  }
}

export function getAppHostname(appUrl: string | undefined): string | null {
  if (!appUrl) return null;
  try {
    return new URL(appUrl).hostname.toLowerCase();
  } catch {
    return null;
  }
}

export function parseAllowedExtensionOrigins(
  env: Pick<Env, 'ALLOWED_EXTENSION_REDIRECT_ORIGINS'>,
): string[] {
  const rawAllowed = env.ALLOWED_EXTENSION_REDIRECT_ORIGINS?.trim();
  if (!rawAllowed) return [];
  return rawAllowed
    .split(',')
    .map((o) => o.trim().toLowerCase())
    .filter(Boolean);
}

export function isAllowedExtensionOrigin(
  env: Pick<Env, 'ALLOWED_EXTENSION_REDIRECT_ORIGINS'>,
  origin: string | null | undefined,
): boolean {
  if (!origin) return false;
  const allowed = parseAllowedExtensionOrigins(env);
  if (allowed.length === 0) return false;
  return allowed.includes(origin.trim().toLowerCase());
}

export function isAllowedExtensionRedirectUri(
  env: Pick<Env, 'ALLOWED_EXTENSION_REDIRECT_ORIGINS'>,
  redirectUri: string,
): boolean {
  const allowedOrigins = parseAllowedExtensionOrigins(env);
  if (allowedOrigins.length === 0) return false;
  try {
    const parsed = new URL(redirectUri);
    if (parsed.protocol !== 'https:') return false;
    return allowedOrigins.includes(parsed.origin.toLowerCase());
  } catch {
    return false;
  }
}

export function isOwnerAuthorized(
  env: Pick<Env, 'ALLOWED_SENDER_DOMAINS'>,
  domain: string | null | undefined,
  emailVerified: number | boolean | null | undefined,
  deauthorizedAt: number | null | undefined,
): boolean {
  if (!domain) return false;
  const verified = emailVerified === true || emailVerified === 1;
  if (!verified || deauthorizedAt !== null && deauthorizedAt !== undefined) {
    return false;
  }
  return parseAllowedDomains(env).includes(domain.trim().toLowerCase());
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
