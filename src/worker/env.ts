export interface RateLimitBinding {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface SendEmailMessage {
  from: {
    email: string;
    name?: string;
  };
  to: Array<{
    email: string;
    name?: string;
  }>;
  subject: string;
  content: Array<{
    type: 'text/plain' | 'text/html';
    value: string;
  }>;
}

export interface SendEmailBinding {
  send(message: SendEmailMessage): Promise<void>;
}

export interface Env {
  // Cloudflare resource bindings
  DB: D1Database;
  FILES_BUCKET: R2Bucket;
  ASSETS?: Fetcher;
  SEND_EMAIL?: SendEmailBinding;
  RL_AUTH?: RateLimitBinding;
  RL_OTP?: RateLimitBinding;
  RL_GRANT?: RateLimitBinding;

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

export function parseAllowedDomains(env: Pick<Env, 'ALLOWED_SENDER_DOMAINS'>): string[] {
  return (env.ALLOWED_SENDER_DOMAINS || '3fconstruction.net,monroeresidential.com')
    .split(',')
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);
}

export function parsePositiveInt(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}
