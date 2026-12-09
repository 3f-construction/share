import type { MiddlewareHandler } from 'hono';
import type { Env } from '../env';

export const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self' https://challenges.cloudflare.com",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'self' https://challenges.cloudflare.com",
  "frame-src 'self' https://challenges.cloudflare.com",
  "worker-src 'self' blob:",
  "frame-ancestors 'none'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join('; ');

export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': CSP_HEADER,
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
};

export const securityHeadersMiddleware: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  await next();

  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    c.header(name, value);
  }

  if (c.req.path.startsWith('/api/')) {
    c.header('X-Robots-Tag', 'noindex, nofollow, noarchive');
    c.header('Cache-Control', 'no-store, no-cache, must-revalidate');
    c.header('Pragma', 'no-cache');
  }
};

export function getClientIp(request: Request): string {
  return (
    request.headers.get('CF-Connecting-IP') ||
    request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ||
    'unknown'
  );
}

/**
 * Normalizes IPv6 addresses to their /64 network prefix so a single /64 holder
 * cannot bypass per-IP rate limits by rotating interface identifiers.
 */
export function normalizeIpForRateLimit(ip: string): string {
  const trimmed = ip.trim().toLowerCase();
  if (!trimmed.includes(':')) {
    return trimmed;
  }
  const withoutZone = trimmed.split('%')[0] ?? trimmed;
  // Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:203.0.113.10)
  const v4Mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(withoutZone);
  if (v4Mapped?.[1]) {
    return v4Mapped[1];
  }
  if (withoutZone === '::1') {
    return '::1';
  }
  const [leftRaw, rightRaw] = withoutZone.split('::');
  const left = leftRaw ? leftRaw.split(':').filter(Boolean) : [];
  const right = rightRaw !== undefined ? rightRaw.split(':').filter(Boolean) : [];
  if (rightRaw !== undefined) {
    const missing = Math.max(0, 8 - left.length - right.length);
    const full = [...left, ...Array<string>(missing).fill('0'), ...right];
    if (full.length === 8) {
      return `${full.slice(0, 4).map((g) => g.padStart(4, '0')).join(':')}::/64`;
    }
  } else if (left.length === 8) {
    return `${left.slice(0, 4).map((g) => g.padStart(4, '0')).join(':')}::/64`;
  }
  return trimmed;
}

export type BoundedJsonResult =
  | { ok: true; data: unknown }
  | { ok: false; reason: 'too_large' | 'invalid_json' };

/**
 * Reads and parses a JSON request body while strictly enforcing a byte ceiling
 * even when Content-Length is omitted (chunked/HTTP2 streaming bodies).
 */
export async function readBoundedJson(
  request: Request,
  maxBytes: number,
  options?: { allowEmpty?: boolean },
): Promise<BoundedJsonResult> {
  const contentLengthHeader = request.headers.get('Content-Length');
  if (contentLengthHeader) {
    const parsedLen = Number.parseInt(contentLengthHeader.trim(), 10);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { ok: false, reason: 'too_large' };
    }
  }

  const body = request.body;
  if (!body) {
    return options?.allowEmpty ? { ok: true, data: {} } : { ok: false, reason: 'invalid_json' };
  }

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return { ok: false, reason: 'too_large' };
        }
        chunks.push(value);
      }
    }
  } catch {
    return { ok: false, reason: 'invalid_json' };
  } finally {
    reader.releaseLock();
  }

  if (totalBytes === 0 && options?.allowEmpty) {
    return { ok: true, data: {} };
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const text = new TextDecoder().decode(combined);
    if (options?.allowEmpty && text.trim().length === 0) {
      return { ok: true, data: {} };
    }
    return { ok: true, data: JSON.parse(text) };
  } catch {
    return { ok: false, reason: 'invalid_json' };
  }
}

export function rateLimitMiddleware(
  bindingGetter: (env: Env) => RateLimit | undefined,
  keyPrefix: string,
  retryAfterSeconds = 60,
): MiddlewareHandler<{ Bindings: Env }> {
  return async (c, next) => {
    const limiter = bindingGetter(c.env);
    if (limiter) {
      const ipKey = normalizeIpForRateLimit(getClientIp(c.req.raw));
      const { success } = await limiter.limit({ key: `${keyPrefix}:${ipKey}` });
      if (!success) {
        c.header('Retry-After', String(retryAfterSeconds));
        return c.json(
          { error: 'Too many requests. Please wait a moment and try again.' },
          429,
        );
      }
    }
    await next();
  };
}
