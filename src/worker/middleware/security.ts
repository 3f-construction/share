import type { MiddlewareHandler } from 'hono';
import type { Env, RateLimitBinding } from '../env';

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self' https://challenges.cloudflare.com",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'self' https://challenges.cloudflare.com",
  "frame-src https://challenges.cloudflare.com",
  "worker-src 'self' blob:",
  "frame-ancestors 'none'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join('; ');

export const securityHeadersMiddleware: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  await next();

  c.header('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  c.header('Referrer-Policy', 'no-referrer');
  c.header('Content-Security-Policy', CSP_HEADER);
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('X-Frame-Options', 'DENY');
  c.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  c.header('X-Robots-Tag', 'noindex, nofollow, noarchive');

  if (c.req.path.startsWith('/api/')) {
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

export function rateLimitMiddleware(
  bindingGetter: (env: Env) => RateLimitBinding | undefined,
  keyPrefix: string,
): MiddlewareHandler<{ Bindings: Env }> {
  return async (c, next) => {
    const limiter = bindingGetter(c.env);
    if (limiter) {
      const ip = getClientIp(c.req.raw);
      const { success } = await limiter.limit({ key: `${keyPrefix}:${ip}` });
      if (!success) {
        return c.json(
          { error: 'Too many requests. Please wait a moment and try again.' },
          429,
        );
      }
    }
    await next();
  };
}
