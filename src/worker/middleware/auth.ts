import type { Context, MiddlewareHandler } from 'hono';
import { getCookie } from 'hono/cookie';
import type { AuthUser } from '../../shared/types';
import { checkSessionAccess } from '../../shared/security-policy';
import {
  isAllowedExtensionOrigin,
  isHttpsOrigin,
  parseAllowedDomains,
  type Env,
} from '../env';
import { getSessionWithUser, touchSession, type SessionRecord } from '../db/queries';
import { sha256Hex } from '../services/crypto';

export { isHttpsOrigin };

export interface AuthVariables {
  authUser: AuthUser | null;
  authSession: SessionRecord | null;
  authSource: 'cookie' | 'bearer' | null;
}

export function getCookieName(env: Pick<Env, 'APP_URL'>, baseName: string): string {
  return isHttpsOrigin(env.APP_URL) ? `__Host-${baseName}` : `dev_${baseName}`;
}

export function extractBearerToken(request: Request): string | null {
  const auth = request.headers.get('Authorization');
  if (!auth) return null;
  const match = /^Bearer\s+([A-Za-z0-9_-]{32,256})$/.exec(auth.trim());
  return match?.[1] ?? null;
}

export async function resolveAuthSession(
  c: Context<{ Bindings: Env; Variables: AuthVariables }>,
): Promise<{ session: SessionRecord | null; source: 'cookie' | 'bearer' | null }> {
  const nowSec = Math.floor(Date.now() / 1000);
  const bearer = extractBearerToken(c.req.raw);
  const cookieToken = getCookie(c, getCookieName(c.env, 'session'));

  const rawToken = bearer ?? cookieToken;
  const source: 'cookie' | 'bearer' | null = bearer ? 'bearer' : cookieToken ? 'cookie' : null;
  if (!rawToken || !source) {
    return { session: null, source: null };
  }

  const idHash = await sha256Hex(rawToken);
  const session = await getSessionWithUser(c.env.DB, idHash, nowSec);
  if (!session) {
    return { session: null, source: null };
  }

  // Enforce Bend-proven session policy: transport/client binding, live verification, domain allowlist, expiry
  const allowedDomains = parseAllowedDomains(c.env);
  const domainAllowed = allowedDomains.includes(session.user.domain.toLowerCase());
  const emailVerified = session.userEmailVerified && session.userDeauthorizedAt === null;
  const sessionExpired = session.expiresAt <= nowSec;
  if (
    !checkSessionAccess({
      transport: source,
      clientType: session.clientType,
      emailVerified,
      domainAllowed,
      sessionExpired,
      isMutating: false,
      csrfOriginValid: true,
    })
  ) {
    return { session: null, source: null };
  }

  // Extension sessions must also remain bound to a currently allowlisted extension origin
  if (
    session.clientType === 'extension' &&
    !isAllowedExtensionOrigin(c.env, session.extensionOrigin)
  ) {
    return { session: null, source: null };
  }

  return { session, source };
}

/**
 * Re-verifies after reading/parsing a mutating request body that the authenticated
 * session has not expired, been revoked, or lost domain/extension authorization
 * while the request body was streaming.
 */
export async function assertSessionStillActive(
  c: Context<{ Bindings: Env; Variables: AuthVariables }>,
): Promise<boolean> {
  const existing = c.get('authSession');
  const source = c.get('authSource');
  if (!existing || !source) return false;

  const nowSec = Math.floor(Date.now() / 1000);
  const fresh = await getSessionWithUser(c.env.DB, existing.sessionIdHash, nowSec);
  if (!fresh) return false;

  const allowedDomains = parseAllowedDomains(c.env);
  const domainAllowed = allowedDomains.includes(fresh.user.domain.toLowerCase());
  const emailVerified = fresh.userEmailVerified && fresh.userDeauthorizedAt === null;
  const sessionExpired = fresh.expiresAt <= nowSec;
  if (
    !checkSessionAccess({
      transport: source,
      clientType: fresh.clientType,
      emailVerified,
      domainAllowed,
      sessionExpired,
      isMutating: false,
      csrfOriginValid: true,
    })
  ) {
    return false;
  }
  if (
    fresh.clientType === 'extension' &&
    !isAllowedExtensionOrigin(c.env, fresh.extensionOrigin)
  ) {
    return false;
  }

  c.set('authUser', fresh.user);
  c.set('authSession', fresh);
  return true;
}

/**
 * Verifies same-origin CSRF protection on cookie-authenticated state-changing requests.
 */
export function verifyCsrfOrigin(request: Request, appUrl: string): boolean {
  const method = request.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return true;
  }
  let expectedOrigin: string;
  try {
    expectedOrigin = new URL(appUrl).origin;
  } catch {
    return false;
  }
  const origin = request.headers.get('Origin');
  if (origin) {
    return origin === expectedOrigin;
  }
  const secFetchSite = request.headers.get('Sec-Fetch-Site');
  if (secFetchSite) {
    return secFetchSite === 'same-origin';
  }
  return false;
}

export const requireAuthMiddleware: MiddlewareHandler<{
  Bindings: Env;
  Variables: AuthVariables;
}> = async (c, next) => {
  const { session, source } = await resolveAuthSession(c);
  if (!session || !source) {
    return c.json({ error: 'Authentication required' }, 401);
  }
  const method = c.req.raw.method.toUpperCase();
  const isMutating = method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS';
  const csrfOriginValid = verifyCsrfOrigin(c.req.raw, c.env.APP_URL);
  const nowSec = Math.floor(Date.now() / 1000);
  const allowedDomains = parseAllowedDomains(c.env);
  const domainAllowed = allowedDomains.includes(session.user.domain.toLowerCase());
  const emailVerified = session.userEmailVerified && session.userDeauthorizedAt === null;
  const sessionExpired = session.expiresAt <= nowSec;
  if (
    !checkSessionAccess({
      transport: source,
      clientType: session.clientType,
      emailVerified,
      domainAllowed,
      sessionExpired,
      isMutating,
      csrfOriginValid,
    })
  ) {
    return c.json({ error: 'Invalid request origin' }, 403);
  }

  c.set('authUser', session.user);
  c.set('authSession', session);
  c.set('authSource', source);

  // Best-effort touch without blocking response latency
  try {
    c.executionCtx.waitUntil(touchSession(c.env.DB, session.sessionIdHash, nowSec));
  } catch {
    await touchSession(c.env.DB, session.sessionIdHash, nowSec);
  }

  await next();
};
