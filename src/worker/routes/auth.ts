import { Hono } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { z } from 'zod';
import {
  DEFAULT_MAX_EXPIRY_DAYS,
  DEFAULT_MAX_SHARE_BYTES,
  DEFAULT_ONE_CLICK_EXPIRY_DAYS,
  EXTENSION_REFRESH_TTL_SECONDS,
  SESSION_TTL_SECONDS,
} from '../../shared/constants';
import type { AuthMeResponse, AuthUser } from '../../shared/types';
import {
  parseAllowedDomains,
  parsePositiveInt,
  requireHexSecret,
  type Env,
} from '../env';
import {
  consumeExtensionAuthCode,
  createExtensionAuthCode,
  createSession,
  deleteSession,
  findAndConsumeExtensionRefreshSession,
  getUserById,
  insertAuditLog,
  upsertUser,
} from '../db/queries';
import {
  getCookieName,
  isHttpsOrigin,
  requireAuthMiddleware,
  resolveAuthSession,
  type AuthVariables,
} from '../middleware/auth';
import {
  getClientIp,
  normalizeIpForRateLimit,
  rateLimitMiddleware,
} from '../middleware/security';
import {
  computeIpHash,
  openCookiePayload,
  pkceChallengeS256,
  randomBase64Url,
  sealCookiePayload,
  sha256Hex,
  timingSafeEqualStrings,
} from '../services/crypto';
import { createWorkOSClient, type WorkOSClient } from '../services/workos';

const OAUTH_COOKIE_PURPOSE = 'oauth-state-v1';
const OAUTH_STATE_TTL_SECONDS = 10 * 60;
const EXTENSION_CODE_TTL_SECONDS = 2 * 60;

interface OAuthStatePayload {
  state: string;
  codeVerifier: string;
  flow: 'web' | 'extension';
  returnTo?: string;
  extCodeChallenge?: string;
  extState?: string;
  extRedirectUri?: string;
  exp: number;
}

const ExtensionTokenRequestSchema = z.discriminatedUnion('grant_type', [
  z.object({
    grant_type: z.literal('authorization_code'),
    code: z.string().min(32).max(256),
    code_verifier: z.string().min(43).max(128).regex(/^[A-Za-z0-9._~-]+$/),
    redirect_uri: z.string().url().max(512),
  }),
  z.object({
    grant_type: z.literal('refresh_token'),
    refresh_token: z.string().min(32).max(256),
  }),
]);

export function sanitizeReturnTo(raw: string | undefined): string {
  if (!raw) return '/';
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.includes('\\')) {
    return '/';
  }
  // Reject control characters or embedded scheme tricks
  if (/[\r\n\t\0]/.test(raw)) {
    return '/';
  }
  return raw;
}

function getWorkOSRedirectUri(env: Pick<Env, 'APP_URL' | 'WORKOS_REDIRECT_URI'>): string {
  if (env.WORKOS_REDIRECT_URI) {
    return env.WORKOS_REDIRECT_URI;
  }
  return `${env.APP_URL.replace(/\/+$/, '')}/api/auth/callback`;
}

function isAllowedExtensionRedirectUri(
  env: Pick<Env, 'ALLOWED_EXTENSION_REDIRECT_ORIGINS'>,
  redirectUri: string,
): boolean {
  const rawAllowed = env.ALLOWED_EXTENSION_REDIRECT_ORIGINS?.trim();
  if (!rawAllowed) return false;
  const allowedOrigins = rawAllowed
    .split(',')
    .map((o) => o.trim().toLowerCase())
    .filter(Boolean);
  try {
    const parsed = new URL(redirectUri);
    if (parsed.protocol !== 'https:') return false;
    return allowedOrigins.includes(parsed.origin.toLowerCase());
  } catch {
    return false;
  }
}

export function createAuthRoutes(
  workosFactory: (env: Env) => WorkOSClient = (env) => createWorkOSClient(env),
) {
  const routes = new Hono<{ Bindings: Env; Variables: AuthVariables }>();

  routes.use('/login', rateLimitMiddleware((env) => env.RL_AUTH, 'auth-login'));
  routes.use('/callback', rateLimitMiddleware((env) => env.RL_AUTH, 'auth-callback'));
  routes.use('/extension/*', rateLimitMiddleware((env) => env.RL_AUTH, 'auth-ext'));

  routes.get('/me', async (c) => {
    const { session } = await resolveAuthSession(c);
    const response: AuthMeResponse = {
      authenticated: Boolean(session),
      user: session?.user ?? null,
      config: {
        appName: c.env.APP_NAME || '3F Secure Share',
        appUrl: c.env.APP_URL,
        allowedDomains: parseAllowedDomains(c.env),
        maxShareBytes: parsePositiveInt(c.env.MAX_SHARE_BYTES, DEFAULT_MAX_SHARE_BYTES),
        maxExpiryDays: parsePositiveInt(c.env.MAX_EXPIRY_DAYS, DEFAULT_MAX_EXPIRY_DAYS),
        defaultOneClickExpiryDays: parsePositiveInt(
          c.env.DEFAULT_ONE_CLICK_EXPIRY_DAYS,
          DEFAULT_ONE_CLICK_EXPIRY_DAYS,
        ),
        turnstileSiteKey: c.env.TURNSTILE_SITE_KEY || null,
      },
    };
    return c.json(response);
  });

  routes.get('/login', async (c) => {
    const sessionSecret = requireHexSecret(c.env.SESSION_SECRET, 'SESSION_SECRET');
    if (!c.env.WORKOS_CLIENT_ID) {
      return c.json({ error: 'WorkOS client is not configured' }, 500);
    }

    const state = randomBase64Url(32);
    const codeVerifier = randomBase64Url(48);
    const codeChallenge = await pkceChallengeS256(codeVerifier);
    const returnTo = sanitizeReturnTo(c.req.query('returnTo'));
    const nowSec = Math.floor(Date.now() / 1000);

    const payload: OAuthStatePayload = {
      state,
      codeVerifier,
      flow: 'web',
      returnTo,
      exp: nowSec + OAUTH_STATE_TTL_SECONDS,
    };

    const sealed = await sealCookiePayload(sessionSecret, OAUTH_COOKIE_PURPOSE, payload);
    setCookie(c, getCookieName(c.env, 'oauth_state'), sealed, {
      httpOnly: true,
      secure: isHttpsOrigin(c.env.APP_URL),
      sameSite: 'Lax',
      path: '/',
      maxAge: OAUTH_STATE_TTL_SECONDS,
    });

    const workos = workosFactory(c.env);
    const authorizationUrl = workos.getAuthorizationUrl({
      clientId: c.env.WORKOS_CLIENT_ID,
      redirectUri: getWorkOSRedirectUri(c.env),
      state,
      codeChallenge,
    });

    return c.redirect(authorizationUrl, 302);
  });

  routes.get('/extension/login', async (c) => {
    const sessionSecret = requireHexSecret(c.env.SESSION_SECRET, 'SESSION_SECRET');
    const extCodeChallenge = c.req.query('code_challenge') ?? '';
    const extState = c.req.query('state') ?? '';
    const extRedirectUri = c.req.query('redirect_uri') ?? '';

    if (
      !/^[A-Za-z0-9_-]{43,128}$/.test(extCodeChallenge) ||
      !/^[A-Za-z0-9._~-]{16,128}$/.test(extState) ||
      !isAllowedExtensionRedirectUri(c.env, extRedirectUri)
    ) {
      return c.json({ error: 'Invalid extension OAuth request parameters' }, 400);
    }

    const state = randomBase64Url(32);
    const codeVerifier = randomBase64Url(48);
    const codeChallenge = await pkceChallengeS256(codeVerifier);
    const nowSec = Math.floor(Date.now() / 1000);

    const payload: OAuthStatePayload = {
      state,
      codeVerifier,
      flow: 'extension',
      extCodeChallenge,
      extState,
      extRedirectUri,
      exp: nowSec + OAUTH_STATE_TTL_SECONDS,
    };

    const sealed = await sealCookiePayload(sessionSecret, OAUTH_COOKIE_PURPOSE, payload);
    setCookie(c, getCookieName(c.env, 'oauth_state'), sealed, {
      httpOnly: true,
      secure: isHttpsOrigin(c.env.APP_URL),
      sameSite: 'Lax',
      path: '/',
      maxAge: OAUTH_STATE_TTL_SECONDS,
    });

    const workos = workosFactory(c.env);
    const authorizationUrl = workos.getAuthorizationUrl({
      clientId: c.env.WORKOS_CLIENT_ID,
      redirectUri: getWorkOSRedirectUri(c.env),
      state,
      codeChallenge,
    });

    return c.redirect(authorizationUrl, 302);
  });

  routes.get('/callback', async (c) => {
    const oauthCookieName = getCookieName(c.env, 'oauth_state');
    const clearOAuthCookie = () =>
      deleteCookie(c, oauthCookieName, {
        path: '/',
        secure: isHttpsOrigin(c.env.APP_URL),
        httpOnly: true,
        sameSite: 'Lax',
      });

    const rawStateCookie = getCookie(c, oauthCookieName);
    clearOAuthCookie();

    const code = c.req.query('code');
    const returnedState = c.req.query('state');
    const oauthError = c.req.query('error');

    if (oauthError) {
      return c.redirect('/unauthorized?reason=oauth_cancelled', 302);
    }
    if (!rawStateCookie || !code || !returnedState) {
      return c.redirect('/unauthorized?reason=invalid_state', 302);
    }

    const sessionSecret = requireHexSecret(c.env.SESSION_SECRET, 'SESSION_SECRET');
    const statePayload = await openCookiePayload<OAuthStatePayload>(
      sessionSecret,
      OAUTH_COOKIE_PURPOSE,
      rawStateCookie,
    );

    const nowSec = Math.floor(Date.now() / 1000);
    if (
      !statePayload ||
      statePayload.exp <= nowSec ||
      !(await timingSafeEqualStrings(statePayload.state, returnedState))
    ) {
      return c.redirect('/unauthorized?reason=invalid_state', 302);
    }

    let workosUser;
    try {
      const workos = workosFactory(c.env);
      const result = await workos.authenticateWithCode({
        clientId: c.env.WORKOS_CLIENT_ID,
        code,
        codeVerifier: statePayload.codeVerifier,
      });
      workosUser = result.user;
    } catch (err) {
      console.error('WorkOS code exchange failed:', err instanceof Error ? err.message : 'unknown');
      return c.redirect('/unauthorized?reason=auth_failed', 302);
    }

    const normalizedEmail = workosUser.email.trim().toLowerCase();
    const atIdx = normalizedEmail.lastIndexOf('@');
    const domain = atIdx > 0 ? normalizedEmail.slice(atIdx + 1) : '';
    const allowedDomains = parseAllowedDomains(c.env);
    const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));

    if (!workosUser.emailVerified) {
      await insertAuditLog(c.env.DB, {
        actorType: 'sender',
        actorId: workosUser.id,
        event: 'login_denied',
        ipHash,
        meta: { reason: 'email_unverified', domain },
        nowSec,
      });
      return c.redirect('/unauthorized?reason=email_unverified', 302);
    }

    if (!domain || !allowedDomains.includes(domain)) {
      await insertAuditLog(c.env.DB, {
        actorType: 'sender',
        actorId: workosUser.id,
        event: 'login_denied',
        ipHash,
        meta: { reason: 'domain_not_allowed', domain },
        nowSec,
      });
      return c.redirect('/unauthorized?reason=domain_not_allowed', 302);
    }

    const user: AuthUser = {
      id: workosUser.id,
      email: normalizedEmail,
      domain,
      firstName: workosUser.firstName,
      lastName: workosUser.lastName,
    };
    await upsertUser(c.env.DB, user, nowSec);

    if (
      statePayload.flow === 'extension' &&
      statePayload.extCodeChallenge &&
      statePayload.extRedirectUri &&
      statePayload.extState &&
      isAllowedExtensionRedirectUri(c.env, statePayload.extRedirectUri)
    ) {
      const rawExtCode = randomBase64Url(32);
      const codeHash = await sha256Hex(rawExtCode);
      await createExtensionAuthCode(c.env.DB, {
        codeHash,
        userId: user.id,
        codeChallenge: statePayload.extCodeChallenge,
        redirectUri: statePayload.extRedirectUri,
        expiresAt: nowSec + EXTENSION_CODE_TTL_SECONDS,
        nowSec,
      });
      await insertAuditLog(c.env.DB, {
        actorType: 'sender',
        actorId: user.id,
        event: 'login_extension_code_issued',
        ipHash,
        nowSec,
      });

      const target = new URL(statePayload.extRedirectUri);
      target.searchParams.set('code', rawExtCode);
      target.searchParams.set('state', statePayload.extState);
      return c.redirect(target.toString(), 302);
    }

    // Standard web BFF session
    const rawSessionToken = randomBase64Url(32);
    const sessionIdHash = await sha256Hex(rawSessionToken);
    await createSession(c.env.DB, {
      idHash: sessionIdHash,
      userId: user.id,
      clientType: 'web',
      expiresAt: nowSec + SESSION_TTL_SECONDS,
      nowSec,
      userAgent: c.req.header('User-Agent') ?? null,
    });
    await insertAuditLog(c.env.DB, {
      actorType: 'sender',
      actorId: user.id,
      event: 'login_success',
      ipHash,
      nowSec,
    });

    setCookie(c, getCookieName(c.env, 'session'), rawSessionToken, {
      httpOnly: true,
      secure: isHttpsOrigin(c.env.APP_URL),
      sameSite: 'Lax',
      path: '/',
      maxAge: SESSION_TTL_SECONDS,
    });

    return c.redirect(sanitizeReturnTo(statePayload.returnTo), 302);
  });

  routes.post('/extension/token', async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = ExtensionTokenRequestSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid token request' }, 400);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const allowedDomains = parseAllowedDomains(c.env);
    let user: AuthUser | null = null;

    if (parsed.data.grant_type === 'authorization_code') {
      const codeHash = await sha256Hex(parsed.data.code);
      const record = await consumeExtensionAuthCode(c.env.DB, codeHash, nowSec);
      if (!record) {
        return c.json({ error: 'Invalid or expired authorization code' }, 400);
      }

      const expectedChallenge = await pkceChallengeS256(parsed.data.code_verifier);
      if (
        !(await timingSafeEqualStrings(expectedChallenge, record.codeChallenge)) ||
        record.redirectUri !== parsed.data.redirect_uri
      ) {
        return c.json({ error: 'PKCE or redirect_uri verification failed' }, 400);
      }
      user = await getUserById(c.env.DB, record.userId);
    } else {
      const refreshHash = await sha256Hex(parsed.data.refresh_token);
      const consumed = await findAndConsumeExtensionRefreshSession(c.env.DB, refreshHash, nowSec);
      if (!consumed) {
        return c.json({ error: 'Invalid or expired refresh token' }, 401);
      }
      user = await getUserById(c.env.DB, consumed.userId);
    }

    if (!user || !allowedDomains.includes(user.domain.toLowerCase())) {
      return c.json({ error: 'Account domain is not authorized' }, 403);
    }

    const accessToken = randomBase64Url(32);
    const refreshToken = randomBase64Url(32);
    const [accessHash, refreshHash] = await Promise.all([
      sha256Hex(accessToken),
      sha256Hex(refreshToken),
    ]);

    await createSession(c.env.DB, {
      idHash: accessHash,
      userId: user.id,
      clientType: 'extension',
      refreshTokenHash: refreshHash,
      refreshExpiresAt: nowSec + EXTENSION_REFRESH_TTL_SECONDS,
      expiresAt: nowSec + SESSION_TTL_SECONDS,
      nowSec,
      userAgent: c.req.header('User-Agent') ?? null,
    });

    return c.json({
      accessToken,
      refreshToken,
      expiresIn: SESSION_TTL_SECONDS,
      user,
    });
  });

  routes.post('/logout', requireAuthMiddleware, async (c) => {
    const session = c.get('authSession');
    if (session) {
      await deleteSession(c.env.DB, session.sessionIdHash);
    }
    if (c.get('authSource') === 'cookie') {
      deleteCookie(c, getCookieName(c.env, 'session'), {
        path: '/',
        secure: isHttpsOrigin(c.env.APP_URL),
        httpOnly: true,
        sameSite: 'Lax',
      });
    }
    return c.json({ ok: true });
  });

  return routes;
}
