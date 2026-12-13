import { Hono } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { z } from 'zod';
import {
  DEFAULT_MAX_EXPIRY_DAYS,
  DEFAULT_MAX_SHARE_BYTES,
  DEFAULT_ONE_CLICK_EXPIRY_DAYS,
  EXTENSION_ABSOLUTE_SESSION_TTL_SECONDS,
  EXTENSION_REFRESH_TTL_SECONDS,
  SESSION_TTL_SECONDS,
} from '../../shared/constants';
import type { AuthMeResponse, AuthUser } from '../../shared/types';
import {
  isAllowedExtensionOrigin,
  isAllowedExtensionRedirectUri,
  isOwnerAuthorized,
  parseAllowedDomains,
  parsePositiveInt,
  requireHexSecret,
  type Env,
} from '../env';
import {
  consumeExtensionAuthCode,
  createExtensionAuthCode,
  createSession,
  deauthorizeUserState,
  deleteSession,
  deleteSessionByRefreshHash,
  deleteUserSessions,
  findAndConsumeExtensionRefreshSession,
  getUserWithStatusById,
  insertAuditLog,
  reconcileVerifiedUserEmail,
} from '../db/queries';
import {
  getCookieName,
  isHttpsOrigin,
  requireAuthMiddleware,
  resolveAuthSession,
  type AuthVariables,
} from '../middleware/auth';
import {
  boundedJsonError,
  getClientIp,
  normalizeIpForRateLimit,
  rateLimitMiddleware,
  readBoundedJson,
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
  if (!raw || raw.length > 256) return '/';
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

export function createAuthRoutes(
  workosFactory: (env: Env) => WorkOSClient = (env) => createWorkOSClient(env),
) {
  const routes = new Hono<{ Bindings: Env; Variables: AuthVariables }>();

  routes.use('/login', rateLimitMiddleware((env) => env.RL_AUTH, 'auth-login'));
  routes.use('/callback', rateLimitMiddleware((env) => env.RL_AUTH, 'auth-callback'));
  routes.use('/logout', rateLimitMiddleware((env) => env.RL_AUTH, 'auth-logout'));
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
    if (!c.env.WORKOS_CLIENT_ID) {
      return c.json({ error: 'WorkOS client is not configured' }, 500);
    }
    const extCodeChallenge = c.req.query('code_challenge') ?? '';
    const extState = c.req.query('state') ?? '';
    const extRedirectUri = c.req.query('redirect_uri') ?? '';

    if (
      extRedirectUri.length > 512 ||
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
    clearOAuthCookie();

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
      await deauthorizeUserState(c.env.DB, workosUser.id, nowSec, {
        email: normalizedEmail,
        domain,
        emailVerified: false,
      });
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
      await deauthorizeUserState(c.env.DB, workosUser.id, nowSec, {
        email: normalizedEmail,
        domain,
        emailVerified: true,
      });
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
    const { displacedUserIds } = await reconcileVerifiedUserEmail(c.env.DB, user, nowSec);
    if (displacedUserIds.length > 0) {
      await insertAuditLog(c.env.DB, {
        actorType: 'system',
        actorId: user.id,
        event: 'email_reassignment_deauthorized',
        ipHash,
        meta: { displacedCount: displacedUserIds.length },
        nowSec,
      });
    }

    if (statePayload.flow === 'extension') {
      if (
        !statePayload.extCodeChallenge ||
        !statePayload.extRedirectUri ||
        !statePayload.extState ||
        !isAllowedExtensionRedirectUri(c.env, statePayload.extRedirectUri)
      ) {
        return c.redirect('/unauthorized?reason=invalid_extension_flow', 302);
      }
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
      absoluteExpiresAt: nowSec + SESSION_TTL_SECONDS,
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
    const jsonRes = await readBoundedJson(c.req.raw, 4096);
    if (!jsonRes.ok) {
      const err = boundedJsonError(jsonRes.reason);
      return c.json({ error: err.error }, err.status);
    }
    const parsed = ExtensionTokenRequestSchema.safeParse(jsonRes.data);
    if (!parsed.success) {
      return c.json({ error: 'Invalid token request' }, 400);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const allowedDomains = parseAllowedDomains(c.env);
    const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));
    let user: AuthUser | null = null;
    let extensionOrigin: string | null = null;
    let absoluteExpiresAt = nowSec + EXTENSION_ABSOLUTE_SESSION_TTL_SECONDS;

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

      if (!isAllowedExtensionRedirectUri(c.env, record.redirectUri)) {
        return c.json({ error: 'Extension redirect origin is not authorized' }, 403);
      }
      extensionOrigin = new URL(record.redirectUri).origin.toLowerCase();

      const userStatus = await getUserWithStatusById(c.env.DB, record.userId);
      if (
        !userStatus ||
        !isOwnerAuthorized(
          c.env,
          userStatus.domain,
          userStatus.emailVerified,
          userStatus.deauthorizedAt,
        )
      ) {
        return c.json({ error: 'Account domain is not authorized' }, 403);
      }
      user = {
        id: userStatus.id,
        email: userStatus.email,
        domain: userStatus.domain,
        firstName: userStatus.firstName,
        lastName: userStatus.lastName,
      };
    } else {
      const refreshHash = await sha256Hex(parsed.data.refresh_token);
      const consumed = await findAndConsumeExtensionRefreshSession(c.env.DB, refreshHash, nowSec);
      if (!consumed) {
        return c.json({ error: 'Invalid or expired refresh token' }, 401);
      }
      if (!isAllowedExtensionOrigin(c.env, consumed.extensionOrigin)) {
        return c.json({ error: 'Extension redirect origin is not authorized' }, 403);
      }
      extensionOrigin = consumed.extensionOrigin;
      absoluteExpiresAt = consumed.absoluteExpiresAt;

      // Verify live WorkOS account status, email verification, and allowed sender domain on every refresh rotation
      let workosUser;
      try {
        workosUser = await workosFactory(c.env).getUser(consumed.userId);
      } catch (err) {
        console.error(
          'WorkOS live user check failed during extension refresh:',
          err instanceof Error ? err.message : 'unknown',
        );
        return c.json({ error: 'Unable to verify account status. Please sign in again.' }, 503);
      }

      if (!workosUser) {
        await deauthorizeUserState(c.env.DB, consumed.userId, nowSec);
        await insertAuditLog(c.env.DB, {
          actorType: 'sender',
          actorId: consumed.userId,
          event: 'extension_refresh_denied',
          ipHash,
          meta: { reason: 'user_not_found' },
          nowSec,
        });
        return c.json({ error: 'Account is no longer authorized' }, 403);
      }

      const normalizedEmail = workosUser.email.trim().toLowerCase();
      const atIdx = normalizedEmail.lastIndexOf('@');
      const domain = atIdx > 0 ? normalizedEmail.slice(atIdx + 1) : '';
      if (!workosUser.emailVerified || !domain || !allowedDomains.includes(domain)) {
        await deauthorizeUserState(c.env.DB, consumed.userId, nowSec, {
          email: normalizedEmail,
          domain,
          emailVerified: workosUser.emailVerified,
        });
        await insertAuditLog(c.env.DB, {
          actorType: 'sender',
          actorId: consumed.userId,
          event: 'extension_refresh_denied',
          ipHash,
          meta: {
            reason: !workosUser.emailVerified ? 'email_unverified' : 'domain_not_allowed',
            domain,
          },
          nowSec,
        });
        return c.json({ error: 'Account domain is not authorized' }, 403);
      }

      user = {
        id: workosUser.id,
        email: normalizedEmail,
        domain,
        firstName: workosUser.firstName,
        lastName: workosUser.lastName,
      };
      await reconcileVerifiedUserEmail(c.env.DB, user, nowSec);
    }

    const accessToken = randomBase64Url(32);
    const refreshToken = randomBase64Url(32);
    const [accessHash, refreshHash] = await Promise.all([
      sha256Hex(accessToken),
      sha256Hex(refreshToken),
    ]);
    const expiresAt = Math.min(nowSec + SESSION_TTL_SECONDS, absoluteExpiresAt);
    const refreshExpiresAt = Math.min(nowSec + EXTENSION_REFRESH_TTL_SECONDS, absoluteExpiresAt);

    await createSession(c.env.DB, {
      idHash: accessHash,
      userId: user.id,
      clientType: 'extension',
      extensionOrigin,
      refreshTokenHash: refreshHash,
      refreshExpiresAt,
      absoluteExpiresAt,
      expiresAt,
      nowSec,
      userAgent: c.req.header('User-Agent') ?? null,
    });
    await insertAuditLog(c.env.DB, {
      actorType: 'sender',
      actorId: user.id,
      event:
        parsed.data.grant_type === 'authorization_code'
          ? 'extension_token_issued'
          : 'extension_token_refreshed',
      ipHash,
      nowSec,
    });

    return c.json({
      accessToken,
      refreshToken,
      expiresIn: Math.max(0, expiresAt - nowSec),
      user,
    });
  });

  routes.post('/extension/revoke', async (c) => {
    const jsonRes = await readBoundedJson(c.req.raw, 4096);
    if (!jsonRes.ok && (jsonRes.reason === 'too_large' || jsonRes.reason === 'timeout')) {
      const err = boundedJsonError(jsonRes.reason);
      return c.json({ error: err.error }, err.status);
    }
    const body = jsonRes.ok ? (jsonRes.data as { refresh_token?: unknown } | null) : null;
    if (
      body &&
      typeof body.refresh_token === 'string' &&
      body.refresh_token.length >= 32 &&
      body.refresh_token.length <= 256
    ) {
      const refreshHash = await sha256Hex(body.refresh_token);
      await deleteSessionByRefreshHash(c.env.DB, refreshHash);
    }
    return c.json({ ok: true });
  });

  routes.post('/logout', requireAuthMiddleware, async (c) => {
    const jsonRes = await readBoundedJson(c.req.raw, 1024, { allowEmpty: true });
    if (!jsonRes.ok && (jsonRes.reason === 'too_large' || jsonRes.reason === 'timeout')) {
      const err = boundedJsonError(jsonRes.reason);
      return c.json({ error: err.error }, err.status);
    }
    const allSessions =
      jsonRes.ok &&
      Boolean(
        jsonRes.data &&
          typeof jsonRes.data === 'object' &&
          (jsonRes.data as { allSessions?: unknown }).allSessions === true,
      );

    const session = c.get('authSession');
    if (session) {
      if (allSessions) {
        await deleteUserSessions(c.env.DB, session.user.id);
      } else {
        await deleteSession(c.env.DB, session.sessionIdHash);
      }
      const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));
      await insertAuditLog(c.env.DB, {
        actorType: 'sender',
        actorId: session.user.id,
        event: allSessions ? 'logout_all_sessions' : 'logout',
        ipHash,
      });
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
