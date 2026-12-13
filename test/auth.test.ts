import { describe, expect, it } from 'vitest';
import { createApp } from '../src/worker/index';
import { verifyTurnstileToken } from '../src/worker/services/turnstile';
import type { Env } from '../src/worker/env';
import { sanitizeReturnTo } from '../src/worker/routes/auth';
import {
  deriveR2SsecKey,
  maskRecipientHint,
  pkceChallengeS256,
  randomNumericOtp,
  timingSafeEqualStrings,
} from '../src/worker/services/crypto';
import type { WorkOSAuthUser, WorkOSClient } from '../src/worker/services/workos';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createTestD1 } from './helpers/mock-d1';

function makeEnv(db: D1Database, overrides: Partial<Env> = {}): Env {
  return {
    DB: db,
    FILES_BUCKET: {
      head: async () => null,
    } as unknown as R2Bucket,
    APP_URL: 'https://share.3fconstruction.net',
    APP_NAME: '3F Secure Share',
    ALLOWED_SENDER_DOMAINS: '3fconstruction.net,monroeresidential.com',
    EMAIL_FROM_ADDRESS: 'noreply@share.3fconstruction.net',
    EMAIL_FROM_NAME: '3F Secure Share',
    MAX_SHARE_BYTES: '1073741824',
    MAX_USER_ACTIVE_BYTES: '10737418240',
    MAX_USER_ACTIVE_SHARES: '50',
    MAX_EXPIRY_DAYS: '30',
    DEFAULT_ONE_CLICK_EXPIRY_DAYS: '7',
    ALLOWED_EXTENSION_REDIRECT_ORIGINS: 'https://abcdef123456.chromiumapp.org',
    WORKOS_API_KEY: 'sk_test_123',
    WORKOS_CLIENT_ID: 'client_test_123',
    SESSION_SECRET: 'a'.repeat(64),
    EMAIL_HMAC_SECRET: 'b'.repeat(64),
    R2_SSEC_MASTER_KEY: 'c'.repeat(64),
    ...overrides,
  };
}

function makeMockWorkOS(
  user: WorkOSAuthUser,
  getUserImpl?: (userId: string) => Promise<WorkOSAuthUser | null>,
): {
  client: WorkOSClient;
  lastAuthParams: { state?: string; codeChallenge?: string; codeVerifier?: string };
} {
  const lastAuthParams: { state?: string; codeChallenge?: string; codeVerifier?: string } = {};
  const client: WorkOSClient = {
    getAuthorizationUrl({ state, codeChallenge, redirectUri, clientId }) {
      lastAuthParams.state = state;
      lastAuthParams.codeChallenge = codeChallenge;
      const u = new URL('https://api.workos.com/user_management/authorize');
      u.searchParams.set('client_id', clientId);
      u.searchParams.set('redirect_uri', redirectUri);
      u.searchParams.set('state', state);
      u.searchParams.set('code_challenge', codeChallenge);
      return u.toString();
    },
    async authenticateWithCode({ codeVerifier }) {
      lastAuthParams.codeVerifier = codeVerifier;
      return { user };
    },
    async getUser(userId) {
      if (getUserImpl) return getUserImpl(userId);
      return userId === user.id ? user : null;
    },
  };
  return { client, lastAuthParams };
}

function extractCookiePair(setCookieHeader: string | null, name: string): string {
  if (!setCookieHeader) throw new Error('Missing Set-Cookie header');
  const match = new RegExp(`(?:^|,\\s*)${name}=([^;]+)`).exec(setCookieHeader);
  if (!match?.[1]) throw new Error(`Cookie ${name} not found in ${setCookieHeader}`);
  return `${name}=${match[1]}`;
}

describe('WorkOS BFF authentication, domain allowlist & sessions', () => {
  it('completes full WorkOS PKCE login for @3fconstruction.net and @monroeresidential.com', async () => {
    for (const email of ['alice@3fconstruction.net', 'bob@MonroeResidential.com']) {
      const db = createTestD1();
      const env = makeEnv(db);
      const { client, lastAuthParams } = makeMockWorkOS({
        id: `user_${email}`,
        email,
        emailVerified: true,
        firstName: 'Test',
        lastName: 'User',
      });
      const app = createApp({ workosFactory: () => client });

      // 1. Login initiates PKCE + encrypted __Host-oauth_state cookie
      const loginRes = await app.request(
        'https://share.3fconstruction.net/api/auth/login?returnTo=/dashboard',
        {},
        env,
      );
      expect(loginRes.status).toBe(302);
      const authUrl = new URL(loginRes.headers.get('Location')!);
      expect(authUrl.origin).toBe('https://api.workos.com');
      const stateCookie = extractCookiePair(loginRes.headers.get('Set-Cookie'), '__Host-oauth_state');

      // 2. Callback validates state, exchanges PKCE verifier, sets __Host-session
      const cbRes = await app.request(
        `https://share.3fconstruction.net/api/auth/callback?code=wos_code_1&state=${lastAuthParams.state}`,
        { headers: { Cookie: stateCookie } },
        env,
      );
      expect(cbRes.status).toBe(302);
      expect(cbRes.headers.get('Location')).toBe('/dashboard');
      expect(lastAuthParams.codeVerifier).toBeTruthy();
      expect(await pkceChallengeS256(lastAuthParams.codeVerifier!)).toBe(lastAuthParams.codeChallenge);

      const sessionCookie = extractCookiePair(cbRes.headers.get('Set-Cookie'), '__Host-session');

      // 3. /api/auth/me returns authenticated user
      const meRes = await app.request(
        'https://share.3fconstruction.net/api/auth/me',
        { headers: { Cookie: sessionCookie } },
        env,
      );
      expect(meRes.status).toBe(200);
      const meBody = (await meRes.json()) as { authenticated: boolean; user: { email: string } };
      expect(meBody.authenticated).toBe(true);
      expect(meBody.user.email).toBe(email.toLowerCase());

      // 4. Web cookie cannot be replayed as Bearer token
      const rawSessionVal = sessionCookie.split('=')[1]!;
      const replayRes = await app.request(
        'https://share.3fconstruction.net/api/auth/me',
        { headers: { Authorization: `Bearer ${rawSessionVal}` } },
        env,
      );
      const replayBody = (await replayRes.json()) as { authenticated: boolean };
      expect(replayBody.authenticated).toBe(false);

      // 5. Logout rejects missing Origin (CSRF protection) and succeeds with matching Origin
      const csrfFail = await app.request(
        'https://share.3fconstruction.net/api/auth/logout',
        { method: 'POST', headers: { Cookie: sessionCookie } },
        env,
      );
      expect(csrfFail.status).toBe(403);

      const logoutOk = await app.request(
        'https://share.3fconstruction.net/api/auth/logout',
        {
          method: 'POST',
          headers: {
            Cookie: sessionCookie,
            Origin: 'https://share.3fconstruction.net',
          },
        },
        env,
      );
      expect(logoutOk.status).toBe(200);

      // 6. Session is revoked in D1 after logout
      const meAfter = await app.request(
        'https://share.3fconstruction.net/api/auth/me',
        { headers: { Cookie: sessionCookie } },
        env,
      );
      expect(((await meAfter.json()) as { authenticated: boolean }).authenticated).toBe(false);
    }
  });

  it('denies unauthorized domains and unverified emails and logs audit events', async () => {
    const cases: Array<{ user: WorkOSAuthUser; expectedReason: string }> = [
      {
        user: {
          id: 'u_gmail',
          email: 'outsider@gmail.com',
          emailVerified: true,
          firstName: 'Out',
          lastName: 'Sider',
        },
        expectedReason: 'domain_not_allowed',
      },
      {
        user: {
          id: 'u_unverified',
          email: 'unverified@3fconstruction.net',
          emailVerified: false,
          firstName: 'Un',
          lastName: 'Verified',
        },
        expectedReason: 'email_unverified',
      },
    ];

    for (const tc of cases) {
      const db = createTestD1();
      const env = makeEnv(db);
      const { client, lastAuthParams } = makeMockWorkOS(tc.user);
      const app = createApp({ workosFactory: () => client });

      const loginRes = await app.request('https://share.3fconstruction.net/api/auth/login', {}, env);
      const stateCookie = extractCookiePair(loginRes.headers.get('Set-Cookie'), '__Host-oauth_state');

      const cbRes = await app.request(
        `https://share.3fconstruction.net/api/auth/callback?code=c1&state=${lastAuthParams.state}`,
        { headers: { Cookie: stateCookie } },
        env,
      );
      expect(cbRes.status).toBe(302);
      expect(cbRes.headers.get('Location')).toBe(`/unauthorized?reason=${tc.expectedReason}`);

      const audit = await db
        .prepare(`SELECT event, meta_json FROM audit_logs WHERE actor_id = ?1`)
        .bind(tc.user.id)
        .first<{ event: string; meta_json: string }>();
      expect(audit?.event).toBe('login_denied');
      expect(audit?.meta_json).toContain(tc.expectedReason);
    }
  });

  it('rejects tampered state cookies and open-redirect returnTo paths', async () => {
    expect(sanitizeReturnTo('/dashboard')).toBe('/dashboard');
    expect(sanitizeReturnTo('//evil.com')).toBe('/');
    expect(sanitizeReturnTo('https://evil.com')).toBe('/');
    expect(sanitizeReturnTo('/\\evil.com')).toBe('/');
    expect(sanitizeReturnTo('/ok\r\nSet-Cookie: bad=1')).toBe('/');

    const db = createTestD1();
    const env = makeEnv(db);
    const { client } = makeMockWorkOS({
      id: 'u1',
      email: 'alice@3fconstruction.net',
      emailVerified: true,
      firstName: 'A',
      lastName: 'B',
    });
    const app = createApp({ workosFactory: () => client });

    const cbRes = await app.request(
      'https://share.3fconstruction.net/api/auth/callback?code=c1&state=wrong',
      { headers: { Cookie: '__Host-oauth_state=tampered.cookie' } },
      env,
    );
    expect(cbRes.status).toBe(302);
    expect(cbRes.headers.get('Location')).toBe('/unauthorized?reason=invalid_state');
  });

  it('supports extension PKCE login, single-use code exchange, bearer auth, and refresh rotation', async () => {
    const db = createTestD1();
    const env = makeEnv(db);
    const { client, lastAuthParams } = makeMockWorkOS({
      id: 'u_ext',
      email: 'pm@3fconstruction.net',
      emailVerified: true,
      firstName: 'Project',
      lastName: 'Manager',
    });
    const app = createApp({ workosFactory: () => client });

    const extVerifier = 'ext_verifier_0123456789abcdefghijklmnopqrstuvwxyz_ABC';
    const extChallenge = await pkceChallengeS256(extVerifier);
    const redirectUri = 'https://abcdef123456.chromiumapp.org/callback';

    // Disallowed redirect URI must fail
    const badStart = await app.request(
      `https://share.3fconstruction.net/api/auth/extension/login?code_challenge=${extChallenge}&state=ext_state_1234567890&redirect_uri=https://evil.example/cb`,
      {},
      env,
    );
    expect(badStart.status).toBe(400);

    // Allowed redirect URI succeeds
    const startRes = await app.request(
      `https://share.3fconstruction.net/api/auth/extension/login?code_challenge=${extChallenge}&state=ext_state_1234567890&redirect_uri=${encodeURIComponent(redirectUri)}`,
      {},
      env,
    );
    expect(startRes.status).toBe(302);
    const stateCookie = extractCookiePair(startRes.headers.get('Set-Cookie'), '__Host-oauth_state');

    const cbRes = await app.request(
      `https://share.3fconstruction.net/api/auth/callback?code=wos_ext_code&state=${lastAuthParams.state}`,
      { headers: { Cookie: stateCookie } },
      env,
    );
    expect(cbRes.status).toBe(302);
    const extRedirect = new URL(cbRes.headers.get('Location')!);
    expect(extRedirect.origin).toBe('https://abcdef123456.chromiumapp.org');
    expect(extRedirect.searchParams.get('state')).toBe('ext_state_1234567890');
    const extCode = extRedirect.searchParams.get('code')!;
    expect(extCode.length).toBeGreaterThan(32);

    // Exchange code for bearer + refresh token
    const tokenRes = await app.request(
      'https://share.3fconstruction.net/api/auth/extension/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'authorization_code',
          code: extCode,
          code_verifier: extVerifier,
          redirect_uri: redirectUri,
        }),
      },
      env,
    );
    expect(tokenRes.status).toBe(200);
    const tokens = (await tokenRes.json()) as {
      accessToken: string;
      refreshToken: string;
      user: { email: string };
    };
    expect(tokens.user.email).toBe('pm@3fconstruction.net');

    // Replaying the same extension code must fail
    const replayCode = await app.request(
      'https://share.3fconstruction.net/api/auth/extension/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'authorization_code',
          code: extCode,
          code_verifier: extVerifier,
          redirect_uri: redirectUri,
        }),
      },
      env,
    );
    expect(replayCode.status).toBe(400);

    // Bearer works on /api/auth/me
    const meRes = await app.request(
      'https://share.3fconstruction.net/api/auth/me',
      { headers: { Authorization: `Bearer ${tokens.accessToken}` } },
      env,
    );
    expect(((await meRes.json()) as { authenticated: boolean }).authenticated).toBe(true);

    // Refresh rotates tokens and invalidates old refresh token
    const refreshRes = await app.request(
      'https://share.3fconstruction.net/api/auth/extension/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'refresh_token',
          refresh_token: tokens.refreshToken,
        }),
      },
      env,
    );
    expect(refreshRes.status).toBe(200);
    const rotated = (await refreshRes.json()) as { accessToken: string; refreshToken: string };
    expect(rotated.accessToken).not.toBe(tokens.accessToken);

    const replayRefresh = await app.request(
      'https://share.3fconstruction.net/api/auth/extension/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'refresh_token',
          refresh_token: tokens.refreshToken,
        }),
      },
      env,
    );
    expect(replayRefresh.status).toBe(401);
  });

  it('authorizes the pinned 3F Chrome extension redirect origin configured in wrangler.jsonc', async () => {
    const wranglerRaw = readFileSync(resolve(process.cwd(), 'wrangler.jsonc'), 'utf8');
    const wranglerConfig = JSON.parse(wranglerRaw) as {
      vars?: { ALLOWED_EXTENSION_REDIRECT_ORIGINS?: string };
    };
    const configuredOrigins = wranglerConfig.vars?.ALLOWED_EXTENSION_REDIRECT_ORIGINS ?? '';
    const pinnedOrigin = 'https://noanicankdlcfljlblfalbbdhggoiiaa.chromiumapp.org';
    expect(
      configuredOrigins
        .split(',')
        .map((o) => o.trim())
        .filter(Boolean),
    ).toContain(pinnedOrigin);

    const db = createTestD1();
    const env = makeEnv(db, {
      ALLOWED_EXTENSION_REDIRECT_ORIGINS: configuredOrigins,
    });
    const { client, lastAuthParams } = makeMockWorkOS({
      id: 'u_pinned_ext',
      email: 'drew@3fconstruction.net',
      emailVerified: true,
      firstName: 'Drew',
      lastName: 'Friestedt',
    });
    const app = createApp({ workosFactory: () => client });

    const extVerifier = 'pinned_ext_verifier_0123456789abcdefghijklmnopqrstuvwxyz';
    const extChallenge = await pkceChallengeS256(extVerifier);
    const redirectUri = `${pinnedOrigin}/callback`;

    const startRes = await app.request(
      `https://share.3fconstruction.net/api/auth/extension/login?code_challenge=${extChallenge}&state=pinned_ext_state_123456&redirect_uri=${encodeURIComponent(redirectUri)}`,
      {},
      env,
    );
    expect(startRes.status).toBe(302);
    const stateCookie = extractCookiePair(startRes.headers.get('Set-Cookie'), '__Host-oauth_state');

    const cbRes = await app.request(
      `https://share.3fconstruction.net/api/auth/callback?code=wos_pinned_code&state=${lastAuthParams.state}`,
      { headers: { Cookie: stateCookie } },
      env,
    );
    expect(cbRes.status).toBe(302);
    const extRedirect = new URL(cbRes.headers.get('Location')!);
    expect(extRedirect.origin).toBe(pinnedOrigin);
    expect(extRedirect.pathname).toBe('/callback');
    expect(extRedirect.searchParams.get('state')).toBe('pinned_ext_state_123456');

    const extCode = extRedirect.searchParams.get('code')!;
    const tokenRes = await app.request(
      'https://share.3fconstruction.net/api/auth/extension/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'authorization_code',
          code: extCode,
          code_verifier: extVerifier,
          redirect_uri: redirectUri,
        }),
      },
      env,
    );
    expect(tokenRes.status).toBe(200);
    const tokens = (await tokenRes.json()) as {
      accessToken: string;
      refreshToken: string;
      user: { email: string };
    };
    expect(tokens.accessToken.length).toBeGreaterThanOrEqual(32);
    expect(tokens.refreshToken.length).toBeGreaterThanOrEqual(32);
    expect(tokens.user.email).toBe('drew@3fconstruction.net');
  });

  it('derives distinct 32-byte R2 SSE-C keys per share, generates uniform OTPs, and masks emails', async () => {
    const k1 = new Uint8Array(await deriveR2SsecKey('c'.repeat(64), 'share_a'));
    const k2 = new Uint8Array(await deriveR2SsecKey('c'.repeat(64), 'share_b'));
    expect(k1.byteLength).toBe(32);
    expect(k2.byteLength).toBe(32);
    expect(k1).not.toEqual(k2);

    const otp = randomNumericOtp(6);
    expect(otp).toMatch(/^\d{6}$/);

    expect(await timingSafeEqualStrings('secret-val', 'secret-val')).toBe(true);
    expect(await timingSafeEqualStrings('secret-val', 'secret-va2')).toBe(false);
    expect(maskRecipientHint('alice@partner.com')).toBe('a***e@partner.com');
    expect(maskRecipientHint('@3fconstruction.net')).toBe('*@3fconstruction.net');
  });

  it('rejects oversized extension token payloads without Content-Length and fails closed on misconfigured Turnstile', async () => {
    const db = createTestD1();
    const env = makeEnv(db);
    const app = createApp();

    // Streaming body > 4096 bytes with no Content-Length header must return 413
    const streamBody = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(JSON.stringify({ grant_type: 'refresh_token', refresh_token: 'x'.repeat(5000) })));
        controller.close();
      },
    });
    const req = new Request('https://share.3fconstruction.net/api/auth/extension/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: streamBody,
      // @ts-expect-error Node undici requires duplex for ReadableStream bodies
      duplex: 'half',
    });
    const res = await app.request(req, undefined, env);
    expect(res.status).toBe(413);

    // Turnstile fails closed when SITE_KEY is set without SECRET_KEY
    expect(
      await verifyTurnstileToken(
        { TURNSTILE_SITE_KEY: '0x4AAAAA_site', TURNSTILE_SECRET_KEY: undefined },
        'dummy-token-value',
        '1.2.3.4',
      ),
    ).toBe(false);
    // Still passes when both are intentionally unset (local dev)
    expect(
      await verifyTurnstileToken(
        { TURNSTILE_SITE_KEY: undefined, TURNSTILE_SECRET_KEY: undefined },
        undefined,
        '1.2.3.4',
      ),
    ).toBe(true);
  });
});
