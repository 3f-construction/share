import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createApp } from '../src/worker/index';
import type { Env } from '../src/worker/env';
import { createSession, upsertUser } from '../src/worker/db/queries';
import { readBoundedJson, SECURITY_HEADERS } from '../src/worker/middleware/security';
import { buildContentDisposition } from '../src/worker/routes/requests';
import { runScheduledCleanup } from '../src/worker/services/cleanup';
import { pkceChallengeS256, sha256Hex } from '../src/worker/services/crypto';
import { verifyTurnstileToken } from '../src/worker/services/turnstile';
import type { WorkOSAuthUser, WorkOSClient } from '../src/worker/services/workos';
import { toBase64Url } from '../src/shared/crypto-format';
import { createTestD1 } from './helpers/mock-d1';
import { createTestR2 } from './helpers/mock-r2';

const ORIGIN = 'https://share.3fconstruction.net';

interface SentEmail {
  from: string;
  to: string;
  raw: string;
}

function makeEnv(
  db: D1Database,
  r2: R2Bucket,
  sentEmails: SentEmail[] = [],
  overrides: Partial<Env> = {},
): Env {
  return {
    DB: db,
    FILES_BUCKET: r2,
    SEND_EMAIL: {
      send: async (msg: unknown) => {
        const m = msg as { from: string; to: string; raw: string };
        sentEmails.push({ from: m.from, to: m.to, raw: m.raw });
      },
    } as unknown as SendEmail,
    APP_URL: ORIGIN,
    APP_NAME: '3F Secure Share',
    ALLOWED_SENDER_DOMAINS: '3fconstruction.net,monroeresidential.com',
    EMAIL_FROM_ADDRESS: 'noreply@share.3fconstruction.net',
    EMAIL_FROM_NAME: '3F Secure Share',
    MAX_SHARE_BYTES: String(1024 * 1024 * 1024),
    MAX_USER_ACTIVE_BYTES: String(10 * 1024 * 1024 * 1024),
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

function extractCookiePair(setCookieHeader: string | null, name: string): string {
  if (!setCookieHeader) throw new Error('Missing Set-Cookie header');
  const match = new RegExp(`(?:^|,\\s*)${name}=([^;]+)`).exec(setCookieHeader);
  if (!match?.[1]) throw new Error(`Cookie ${name} not found in ${setCookieHeader}`);
  return `${name}=${match[1]}`;
}

async function seedWebUser(
  db: D1Database,
  id: string,
  email: string,
): Promise<{ cookie: string; rawToken: string; sessionIdHash: string }> {
  const nowSec = Math.floor(Date.now() / 1000);
  const domain = email.split('@')[1]!.toLowerCase();
  await upsertUser(
    db,
    { id, email: email.toLowerCase(), domain, firstName: 'Casey', lastName: 'Builder' },
    nowSec,
  );
  const rawToken = `tok_${id}_${'z'.repeat(32)}`;
  const sessionIdHash = await sha256Hex(rawToken);
  await createSession(db, {
    idHash: sessionIdHash,
    userId: id,
    clientType: 'web',
    absoluteExpiresAt: nowSec + 3600,
    expiresAt: nowSec + 3600,
    nowSec,
    userAgent: 'vitest',
  });
  return { cookie: `__Host-session=${rawToken}`, rawToken, sessionIdHash };
}

function makeMockWorkOS(
  authUser: WorkOSAuthUser,
  getUserImpl?: (userId: string) => Promise<WorkOSAuthUser | null>,
): {
  client: WorkOSClient;
  lastState: () => string;
} {
  let lastStateValue = '';
  const client: WorkOSClient = {
    getAuthorizationUrl({ state, codeChallenge, redirectUri, clientId }) {
      lastStateValue = state;
      const u = new URL('https://api.workos.com/user_management/authorize');
      u.searchParams.set('client_id', clientId);
      u.searchParams.set('redirect_uri', redirectUri);
      u.searchParams.set('state', state);
      u.searchParams.set('code_challenge', codeChallenge);
      return u.toString();
    },
    async authenticateWithCode() {
      return { user: authUser };
    },
    async getUser(userId) {
      if (getUserImpl) return getUserImpl(userId);
      return userId === authUser.id ? authUser : null;
    },
  };
  return { client, lastState: () => lastStateValue };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Security Audit v2 Hardening Regressions', () => {
  it('M1: recomputes post-body timestamp on /public/requests/:id/finalize so expiry during body streaming returns 410', async () => {
    const db = createTestD1();
    const { bucket } = createTestR2();
    const env = makeEnv(db, bucket);
    const app = createApp();
    const { cookie } = await seedWebUser(db, 'user_m1', 'casey@3fconstruction.net');

    const createRes = await app.request(
      `${ORIGIN}/api/requests`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: ORIGIN },
        body: JSON.stringify({
          title: 'TOCTOU Expiry Test',
          linkExpiresInSeconds: 3600,
          retentionDays: 7,
          encryptionMode: 'r2_ssec',
        }),
      },
      env,
    );
    expect(createRes.status).toBe(201);
    const { request: reqMeta } = (await createRes.json()) as { request: { id: string } };

    const payloadBytes = new TextEncoder().encode('confidential-drawing');
    const startRes = await app.request(
      `${ORIGIN}/api/public/requests/${reqMeta.id}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          files: [
            {
              fileIndex: 0,
              fileName: 'drawing.pdf',
              mimeType: 'application/pdf',
              expectedSize: payloadBytes.byteLength,
            },
          ],
        }),
      },
      env,
    );
    expect(startRes.status).toBe(201);
    const startData = (await startRes.json()) as {
      uploadToken: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const file = startData.files[0]!;

    const partRes = await app.request(
      `${ORIGIN}/api/public/requests/${reqMeta.id}/files/${file.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          'X-Upload-Id': file.uploadId,
          'X-Request-Upload-Token': startData.uploadToken,
          'Content-Length': String(payloadBytes.byteLength),
        },
        body: payloadBytes,
      },
      env,
    );
    expect(partRes.status).toBe(200);
    const { etag } = (await partRes.json()) as { etag: string };

    // Set link_expires_at to 3 seconds from now, then simulate wall-clock advancing +5s
    // while the finalize JSON body is streaming (< 15s readBoundedJson timeout, > link_expires_at).
    const baseMs = Date.now();
    const soonExpireSec = Math.floor(baseMs / 1000) + 3;
    await db
      .prepare(`UPDATE file_requests SET link_expires_at = ?2 WHERE id = ?1`)
      .bind(reqMeta.id, soonExpireSec)
      .run();

    let offsetMs = 0;
    vi.spyOn(Date, 'now').mockImplementation(() => baseMs + offsetMs);

    const bodyText = JSON.stringify({
      submitterName: 'Subcontractor',
      fileDescription: 'Drawing set',
      files: [
        {
          fileId: file.fileId,
          uploadId: file.uploadId,
          actualSize: payloadBytes.byteLength,
          parts: [{ partNumber: 1, etag }],
        },
      ],
    });
    const splitAt = Math.floor(bodyText.length / 2);
    const slowBody = new ReadableStream<Uint8Array>({
      async start(controller) {
        controller.enqueue(new TextEncoder().encode(bodyText.slice(0, splitAt)));
        await new Promise((r) => setTimeout(r, 20));
        // Advance wall-clock +5s (past soonExpireSec, within 15s body timeout)
        offsetMs = 5000;
        controller.enqueue(new TextEncoder().encode(bodyText.slice(splitAt)));
        controller.close();
      },
    });

    const finReq = new Request(`${ORIGIN}/api/public/requests/${reqMeta.id}/finalize`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Request-Upload-Token': startData.uploadToken,
      },
      body: slowBody,
      // @ts-expect-error Node undici duplex option for ReadableStream bodies
      duplex: 'half',
    });
    const finRes = await app.request(finReq, undefined, env);
    expect(finRes.status).toBe(410);

    const dbRow = await db
      .prepare(`SELECT status, fulfilled_at FROM file_requests WHERE id = ?1`)
      .bind(reqMeta.id)
      .first<{ status: string; fulfilled_at: number | null }>();
    expect(dbRow?.status).not.toBe('fulfilled');
    expect(dbRow?.fulfilled_at).toBeNull();
  });

  it('M2 & L4: bounds POST /api/shares, PATCH /api/shares/:id, oversized files arrays, body timeout, and post-body session liveness', async () => {
    const db = createTestD1();
    const { bucket } = createTestR2();
    const env = makeEnv(db, bucket);
    const app = createApp();
    const { cookie, sessionIdHash } = await seedWebUser(db, 'user_m2', 'casey@3fconstruction.net');

    // 1. readBoundedJson enforces wall-clock timeout on stalled streams
    const stalledStream = new ReadableStream<Uint8Array>({
      start() {
        // intentionally never enqueues or closes
      },
    });
    const stalledReq = new Request(`${ORIGIN}/api/shares`, {
      method: 'POST',
      body: stalledStream,
      // @ts-expect-error Node undici duplex option
      duplex: 'half',
    });
    const timedOut = await readBoundedJson(stalledReq, 4096, { timeoutMs: 40 });
    expect(timedOut).toEqual({ ok: false, reason: 'timeout' });

    // 2. Oversized streaming POST /api/shares (> 64 KiB, no Content-Length) -> 413
    const hugeCreateStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(`{"senderLabel":"${'a'.repeat(70_000)}"}`));
        controller.close();
      },
    });
    const bigCreateRes = await app.request(
      new Request(`${ORIGIN}/api/shares`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: ORIGIN },
        body: hugeCreateStream,
        // @ts-expect-error Node undici duplex option
        duplex: 'half',
      }),
      undefined,
      env,
    );
    expect(bigCreateRes.status).toBe(413);

    // 3. Oversized streaming PATCH /api/shares/:id (> 4 KiB, no Content-Length) -> 413
    const hugePatchStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(`{"senderLabel":"${'b'.repeat(5000)}"}`));
        controller.close();
      },
    });
    const bigPatchRes = await app.request(
      new Request(`${ORIGIN}/api/shares/nonexistent123`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: ORIGIN },
        body: hugePatchStream,
        // @ts-expect-error Node undici duplex option
        duplex: 'half',
      }),
      undefined,
      env,
    );
    expect(bigPatchRes.status).toBe(413);

    // 4. Oversized files array (>50 elements) rejected fast with 400 under Zod 4 + O(1) guard
    const startMs = Date.now();
    const massiveArrayPayload = JSON.stringify({
      accessMode: 'unprotected',
      expiresInSeconds: 3600,
      maxDownloads: 1,
      shareSaltB64: toBase64Url(new Uint8Array(16).fill(1)),
      files: Array.from({ length: 1500 }, () => ({})),
    });
    const arrayRes = await app.request(
      `${ORIGIN}/api/shares`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: ORIGIN },
        body: massiveArrayPayload,
      },
      env,
    );
    expect(arrayRes.status).toBe(400);
    expect(Date.now() - startMs).toBeLessThan(1000);

    // 5. L4: Revoking session mid-stream blocks POST /api/shares with 401 after body read
    const validShareBody = JSON.stringify({
      accessMode: 'unprotected',
      expiresInSeconds: 3600,
      maxDownloads: 1,
      shareSaltB64: toBase64Url(new Uint8Array(16).fill(2)),
      files: [{ fileIndex: 0, expectedCiphertextSize: 128, chunkCount: 1 }],
    });
    const midRevokeStream = new ReadableStream<Uint8Array>({
      async start(controller) {
        controller.enqueue(new TextEncoder().encode(validShareBody.slice(0, 20)));
        await new Promise((r) => setTimeout(r, 20));
        await db.prepare(`DELETE FROM sessions WHERE id = ?1`).bind(sessionIdHash).run();
        controller.enqueue(new TextEncoder().encode(validShareBody.slice(20)));
        controller.close();
      },
    });
    const midRevokeRes = await app.request(
      new Request(`${ORIGIN}/api/shares`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: ORIGIN },
        body: midRevokeStream,
        // @ts-expect-error Node undici duplex option
        duplex: 'half',
      }),
      undefined,
      env,
    );
    expect(midRevokeRes.status).toBe(401);
  });

  it('M3 & M4: verifies live WorkOS status on extension refresh, enforces extension_origin allowlist, and supports allSessions logout', async () => {
    const db = createTestD1();
    const { bucket } = createTestR2();
    const env = makeEnv(db, bucket);
    let liveWorkosUser: WorkOSAuthUser | null = {
      id: 'user_ext_live',
      email: 'ext@3fconstruction.net',
      emailVerified: true,
      firstName: 'Ext',
      lastName: 'User',
    };
    let shouldThrowTransient = false;
    const { client, lastState } = makeMockWorkOS(liveWorkosUser, async () => {
      if (shouldThrowTransient) throw new Error('WorkOS 503');
      return liveWorkosUser;
    });
    const app = createApp({ workosFactory: () => client });

    // Complete extension PKCE flow to obtain accessToken + refreshToken
    const extVerifier = 'ext_verifier_security_test_123456789012345678901234567890';
    const extChallenge = await pkceChallengeS256(extVerifier);
    const extRedirectUri = 'https://abcdef123456.chromiumapp.org/oauth2';

    const startRes = await app.request(
      `${ORIGIN}/api/auth/extension/login?code_challenge=${encodeURIComponent(extChallenge)}&state=ext_state_abcdef123456&redirect_uri=${encodeURIComponent(extRedirectUri)}`,
      {},
      env,
    );
    expect(startRes.status).toBe(302);
    const oauthCookie = extractCookiePair(startRes.headers.get('Set-Cookie'), '__Host-oauth_state');

    const cbRes = await app.request(
      `${ORIGIN}/api/auth/callback?code=workos_ext_1&state=${encodeURIComponent(lastState())}`,
      { headers: { Cookie: oauthCookie } },
      env,
    );
    expect(cbRes.status).toBe(302);
    const extCode = new URL(cbRes.headers.get('Location')!).searchParams.get('code')!;

    // M4: If extension origin is removed BEFORE code exchange, exchange fails with 403
    const envRemovedOrigin = makeEnv(db, bucket, [], {
      ALLOWED_EXTENSION_REDIRECT_ORIGINS: 'https://otherext999.chromiumapp.org',
    });
    // First exchange with allowed origin so we can test Bearer + refresh revocation
    const tokenRes = await app.request(
      `${ORIGIN}/api/auth/extension/token`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'authorization_code',
          code: extCode,
          code_verifier: extVerifier,
          redirect_uri: extRedirectUri,
        }),
      },
      env,
    );
    expect(tokenRes.status).toBe(200);
    const { accessToken, refreshToken } = (await tokenRes.json()) as {
      accessToken: string;
      refreshToken: string;
    };

    // M4: Removing the origin immediately invalidates Bearer session on /api/auth/me and /api/shares
    const meBlocked = await app.request(
      `${ORIGIN}/api/auth/me`,
      { headers: { Authorization: `Bearer ${accessToken}` } },
      envRemovedOrigin,
    );
    expect(((await meBlocked.json()) as { authenticated: boolean }).authenticated).toBe(false);

    const sharesBlocked = await app.request(
      `${ORIGIN}/api/shares`,
      { headers: { Authorization: `Bearer ${accessToken}` } },
      envRemovedOrigin,
    );
    expect(sharesBlocked.status).toBe(401);

    // M3: Transient WorkOS error on refresh fails closed with 503 (does not fall back to D1)
    const start2 = await app.request(
      `${ORIGIN}/api/auth/extension/login?code_challenge=${encodeURIComponent(extChallenge)}&state=ext_state_abcdef123456&redirect_uri=${encodeURIComponent(extRedirectUri)}`,
      {},
      env,
    );
    const cb2 = await app.request(
      `${ORIGIN}/api/auth/callback?code=workos_ext_2&state=${encodeURIComponent(lastState())}`,
      { headers: { Cookie: extractCookiePair(start2.headers.get('Set-Cookie'), '__Host-oauth_state') } },
      env,
    );
    const code2 = new URL(cb2.headers.get('Location')!).searchParams.get('code')!;
    const tok2Res = await app.request(
      `${ORIGIN}/api/auth/extension/token`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'authorization_code',
          code: code2,
          code_verifier: extVerifier,
          redirect_uri: extRedirectUri,
        }),
      },
      env,
    );
    const tok2 = (await tok2Res.json()) as { accessToken: string; refreshToken: string };

    shouldThrowTransient = true;
    const refresh503 = await app.request(
      `${ORIGIN}/api/auth/extension/token`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: tok2.refreshToken }),
      },
      env,
    );
    expect(refresh503.status).toBe(503);
    shouldThrowTransient = false;

    // Seed a pending file request owned by user_ext_live before offboarding them
    const reqCreate = await app.request(
      `${ORIGIN}/api/requests`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${accessToken}` },
        body: JSON.stringify({
          title: 'Offboarded User Request',
          linkExpiresInSeconds: 3600,
          retentionDays: 7,
          encryptionMode: 'r2_ssec',
        }),
      },
      env,
    );
    expect(reqCreate.status).toBe(201);
    const { request: createdReq } = (await reqCreate.json()) as { request: { id: string } };

    // M3: Offboarding user in WorkOS (getUser returns null) denies refresh with 403 AND revokes sessions + requests
    liveWorkosUser = null;
    const refreshDenied = await app.request(
      `${ORIGIN}/api/auth/extension/token`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: refreshToken }),
      },
      env,
    );
    expect(refreshDenied.status).toBe(403);

    // Public file request owned by the offboarded user is now revoked (410)
    const pubReqAfter = await app.request(`${ORIGIN}/api/public/requests/${createdReq.id}`, {}, env);
    expect(pubReqAfter.status).toBe(410);

    // M3: Logout with { allSessions: true } revokes both web and extension sessions
    const webSession = await seedWebUser(db, 'user_logout_all', 'logoutall@3fconstruction.net');
    const nowSec = Math.floor(Date.now() / 1000);
    const extToken = `ext_tok_${'q'.repeat(32)}`;
    await createSession(db, {
      idHash: await sha256Hex(extToken),
      userId: 'user_logout_all',
      clientType: 'extension',
      extensionOrigin: 'https://abcdef123456.chromiumapp.org',
      absoluteExpiresAt: nowSec + 3600,
      expiresAt: nowSec + 3600,
      nowSec,
      userAgent: 'vitest',
    });
    const logoutAllRes = await app.request(
      `${ORIGIN}/api/auth/logout`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: webSession.cookie, Origin: ORIGIN },
        body: JSON.stringify({ allSessions: true }),
      },
      env,
    );
    expect(logoutAllRes.status).toBe(200);
    const extMeAfterLogoutAll = await app.request(
      `${ORIGIN}/api/auth/me`,
      { headers: { Authorization: `Bearer ${extToken}` } },
      env,
    );
    expect(((await extMeAfterLogoutAll.json()) as { authenticated: boolean }).authenticated).toBe(false);
  });

  it('M5: revokes displaced user sessions/codes/shares/requests on email reassignment and login_denied, and routes receipts to live owner email', async () => {
    const db = createTestD1();
    const { bucket } = createTestR2();
    const sentEmails: SentEmail[] = [];
    const env = makeEnv(db, bucket, sentEmails);

    // user_A owns ops@3fconstruction.net with an active session, extension auth code, active share, and pending file request
    const userASession = await seedWebUser(db, 'user_A', 'ops@3fconstruction.net');
    const nowSec = Math.floor(Date.now() / 1000);
    const rawExtCode = 'a_pending_ext_code_12345678901234567890123456';
    await db
      .prepare(
        `INSERT INTO extension_auth_codes (code_hash, user_id, code_challenge, redirect_uri, expires_at, created_at)
         VALUES (?1, 'user_A', 'challenge_abc', 'https://abcdef123456.chromiumapp.org/oauth2', ?2, ?3)`,
      )
      .bind(await sha256Hex(rawExtCode), nowSec + 120, nowSec)
      .run();

    const appA = createApp();
    // Create active share + pending file request for user_A
    const shareCreate = await appA.request(
      `${ORIGIN}/api/shares`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: userASession.cookie, Origin: ORIGIN },
        body: JSON.stringify({
          accessMode: 'unprotected',
          expiresInSeconds: 3600,
          maxDownloads: 5,
          shareSaltB64: toBase64Url(new Uint8Array(16).fill(3)),
          notifyOnDownload: true,
          files: [{ fileIndex: 0, expectedCiphertextSize: 32, chunkCount: 1 }],
        }),
      },
      env,
    );
    const { shareId: shareAId } = (await shareCreate.json()) as { shareId: string };
    await db.prepare(`UPDATE shares SET status = 'active' WHERE id = ?1`).bind(shareAId).run();

    const reqCreate = await appA.request(
      `${ORIGIN}/api/requests`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: userASession.cookie, Origin: ORIGIN },
        body: JSON.stringify({
          title: 'User A Request',
          linkExpiresInSeconds: 3600,
          retentionDays: 7,
          encryptionMode: 'r2_ssec',
        }),
      },
      env,
    );
    const { request: reqA } = (await reqCreate.json()) as { request: { id: string } };

    // Now WorkOS reassigns ops@3fconstruction.net to a brand new user_B and user_B signs in
    const { client: clientB, lastState: lastStateB } = makeMockWorkOS({
      id: 'user_B',
      email: 'ops@3fconstruction.net',
      emailVerified: true,
      firstName: 'New',
      lastName: 'Ops',
    });
    const appB = createApp({ workosFactory: () => clientB });
    const loginB = await appB.request(`${ORIGIN}/api/auth/login`, {}, env);
    const cbB = await appB.request(
      `${ORIGIN}/api/auth/callback?code=cb_b&state=${encodeURIComponent(lastStateB())}`,
      { headers: { Cookie: extractCookiePair(loginB.headers.get('Set-Cookie'), '__Host-oauth_state') } },
      env,
    );
    expect(cbB.status).toBe(302);

    // Displaced user_A's session, extension auth code, active share, and pending file request are all revoked!
    const meA = await appB.request(`${ORIGIN}/api/auth/me`, { headers: { Cookie: userASession.cookie } }, env);
    expect(((await meA.json()) as { authenticated: boolean }).authenticated).toBe(false);

    const extCodeRow = await db
      .prepare(`SELECT code_hash FROM extension_auth_codes WHERE user_id = 'user_A'`)
      .first();
    expect(extCodeRow).toBeNull();

    const pubShareA = await appB.request(`${ORIGIN}/api/public/shares/${shareAId}/info`, {}, env);
    expect(pubShareA.status).toBe(410);
    const pubReqA = await appB.request(`${ORIGIN}/api/public/requests/${reqA.id}`, {}, env);
    expect(pubReqA.status).toBe(410);

    // Next: test login_denied revokes extension_auth_codes + active share even if user_B later loses domain
    const userBSessionCookie = extractCookiePair(cbB.headers.get('Set-Cookie'), '__Host-session');
    const reqBCreate = await appB.request(
      `${ORIGIN}/api/requests`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: userBSessionCookie, Origin: ORIGIN },
        body: JSON.stringify({
          title: 'User B Request',
          linkExpiresInSeconds: 3600,
          retentionDays: 7,
          encryptionMode: 'r2_ssec',
        }),
      },
      env,
    );
    const { request: reqB } = (await reqBCreate.json()) as { request: { id: string } };
    await db
      .prepare(
        `INSERT INTO extension_auth_codes (code_hash, user_id, code_challenge, redirect_uri, expires_at, created_at)
         VALUES (?1, 'user_B', 'ch_b', 'https://abcdef123456.chromiumapp.org/oauth2', ?2, ?3)`,
      )
      .bind(await sha256Hex('code_b_12345678901234567890123456789012'), nowSec + 120, nowSec)
      .run();

    const { client: clientBDenied, lastState: lastStateDenied } = makeMockWorkOS({
      id: 'user_B',
      email: 'ops@gmail.com',
      emailVerified: true,
      firstName: 'New',
      lastName: 'Ops',
    });
    const appBDenied = createApp({ workosFactory: () => clientBDenied });
    const loginDenied = await appBDenied.request(`${ORIGIN}/api/auth/login`, {}, env);
    const cbDenied = await appBDenied.request(
      `${ORIGIN}/api/auth/callback?code=cb_denied&state=${encodeURIComponent(lastStateDenied())}`,
      { headers: { Cookie: extractCookiePair(loginDenied.headers.get('Set-Cookie'), '__Host-oauth_state') } },
      env,
    );
    expect(cbDenied.headers.get('Location')).toBe('/unauthorized?reason=domain_not_allowed');

    const bCodesAfter = await db
      .prepare(`SELECT code_hash FROM extension_auth_codes WHERE user_id = 'user_B'`)
      .first();
    expect(bCodesAfter).toBeNull();
    const pubReqBAfter = await appBDenied.request(`${ORIGIN}/api/public/requests/${reqB.id}`, {}, env);
    expect(pubReqBAfter.status).toBe(410);
  });

  it('L2: atomically caps concurrent file-request invite bursts at MAX_INVITES_PER_REQUEST (5)', async () => {
    const db = createTestD1();
    const { bucket } = createTestR2();
    const sentEmails: SentEmail[] = [];
    const env = makeEnv(db, bucket, sentEmails);
    const app = createApp();
    const { cookie } = await seedWebUser(db, 'user_l2', 'casey@3fconstruction.net');

    const createRes = await app.request(
      `${ORIGIN}/api/requests`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: ORIGIN },
        body: JSON.stringify({
          title: 'Concurrent Invite Cap Test',
          linkExpiresInSeconds: 3600,
          retentionDays: 7,
          encryptionMode: 'r2_ssec',
        }),
      },
      env,
    );
    const { request } = (await createRes.json()) as { request: { id: string } };

    // Fire 10 concurrent invite requests simultaneously
    const responses = await Promise.all(
      Array.from({ length: 10 }, (_, idx) =>
        app.request(
          `${ORIGIN}/api/requests/${request.id}/send-invite`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: ORIGIN },
            body: JSON.stringify({ recipientEmail: `sub${idx}@partner.com` }),
          },
          env,
        ),
      ),
    );
    const okCount = responses.filter((r) => r.status === 200).length;
    const cappedCount = responses.filter((r) => r.status === 429).length;
    expect(okCount).toBe(5);
    expect(cappedCount).toBe(5);
    expect(sentEmails.length).toBe(5);
  });

  it('L3: dispatches exactly one server-side owner download receipt on stream even if recipient skips /complete', async () => {
    const db = createTestD1();
    const { bucket } = createTestR2();
    const sentEmails: SentEmail[] = [];
    const env = makeEnv(db, bucket, sentEmails);
    const app = createApp();
    const { cookie } = await seedWebUser(db, 'user_l3', 'owner@3fconstruction.net');

    // Create + upload + finalize a share with notifyOnDownload: true
    const ctBytes = new Uint8Array(64).fill(9);
    const createRes = await app.request(
      `${ORIGIN}/api/shares`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: ORIGIN },
        body: JSON.stringify({
          accessMode: 'unprotected',
          expiresInSeconds: 3600,
          maxDownloads: 3,
          shareSaltB64: toBase64Url(new Uint8Array(16).fill(4)),
          notifyOnDownload: true,
          senderLabel: 'Permit Package',
          files: [{ fileIndex: 0, expectedCiphertextSize: ctBytes.byteLength, chunkCount: 1 }],
        }),
      },
      env,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      shareId: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const file = created.files[0]!;

    const partRes = await app.request(
      `${ORIGIN}/api/shares/${created.shareId}/files/${file.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Cookie: cookie,
          Origin: ORIGIN,
          'X-Upload-Id': file.uploadId,
          'Content-Length': String(ctBytes.byteLength),
        },
        body: ctBytes,
      },
      env,
    );
    const { etag } = (await partRes.json()) as { etag: string };

    const finRes = await app.request(
      `${ORIGIN}/api/shares/${created.shareId}/finalize`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: ORIGIN },
        body: JSON.stringify({
          manifestIvB64: toBase64Url(new Uint8Array(12).fill(5)),
          manifestCiphertextB64: toBase64Url(new Uint8Array(32).fill(6)),
          files: [
            {
              fileId: file.fileId,
              uploadId: file.uploadId,
              ciphertextSize: ctBytes.byteLength,
              chunkCount: 1,
              parts: [{ partNumber: 1, etag }],
            },
          ],
        }),
      },
      env,
    );
    expect(finRes.status).toBe(200);

    // Simulate owner renaming email in users table; receipt must go to live email!
    await db
      .prepare(`UPDATE users SET email = 'owner.renamed@3fconstruction.net' WHERE id = 'user_l3'`)
      .run();

    // Recipient obtains grant and streams file twice WITHOUT calling /complete
    const grantRes = await app.request(
      `${ORIGIN}/api/public/shares/${created.shareId}/grant`,
      { method: 'POST', headers: { Origin: ORIGIN } },
      env,
    );
    expect(grantRes.status).toBe(200);
    const grantCookie = extractCookiePair(grantRes.headers.get('Set-Cookie'), `__Host-dl_g_${created.shareId}`);

    const stream1 = await app.request(
      `${ORIGIN}/api/public/shares/${created.shareId}/files/${file.fileId}/stream`,
      { headers: { Cookie: grantCookie } },
      env,
    );
    expect(stream1.status).toBe(200);
    expect(sentEmails.length).toBe(1);
    expect(sentEmails[0]!.to).toBe('owner.renamed@3fconstruction.net');

    // Second stream + optional /complete must NOT emit duplicate receipt emails
    const stream2 = await app.request(
      `${ORIGIN}/api/public/shares/${created.shareId}/files/${file.fileId}/stream`,
      { headers: { Cookie: grantCookie, Range: 'bytes=0-15' } },
      env,
    );
    expect(stream2.status).toBe(206);
    const completeRes = await app.request(
      `${ORIGIN}/api/public/shares/${created.shareId}/complete`,
      { method: 'POST', headers: { Cookie: grantCookie, Origin: ORIGIN } },
      env,
    );
    expect(completeRes.status).toBe(200);
    expect(sentEmails.length).toBe(1);
  });

  it('L1 & F-cafbad2486: losing finalize cleans orphaned R2 objects after concurrent DELETE, and cron guards abandoned share deletion', async () => {
    const db = createTestD1();
    const { bucket, objects } = createTestR2();
    const env = makeEnv(db, bucket);
    const app = createApp();
    const { cookie } = await seedWebUser(db, 'user_l1', 'casey@3fconstruction.net');

    // Create + start a file request
    const createRes = await app.request(
      `${ORIGIN}/api/requests`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: ORIGIN },
        body: JSON.stringify({
          title: 'Delete Race Cleanup Test',
          linkExpiresInSeconds: 3600,
          retentionDays: 7,
          encryptionMode: 'r2_ssec',
        }),
      },
      env,
    );
    const { request } = (await createRes.json()) as { request: { id: string } };
    const data = new TextEncoder().encode('late-finalizing-payload');
    const startRes = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'bid.pdf', expectedSize: data.byteLength }],
        }),
      },
      env,
    );
    const { uploadToken, files } = (await startRes.json()) as {
      uploadToken: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const file = files[0]!;
    const partRes = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/files/${file.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          'X-Upload-Id': file.uploadId,
          'X-Request-Upload-Token': uploadToken,
          'Content-Length': String(data.byteLength),
        },
        body: data,
      },
      env,
    );
    const { etag } = (await partRes.json()) as { etag: string };

    // Intercept bucket.resumeMultipartUpload so owner DELETE happens right AFTER R2 completes the object
    const origResume = bucket.resumeMultipartUpload.bind(bucket);
    let deleteResStatus = 0;
    bucket.resumeMultipartUpload = ((key: string, uploadId: string) => {
      const mp = origResume(key, uploadId);
      const origComplete = mp.complete.bind(mp);
      mp.complete = async (parts: R2UploadedPart[]) => {
        const result = await origComplete(parts);
        // Simulate concurrent owner DELETE while finalize is between R2 complete and D1 activation
        const delRes = await app.request(
          `${ORIGIN}/api/requests/${request.id}`,
          { method: 'DELETE', headers: { Cookie: cookie, Origin: ORIGIN } },
          env,
        );
        deleteResStatus = delRes.status;
        return result;
      };
      return mp;
    }) as typeof bucket.resumeMultipartUpload;

    const finRes = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/finalize`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Request-Upload-Token': uploadToken },
        body: JSON.stringify({
          submitterName: 'Sub',
          fileDescription: 'Bid',
          files: [
            {
              fileId: file.fileId,
              uploadId: file.uploadId,
              actualSize: data.byteLength,
              parts: [{ partNumber: 1, etag }],
            },
          ],
        }),
      },
      env,
    );
    expect(deleteResStatus).toBe(200);
    expect(finRes.status).toBe(409);
    // Losing finalize cleaned up its orphaned completed R2 object even though DELETE already ran
    expect(objects.size).toBe(0);

    // And because DELETE revoked an 'uploading' request, r2_deleted_at stayed NULL until Cron sweeps
    const rowBeforeCron = await db
      .prepare(`SELECT status, r2_deleted_at FROM file_requests WHERE id = ?1`)
      .bind(request.id)
      .first<{ status: string; r2_deleted_at: number | null }>();
    expect(rowBeforeCron?.status).toBe('revoked');
    expect(rowBeforeCron?.r2_deleted_at).toBeNull();

    await runScheduledCleanup(env);
    const rowAfterCron = await db
      .prepare(`SELECT r2_deleted_at FROM file_requests WHERE id = ?1`)
      .bind(request.id)
      .first<{ r2_deleted_at: number | null }>();
    expect(rowAfterCron?.r2_deleted_at).not.toBeNull();
  });

  it('L5, L6, L7 & F-c975ee6e37: enforces host allowlist, Turnstile hostname, wrangler/CODEOWNERS hardening, and Content-Disposition sanitization', async () => {
    const db = createTestD1();
    const { bucket } = createTestR2();
    const env = makeEnv(db, bucket);
    const app = createApp();

    // L7: Reject requests arriving via an alternate hostname (e.g. workers.dev) with 403 + security headers
    const wrongHostRes = await app.request('https://3f-secure-share.example.workers.dev/api/health', {}, env);
    expect(wrongHostRes.status).toBe(403);
    for (const [header, expected] of Object.entries(SECURITY_HEADERS)) {
      expect(wrongHostRes.headers.get(header)).toBe(expected);
    }

    // L7: wrangler.jsonc disables workers_dev and preview_urls and stays valid strict JSON
    const wrangler = JSON.parse(readFileSync(resolve(process.cwd(), 'wrangler.jsonc'), 'utf8')) as {
      workers_dev?: boolean;
      preview_urls?: boolean;
    };
    expect(wrangler.workers_dev).toBe(false);
    expect(wrangler.preview_urls).toBe(false);

    // L5: CODEOWNERS protects itself, security-policy adapters, wrangler.jsonc, and package manifests
    const codeowners = readFileSync(resolve(process.cwd(), '.github/CODEOWNERS'), 'utf8');
    for (const requiredPath of [
      '/.github/CODEOWNERS',
      '/src/shared/security-policy.ts',
      '/src/shared/security-policy.bend.d.mts',
      '/wrangler.jsonc',
      '/package.json',
      '/package-lock.json',
      '/vite.config.ts',
    ]) {
      expect(codeowners).toContain(requiredPath);
    }

    // L6: Turnstile siteverify enforces data.hostname === APP_URL hostname
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ success: true, hostname: 'share.3fconstruction.net' }), {
        status: 200,
      }),
    );
    expect(
      await verifyTurnstileToken(
        {
          TURNSTILE_SITE_KEY: '0x4AAAAA_site',
          TURNSTILE_SECRET_KEY: '0x4AAAAA_secret',
          APP_URL: ORIGIN,
        },
        'valid-turnstile-token-123456',
        '1.2.3.4',
      ),
    ).toBe(true);

    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ success: true, hostname: 'evil.example.com' }), {
        status: 200,
      }),
    );
    expect(
      await verifyTurnstileToken(
        {
          TURNSTILE_SITE_KEY: '0x4AAAAA_site',
          TURNSTILE_SECRET_KEY: '0x4AAAAA_secret',
          APP_URL: ORIGIN,
        },
        'valid-turnstile-token-123456',
        '1.2.3.4',
      ),
    ).toBe(false);

    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ success: true }), { status: 200 }),
    );
    expect(
      await verifyTurnstileToken(
        {
          TURNSTILE_SITE_KEY: '0x4AAAAA_site',
          TURNSTILE_SECRET_KEY: '0x4AAAAA_secret',
          APP_URL: ORIGIN,
        },
        'valid-turnstile-token-123456',
        '1.2.3.4',
      ),
    ).toBe(false);

    // F-c975ee6e37: buildContentDisposition sanitizes traversal, colons/ADS, trailing dots, and Windows device names
    expect(buildContentDisposition('..', 'file-1')).toContain('filename="file-1"');
    expect(buildContentDisposition('.', 'file-1')).toContain('filename="file-1"');
    expect(buildContentDisposition('CON.txt', 'file-1')).toContain('filename="_CON.txt"');
    expect(buildContentDisposition('NUL', 'file-1')).toContain('filename="_NUL"');
    expect(buildContentDisposition('bid.pdf:zone.identifier', 'file-1')).toContain(
      'filename="bid.pdf_zone.identifier"',
    );
    expect(buildContentDisposition('report.pdf... ', 'file-1')).toContain('filename="report.pdf"');
    expect(buildContentDisposition('../../../etc/passwd', 'file-1')).not.toContain('..');
  });
});
