import { describe, expect, it } from 'vitest';
import { createApp } from '../src/worker/index';
import type { Env } from '../src/worker/env';
import { createSession, upsertUser } from '../src/worker/db/queries';
import { sha256Hex } from '../src/worker/services/crypto';
import { runScheduledCleanup } from '../src/worker/services/cleanup';
import {
  decryptChunk,
  decryptManifest,
  deriveShareKeys,
  encryptChunk,
  encryptManifest,
  generateNoncePrefix,
  generateShareKey,
  generateShareSalt,
} from '../src/client/crypto/engine';
import { toBase64Url } from '../src/shared/crypto-format';
import type { EncryptedManifest } from '../src/shared/types';
import { createTestD1 } from './helpers/mock-d1';
import { createTestR2 } from './helpers/mock-r2';

const ORIGIN = 'https://share.3fconstruction.net';

interface CapturedEmail {
  from: unknown;
  to: unknown;
  subject: string;
  text?: string;
  html?: string;
}

function makeTestEnv() {
  const db = createTestD1();
  const r2 = createTestR2();
  const sentEmails: CapturedEmail[] = [];

  const env: Env = {
    DB: db,
    FILES_BUCKET: r2.bucket,
    SEND_EMAIL: {
      async send(msg: EmailMessageBuilder) {
        sentEmails.push({
          from: msg.from,
          to: (msg as unknown as { to: unknown }).to,
          subject: msg.subject,
          text: msg.text,
          html: msg.html,
        });
        return { messageId: `msg_${sentEmails.length}` } as unknown as EmailSendResult;
      },
    } as unknown as SendEmail,
    APP_URL: ORIGIN,
    APP_NAME: '3F Secure Share',
    ALLOWED_SENDER_DOMAINS: '3fconstruction.net,monroeresidential.com',
    EMAIL_FROM_ADDRESS: 'noreply@share.3fconstruction.net',
    EMAIL_FROM_NAME: '3F Secure Share',
    MAX_SHARE_BYTES: '1073741824',
    MAX_USER_ACTIVE_BYTES: '10737418240',
    MAX_USER_ACTIVE_SHARES: '50',
    MAX_EXPIRY_DAYS: '30',
    DEFAULT_ONE_CLICK_EXPIRY_DAYS: '7',
    WORKOS_API_KEY: 'sk_test',
    WORKOS_CLIENT_ID: 'client_test',
    SESSION_SECRET: 'a'.repeat(64),
    EMAIL_HMAC_SECRET: 'b'.repeat(64),
    R2_SSEC_MASTER_KEY: 'c'.repeat(64),
  };

  return { db, r2, env, sentEmails };
}

async function seedAuthenticatedUser(
  db: D1Database,
  userId: string,
  email: string,
): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const domain = email.split('@')[1]!;
  await upsertUser(
    db,
    { id: userId, email, domain, firstName: 'Casey', lastName: 'Builder' },
    nowSec,
  );
  const rawToken = `tok_${userId}_${'x'.repeat(32)}`;
  await createSession(db, {
    idHash: await sha256Hex(rawToken),
    userId,
    clientType: 'web',
    absoluteExpiresAt: nowSec + 3600,
    expiresAt: nowSec + 3600,
    nowSec,
    userAgent: 'vitest',
  });
  return `__Host-session=${rawToken}`;
}

function extractCookie(setCookie: string | null, name: string): string {
  if (!setCookie) throw new Error(`Missing Set-Cookie for ${name}`);
  const m = new RegExp(`(?:^|,\\s*)${name}=([^;]+)`).exec(setCookie);
  if (!m?.[1]) throw new Error(`Cookie ${name} not found in ${setCookie}`);
  return `${name}=${m[1]}`;
}

async function uploadE2eeShare(params: {
  app: ReturnType<typeof createApp>;
  env: Env;
  sessionCookie: string;
  accessMode: 'unprotected' | 'password' | 'email_otp' | 'email_otp_and_password';
  maxDownloads: number | null;
  password?: string;
  recipients?: string[];
  notifyOnDownload?: boolean;
  plaintext: Uint8Array;
  notifyRecipients?: { enabled: boolean; shareUrl?: string; emails?: string[] };
}) {
  const urlKey = generateShareKey();
  const shareSalt = generateShareSalt();
  const noncePrefix = generateNoncePrefix();
  const keys = await deriveShareKeys({
    urlKey,
    shareSalt,
    password: params.password,
    pbkdf2Iterations: params.password ? 1000 : undefined,
  });

  const expectedCiphertextSize = params.plaintext.byteLength + 16;
  const createRes = await params.app.request(
    `${ORIGIN}/api/shares`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: ORIGIN,
        Cookie: params.sessionCookie,
      },
      body: JSON.stringify({
        accessMode: params.accessMode,
        expiresInSeconds: 3600,
        maxDownloads: params.maxDownloads,
        shareSaltB64: toBase64Url(shareSalt),
        passwordVerifierB64: params.password ? keys.authKeyB64 : undefined,
        recipients: params.recipients,
        notifyOnDownload: params.notifyOnDownload ?? false,
        senderLabel: 'Permit Package',
        files: [
          {
            fileIndex: 0,
            expectedCiphertextSize,
            chunkCount: 1,
          },
        ],
      }),
    },
    params.env,
  );
  expect(createRes.status).toBe(201);
  const created = (await createRes.json()) as {
    shareId: string;
    files: Array<{ fileId: string; fileIndex: number; uploadId: string }>;
  };
  const fileMeta = created.files[0]!;

  // Encrypt client-side using STREAM AEAD
  const fileKey = await keys.deriveFileKey(0);
  const ciphertext = await encryptChunk({
    fileKey,
    shareId: created.shareId,
    fileIndex: 0,
    chunkIndex: 0,
    isLast: true,
    noncePrefix,
    plaintext: params.plaintext,
  });

  // Upload encrypted part
  const partRes = await params.app.request(
    `${ORIGIN}/api/shares/${created.shareId}/files/${fileMeta.fileId}/parts/1`,
    {
      method: 'PUT',
      headers: {
        Origin: ORIGIN,
        Cookie: params.sessionCookie,
        'X-Upload-Id': fileMeta.uploadId,
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(ciphertext.byteLength),
      },
      body: ciphertext,
    },
    params.env,
  );
  expect(partRes.status).toBe(200);
  const partJson = (await partRes.json()) as { partNumber: number; etag: string };

  // Encrypt manifest & finalize
  const manifest: EncryptedManifest = {
    version: 1,
    title: 'Oakridge Plans',
    createdAt: new Date().toISOString(),
    frameSize: 4 * 1024 * 1024,
    files: [
      {
        index: 0,
        id: fileMeta.fileId,
        name: 'oakridge.pdf',
        mimeType: 'application/pdf',
        plaintextSize: params.plaintext.byteLength,
        ciphertextSize: ciphertext.byteLength,
        chunkCount: 1,
        noncePrefixB64: toBase64Url(noncePrefix),
      },
    ],
  };
  const encManifest = await encryptManifest(keys.metaKey, created.shareId, manifest);

  const finalizeRes = await params.app.request(
    `${ORIGIN}/api/shares/${created.shareId}/finalize`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: ORIGIN,
        Cookie: params.sessionCookie,
      },
      body: JSON.stringify({
        manifestIvB64: encManifest.manifestIvB64,
        manifestCiphertextB64: encManifest.manifestCiphertextB64,
        files: [
          {
            fileId: fileMeta.fileId,
            uploadId: fileMeta.uploadId,
            ciphertextSize: ciphertext.byteLength,
            chunkCount: 1,
            parts: [{ partNumber: partJson.partNumber, etag: partJson.etag }],
          },
        ],
        notifyRecipients: params.notifyRecipients
          ? {
              ...params.notifyRecipients,
              shareUrl:
                params.notifyRecipients.shareUrl ??
                `${ORIGIN}/s/${created.shareId}#${toBase64Url(urlKey)}`,
            }
          : undefined,
      }),
    },
    params.env,
  );

  return {
    shareId: created.shareId,
    fileId: fileMeta.fileId,
    urlKey,
    shareSalt,
    noncePrefix,
    keys,
    finalizeRes,
  };
}

describe('Shares API, R2 SSE-C, One-Click burn, Password Lockout, Email OTP & Cron Cleanup', () => {
  it('completes E2EE One-Click share with Safe-Links immunity, Range streaming, SSE-C, immediate burn, and download receipt', async () => {
    const { db, r2, env, sentEmails } = makeTestEnv();
    const app = createApp();
    const sessionCookie = await seedAuthenticatedUser(db, 'u_casey', 'casey@3fconstruction.net');
    const plaintext = new TextEncoder().encode('Top-secret structural blueprint PDF bytes!');

    const uploaded = await uploadE2eeShare({
      app,
      env,
      sessionCookie,
      accessMode: 'unprotected',
      maxDownloads: 1,
      notifyOnDownload: true,
      plaintext,
    });
    expect(uploaded.finalizeRes.status).toBe(200);
    expect(r2.objects.size).toBe(1);

    // Safe Links / email scanner hits GET /info 5 times -> MUST NOT burn the one-click share!
    for (let i = 0; i < 5; i++) {
      const infoRes = await app.request(
        `${ORIGIN}/api/public/shares/${uploaded.shareId}/info`,
        {},
        env,
      );
      expect(infoRes.status).toBe(200);
      const info = (await infoRes.json()) as { isOneClick: boolean; downloadsRemaining: number };
      expect(info.isOneClick).toBe(true);
      expect(info.downloadsRemaining).toBe(1);
    }

    // 1st POST /grant succeeds and issues __Host-dl_grant cookie
    const grantRes = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/grant`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
        body: '{}',
      },
      env,
    );
    expect(grantRes.status).toBe(200);
    const grantCookie = extractCookie(
      grantRes.headers.get('Set-Cookie'),
      `__Host-dl_g_${uploaded.shareId}`,
    );
    const grantBody = (await grantRes.json()) as {
      manifestIvB64: string;
      manifestCiphertextB64: string;
      files: Array<{ id: string }>;
    };

    // 2nd POST /grant immediately returns 410 Gone (atomic one-click reservation!)
    const secondGrant = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/grant`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
        body: '{}',
      },
      env,
    );
    expect(secondGrant.status).toBe(410);

    // Decrypt manifest client-side
    const decManifest = await decryptManifest(
      uploaded.keys.metaKey,
      uploaded.shareId,
      grantBody.manifestIvB64,
      grantBody.manifestCiphertextB64,
    );
    expect(decManifest.files[0]?.name).toBe('oakridge.pdf');

    // Verify Range streaming (206 Partial Content) + full stream + client decryption
    const rangeRes = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/files/${uploaded.fileId}/stream`,
      { headers: { Cookie: grantCookie, Range: 'bytes=0-15' } },
      env,
    );
    expect(rangeRes.status).toBe(206);
    expect(rangeRes.headers.get('Content-Range')).toMatch(/^bytes 0-15\//);

    const streamRes = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/files/${uploaded.fileId}/stream`,
      { headers: { Cookie: grantCookie } },
      env,
    );
    expect(streamRes.status).toBe(200);
    const downloadedCipher = new Uint8Array(await streamRes.arrayBuffer());
    const decrypted = await decryptChunk({
      fileKey: await uploaded.keys.deriveFileKey(0),
      shareId: uploaded.shareId,
      fileIndex: 0,
      chunkIndex: 0,
      isLast: true,
      noncePrefix: uploaded.noncePrefix,
      ciphertext: downloadedCipher,
    });
    expect(decrypted).toEqual(plaintext);

    // Complete download -> immediately deletes R2 object & emails download receipt to owner!
    const completeRes = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/complete`,
      { method: 'POST', headers: { Origin: ORIGIN, Cookie: grantCookie } },
      env,
    );
    expect(completeRes.status).toBe(200);
    expect(((await completeRes.json()) as { burned: boolean }).burned).toBe(true);
    expect(r2.objects.size).toBe(0);
    expect(sentEmails.length).toBe(1);
    expect(sentEmails[0]?.to).toBe('casey@3fconstruction.net');
    expect(sentEmails[0]?.subject).toContain('was downloaded');
  });

  it('enforces Email OTP anti-enumeration, single-use verification, domain rules, and phishing-relay guards', async () => {
    const { db, env, sentEmails } = makeTestEnv();
    const app = createApp();
    const sessionCookie = await seedAuthenticatedUser(db, 'u_monroe', 'alex@monroeresidential.com');
    const plaintext = new TextEncoder().encode('Confidential subcontractor bid sheet');

    // Attempt phishing-relay shareUrl on finalize -> rejected
    const badNotify = await uploadE2eeShare({
      app,
      env,
      sessionCookie,
      accessMode: 'email_otp',
      maxDownloads: 5,
      recipients: ['client@partner.com', '@trusted-arch.com'],
      plaintext,
      notifyRecipients: {
        enabled: true,
        shareUrl: 'https://evil.example/s/phish',
        emails: ['client@partner.com'],
      },
    });
    expect(badNotify.finalizeRes.status).toBe(400);

    // Valid email-gated share
    const uploaded = await uploadE2eeShare({
      app,
      env,
      sessionCookie,
      accessMode: 'email_otp',
      maxDownloads: 5,
      recipients: ['client@partner.com', '@trusted-arch.com'],
      plaintext,
    });
    expect(uploaded.finalizeRes.status).toBe(200);

    // Cannot grant before email verification
    const unauthGrant = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/grant`,
      { method: 'POST', headers: { Origin: ORIGIN, 'Content-Type': 'application/json' }, body: '{}' },
      env,
    );
    expect(unauthGrant.status).toBe(401);

    // Unauthorized email gets identical 200 anti-enumeration response & sends 0 emails
    const wrongOtpReq = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/otp/request`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'attacker@evil.com' }),
      },
      env,
    );
    expect(wrongOtpReq.status).toBe(200);
    expect(sentEmails.length).toBe(0);

    // Authorized @domain recipient receives 6-digit OTP via Cloudflare Email Service
    const okOtpReq = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/otp/request`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'engineer@trusted-arch.com' }),
      },
      env,
    );
    expect(okOtpReq.status).toBe(200);
    expect(sentEmails.length).toBe(1);
    const codeMatch = /\b(\d{6})\b/.exec(sentEmails[0]!.text ?? '');
    expect(codeMatch?.[1]).toBeTruthy();
    const otpCode = codeMatch![1]!;

    // Wrong OTP fails
    const badVerify = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/otp/verify`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'engineer@trusted-arch.com', code: '000000' === otpCode ? '111111' : '000000' }),
      },
      env,
    );
    expect(badVerify.status).toBe(401);

    // Valid OTP succeeds and issues __Host-email_verified cookie
    const okVerify = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/otp/verify`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'engineer@trusted-arch.com', code: otpCode }),
      },
      env,
    );
    expect(okVerify.status).toBe(200);
    const emailCookie = extractCookie(
      okVerify.headers.get('Set-Cookie'),
      `__Host-email_v_${uploaded.shareId}`,
    );

    // Replaying the same OTP fails
    const replayOtp = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/otp/verify`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'engineer@trusted-arch.com', code: otpCode }),
      },
      env,
    );
    expect(replayOtp.status).toBe(401);

    // Now /grant succeeds with the email_verified cookie
    const grantRes = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/grant`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'Content-Type': 'application/json', Cookie: emailCookie },
        body: '{}',
      },
      env,
    );
    expect(grantRes.status).toBe(200);
  });

  it('enforces password verification, soft lockouts, permanent lockout alert, revocation, and Cron cleanup', async () => {
    const { db, r2, env, sentEmails } = makeTestEnv();
    const app = createApp();
    const sessionA = await seedAuthenticatedUser(db, 'u_a', 'a@3fconstruction.net');
    const sessionB = await seedAuthenticatedUser(db, 'u_b', 'b@monroeresidential.com');
    const plaintext = new TextEncoder().encode('Locked contract bytes');

    const uploaded = await uploadE2eeShare({
      app,
      env,
      sessionCookie: sessionA,
      accessMode: 'password',
      maxDownloads: 3,
      password: 'SuperSecretPassword!99',
      plaintext,
    });
    expect(uploaded.finalizeRes.status).toBe(200);

    // User B cannot inspect or revoke User A's share
    const bGet = await app.request(
      `${ORIGIN}/api/shares/${uploaded.shareId}`,
      { headers: { Cookie: sessionB } },
      env,
    );
    expect(bGet.status).toBe(404);

    // Wrong password attempts trigger 401 then 429 soft lock on 5th failure
    const wrongAuthB64 = toBase64Url(new Uint8Array(32).fill(5));
    for (let i = 1; i <= 4; i++) {
      const res = await app.request(
        `${ORIGIN}/api/public/shares/${uploaded.shareId}/grant`,
        {
          method: 'POST',
          headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
          body: JSON.stringify({ authKeyB64: wrongAuthB64 }),
        },
        env,
      );
      expect(res.status).toBe(401);
    }
    const fifth = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/grant`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ authKeyB64: wrongAuthB64 }),
      },
      env,
    );
    expect(fifth.status).toBe(429);
    expect(fifth.headers.get('Retry-After')).toBeTruthy();

    // Clear soft-lock timer and verify 20th failure permanently locks & emails owner
    await db
      .prepare(`UPDATE shares SET failed_auth_attempts = 19, locked_until = NULL WHERE id = ?1`)
      .bind(uploaded.shareId)
      .run();
    const twentieth = await app.request(
      `${ORIGIN}/api/public/shares/${uploaded.shareId}/grant`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ authKeyB64: wrongAuthB64 }),
      },
      env,
    );
    expect(twentieth.status).toBe(423);
    expect(sentEmails.some((e) => e.subject.includes('automatically locked'))).toBe(true);

    // Cron cleanup MUST NOT purge a locked share before expiry (M2: prevents unauthenticated destruction)
    const lockedSummary = await runScheduledCleanup(env);
    expect(lockedSummary.sharesPurged).toBe(0);
    expect(r2.objects.size).toBe(1);

    // Owner can unlock a locked share via PATCH { unlock: true }
    const unlockRes = await app.request(
      `${ORIGIN}/api/shares/${uploaded.shareId}`,
      {
        method: 'PATCH',
        headers: { Origin: ORIGIN, Cookie: sessionA, 'Content-Type': 'application/json' },
        body: JSON.stringify({ unlock: true }),
      },
      env,
    );
    expect(unlockRes.status).toBe(200);
    expect(((await unlockRes.json()) as { status: string }).status).toBe('active');

    // Once expired, Cron marks it expired and purges R2 objects
    await db
      .prepare(`UPDATE shares SET expires_at = ?2 WHERE id = ?1`)
      .bind(uploaded.shareId, Math.floor(Date.now() / 1000) - 60)
      .run();
    const expiredSummary = await runScheduledCleanup(env);
    expect(expiredSummary.expiredMarked).toBe(1);
    expect(expiredSummary.sharesPurged).toBe(1);
    expect(r2.objects.size).toBe(0);

    // Test immediate owner Kill Switch revoke on a fresh active share
    const activeShare = await uploadE2eeShare({
      app,
      env,
      sessionCookie: sessionA,
      accessMode: 'unprotected',
      maxDownloads: 5,
      plaintext,
    });
    expect(r2.objects.size).toBe(1);

    const revokeRes = await app.request(
      `${ORIGIN}/api/shares/${activeShare.shareId}`,
      { method: 'DELETE', headers: { Origin: ORIGIN, Cookie: sessionA } },
      env,
    );
    expect(revokeRes.status).toBe(200);
    expect(r2.objects.size).toBe(0);

    const infoAfterRevoke = await app.request(
      `${ORIGIN}/api/public/shares/${activeShare.shareId}/info`,
      {},
      env,
    );
    expect(infoAfterRevoke.status).toBe(410);
  });

  it('prevents concurrent password bursts, OTP send bursts, stale OTP revival, and userinfo URL spoofing', async () => {
    const { db, env, sentEmails } = makeTestEnv();
    const app = createApp();
    const sessionA = await seedAuthenticatedUser(db, 'u_burst', 'burst@3fconstruction.net');
    const plaintext = new TextEncoder().encode('Burst resistance test payload');

    // 1. Userinfo spoofed shareUrl must be rejected
    const spoofed = await uploadE2eeShare({
      app,
      env,
      sessionCookie: sessionA,
      accessMode: 'unprotected',
      maxDownloads: 5,
      plaintext,
      notifyRecipients: {
        enabled: true,
        shareUrl: 'https://login.microsoftonline.com@share.3fconstruction.net/s/fake',
        emails: ['victim@example.com'],
      },
    });
    expect(spoofed.finalizeRes.status).toBe(400);

    // 2. Concurrent password burst (15 parallel wrong guesses): at most 5 get 401/429 slot, rest blocked
    const pwdShare = await uploadE2eeShare({
      app,
      env,
      sessionCookie: sessionA,
      accessMode: 'password',
      maxDownloads: 5,
      password: 'RealPassword#123',
      plaintext,
    });
    expect(pwdShare.finalizeRes.status).toBe(200);

    const wrongAuth = toBase64Url(new Uint8Array(32).fill(11));
    const pwdBurst = await Promise.all(
      Array.from({ length: 15 }, () =>
        app.request(
          `${ORIGIN}/api/public/shares/${pwdShare.shareId}/grant`,
          {
            method: 'POST',
            headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
            body: JSON.stringify({ authKeyB64: wrongAuth }),
          },
          env,
        ),
      ),
    );
    const status401s = pwdBurst.filter((r) => r.status === 401).length;
    const status429s = pwdBurst.filter((r) => r.status === 429).length;
    expect(status401s).toBe(4);
    expect(status429s).toBe(11);

    // 3. Concurrent OTP burst (10 parallel requests) capped atomically at 3 emails + stale OTP invalidation
    const otpShare = await uploadE2eeShare({
      app,
      env,
      sessionCookie: sessionA,
      accessMode: 'email_otp',
      maxDownloads: 5,
      recipients: ['bob@partner.com'],
      plaintext,
    });
    expect(otpShare.finalizeRes.status).toBe(200);

    await Promise.all(
      Array.from({ length: 10 }, () =>
        app.request(
          `${ORIGIN}/api/public/shares/${otpShare.shareId}/otp/request`,
          {
            method: 'POST',
            headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'bob@partner.com' }),
          },
          env,
        ),
      ),
    );
    expect(sentEmails.length).toBe(3);

    // Verify first OTP code is invalidated by newer codes
    const firstCode = /\b(\d{6})\b/.exec(sentEmails[0]!.text ?? '')![1]!;
    const latestCode = /\b(\d{6})\b/.exec(sentEmails[2]!.text ?? '')![1]!;
    if (firstCode !== latestCode) {
      const oldVerify = await app.request(
        `${ORIGIN}/api/public/shares/${otpShare.shareId}/otp/verify`,
        {
          method: 'POST',
          headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'bob@partner.com', code: firstCode }),
        },
        env,
      );
      expect(oldVerify.status).toBe(401);
    }
  });

  it('isolates per-share download cookies, reports notifyFailedCount, and preserves terminal share status on DELETE', async () => {
    const { db, env } = makeTestEnv();
    // Simulate missing SEND_EMAIL binding so invite reports notifyFailedCount
    const envNoEmail: Env = { ...env, SEND_EMAIL: undefined };
    const app = createApp();
    const sessionA = await seedAuthenticatedUser(db, 'u_iso', 'iso@3fconstruction.net');
    const pt = new TextEncoder().encode('Isolation payload');

    const share1 = await uploadE2eeShare({
      app,
      env: envNoEmail,
      sessionCookie: sessionA,
      accessMode: 'unprotected',
      maxDownloads: 1,
      plaintext: pt,
    });
    const share2 = await uploadE2eeShare({
      app,
      env: envNoEmail,
      sessionCookie: sessionA,
      accessMode: 'unprotected',
      maxDownloads: 2,
      plaintext: pt,
    });

    // Two concurrent grants in the same browser get distinct per-share cookie names
    const g1 = await app.request(
      `${ORIGIN}/api/public/shares/${share1.shareId}/grant`,
      { method: 'POST', headers: { Origin: ORIGIN, 'Content-Type': 'application/json' }, body: '{}' },
      envNoEmail,
    );
    const g2 = await app.request(
      `${ORIGIN}/api/public/shares/${share2.shareId}/grant`,
      { method: 'POST', headers: { Origin: ORIGIN, 'Content-Type': 'application/json' }, body: '{}' },
      envNoEmail,
    );
    const cookie1 = extractCookie(g1.headers.get('Set-Cookie'), `__Host-dl_g_${share1.shareId}`);
    const cookie2 = extractCookie(g2.headers.get('Set-Cookie'), `__Host-dl_g_${share2.shareId}`);
    expect(cookie1.split('=')[0]).not.toBe(cookie2.split('=')[0]);

    // Both stream cleanly when both cookies are present
    const combinedCookies = `${cookie1}; ${cookie2}`;
    const s1 = await app.request(
      `${ORIGIN}/api/public/shares/${share1.shareId}/files/${share1.fileId}/stream`,
      { headers: { Cookie: combinedCookies } },
      envNoEmail,
    );
    const s2 = await app.request(
      `${ORIGIN}/api/public/shares/${share2.shareId}/files/${share2.fileId}/stream`,
      { headers: { Cookie: combinedCookies } },
      envNoEmail,
    );
    expect(s1.status).toBe(200);
    expect(s2.status).toBe(200);

    // Burn share1 via /complete, then verify DELETE preserves 'exhausted' instead of overwriting to 'revoked'
    await app.request(
      `${ORIGIN}/api/public/shares/${share1.shareId}/complete`,
      { method: 'POST', headers: { Origin: ORIGIN, Cookie: combinedCookies } },
      envNoEmail,
    );
    const delExhausted = await app.request(
      `${ORIGIN}/api/shares/${share1.shareId}`,
      { method: 'DELETE', headers: { Origin: ORIGIN, Cookie: sessionA } },
      envNoEmail,
    );
    expect(delExhausted.status).toBe(200);
    expect(((await delExhausted.json()) as { status: string }).status).toBe('exhausted');

    // Verify DELETE on an already-abandoned share keeps 'abandoned' and writes no spurious share_revoked audit
    await db
      .prepare(`UPDATE shares SET status = 'abandoned', r2_deleted_at = NULL WHERE id = ?1`)
      .bind(share2.shareId)
      .run();
    const delAbandoned = await app.request(
      `${ORIGIN}/api/shares/${share2.shareId}`,
      { method: 'DELETE', headers: { Origin: ORIGIN, Cookie: sessionA } },
      envNoEmail,
    );
    expect(delAbandoned.status).toBe(200);
    expect(((await delAbandoned.json()) as { status: string }).status).toBe('abandoned');
    const revokedAudit = await db
      .prepare(`SELECT 1 FROM audit_logs WHERE share_id = ?1 AND event = 'share_revoked'`)
      .bind(share2.shareId)
      .first();
    expect(revokedAudit).toBeNull();

    // Verify notifyFailedCount === 1 when SEND_EMAIL is unavailable and an invite email is requested
    const urlKey3 = generateShareKey();
    const salt3 = generateShareSalt();
    const prefix3 = generateNoncePrefix();
    const keys3 = await deriveShareKeys({ urlKey: urlKey3, shareSalt: salt3 });
    const createRes3 = await app.request(
      `${ORIGIN}/api/shares`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN, Cookie: sessionA },
        body: JSON.stringify({
          accessMode: 'email_otp',
          recipients: ['recipient@partner.com'],
          expiresInSeconds: 3600,
          maxDownloads: 5,
          shareSaltB64: toBase64Url(salt3),
          files: [{ fileIndex: 0, expectedCiphertextSize: pt.byteLength + 16, chunkCount: 1 }],
        }),
      },
      envNoEmail,
    );
    const created3 = (await createRes3.json()) as {
      shareId: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const ct3 = await encryptChunk({
      fileKey: await keys3.deriveFileKey(0),
      shareId: created3.shareId,
      fileIndex: 0,
      chunkIndex: 0,
      isLast: true,
      noncePrefix: prefix3,
      plaintext: pt,
    });
    const part3 = await app.request(
      `${ORIGIN}/api/shares/${created3.shareId}/files/${created3.files[0]!.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          Cookie: sessionA,
          'X-Upload-Id': created3.files[0]!.uploadId,
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(ct3.byteLength),
        },
        body: ct3,
      },
      envNoEmail,
    );
    const part3Json = (await part3.json()) as { partNumber: number; etag: string };
    const encM3 = await encryptManifest(keys3.metaKey, created3.shareId, {
      version: 1,
      createdAt: new Date().toISOString(),
      frameSize: 4 * 1024 * 1024,
      files: [
        {
          index: 0,
          id: created3.files[0]!.fileId,
          name: 'test.bin',
          mimeType: 'application/octet-stream',
          plaintextSize: pt.byteLength,
          ciphertextSize: ct3.byteLength,
          chunkCount: 1,
          noncePrefixB64: toBase64Url(prefix3),
        },
      ],
    });
    const fin3 = await app.request(
      `${ORIGIN}/api/shares/${created3.shareId}/finalize`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN, Cookie: sessionA },
        body: JSON.stringify({
          manifestIvB64: encM3.manifestIvB64,
          manifestCiphertextB64: encM3.manifestCiphertextB64,
          files: [
            {
              fileId: created3.files[0]!.fileId,
              uploadId: created3.files[0]!.uploadId,
              ciphertextSize: ct3.byteLength,
              chunkCount: 1,
              parts: [part3Json],
            },
          ],
          notifyRecipients: {
            enabled: true,
            shareUrl: `${ORIGIN}/s/${created3.shareId}#${toBase64Url(urlKey3)}`,
            emails: ['recipient@partner.com'],
          },
        }),
      },
      envNoEmail,
    );
    expect(fin3.status).toBe(200);
    const finBody = (await fin3.json()) as {
      notifiedCount: number;
      notifyFailedCount: number;
    };
    expect(finBody.notifiedCount).toBe(0);
    expect(finBody.notifyFailedCount).toBe(1);
  });

  it('retries transient R2 multipart.complete failures during share finalization', async () => {
    const { db, r2, env } = makeTestEnv();
    const origResume = r2.bucket.resumeMultipartUpload.bind(r2.bucket);
    let completeAttempts = 0;
    r2.bucket.resumeMultipartUpload = ((key: string, uploadId: string) => {
      const mp = origResume(key, uploadId);
      const origComplete = mp.complete.bind(mp);
      mp.complete = async (parts: R2UploadedPart[]) => {
        completeAttempts++;
        if (completeAttempts === 1) {
          throw new Error('R2 transient 10001 Internal Error');
        }
        return origComplete(parts);
      };
      return mp;
    }) as typeof r2.bucket.resumeMultipartUpload;

    const app = createApp();
    const sessionCookie = await seedAuthenticatedUser(db, 'user_retry', 'retry@3fconstruction.net');
    const uploaded = await uploadE2eeShare({
      app,
      env,
      sessionCookie,
      accessMode: 'unprotected',
      maxDownloads: 1,
      plaintext: new TextEncoder().encode('Transient R2 complete retry test'),
    });

    expect(completeAttempts).toBe(2);
    expect(uploaded.shareId).toBeTruthy();
  });

  it('rejects notifyRecipients on unprotected shares, aborts partial-finalize multiparts, and purges abandoned shares in cron', async () => {
    const { db, r2, env } = makeTestEnv();
    const app = createApp();
    const sessionCookie = await seedAuthenticatedUser(db, 'u_audit', 'audit@3fconstruction.net');
    const pt = new TextEncoder().encode('Security audit regression payload');

    // 1. notifyRecipients rejected on unprotected share
    const unprotectedNotify = await uploadE2eeShare({
      app,
      env,
      sessionCookie,
      accessMode: 'unprotected',
      maxDownloads: 5,
      plaintext: pt,
      notifyRecipients: {
        enabled: true,
        shareUrl: `${ORIGIN}/s/placeholder`,
        emails: ['external@example.com'],
      },
    });
    expect(unprotectedNotify.finalizeRes.status).toBe(400);

    // 2. Multi-file partial finalize failure aborts remaining R2 multipart uploads
    const salt = generateShareSalt();
    const createRes = await app.request(
      `${ORIGIN}/api/shares`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN, Cookie: sessionCookie },
        body: JSON.stringify({
          accessMode: 'unprotected',
          expiresInSeconds: 3600,
          maxDownloads: 5,
          shareSaltB64: toBase64Url(salt),
          files: [
            { fileIndex: 0, expectedCiphertextSize: 32, chunkCount: 1 },
            { fileIndex: 1, expectedCiphertextSize: 32, chunkCount: 1 },
          ],
        }),
      },
      env,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      shareId: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const [f0, f1] = created.files;
    const part0Res = await app.request(
      `${ORIGIN}/api/shares/${created.shareId}/files/${f0!.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          Cookie: sessionCookie,
          'X-Upload-Id': f0!.uploadId,
          'Content-Length': '32',
        },
        body: new Uint8Array(32),
      },
      env,
    );
    const part0 = (await part0Res.json()) as { partNumber: number; etag: string };
    await app.request(
      `${ORIGIN}/api/shares/${created.shareId}/files/${f1!.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          Cookie: sessionCookie,
          'X-Upload-Id': f1!.uploadId,
          'Content-Length': '32',
        },
        body: new Uint8Array(32),
      },
      env,
    );

    const failFin = await app.request(
      `${ORIGIN}/api/shares/${created.shareId}/finalize`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN, Cookie: sessionCookie },
        body: JSON.stringify({
          manifestIvB64: toBase64Url(new Uint8Array(12)),
          manifestCiphertextB64: toBase64Url(new Uint8Array(32)),
          files: [
            {
              fileId: f0!.fileId,
              uploadId: f0!.uploadId,
              ciphertextSize: 32,
              chunkCount: 1,
              parts: [part0],
            },
            {
              fileId: f1!.fileId,
              uploadId: f1!.uploadId,
              ciphertextSize: 32,
              chunkCount: 1,
              parts: [{ partNumber: 2, etag: 'missing-part-etag' }],
            },
          ],
        }),
      },
      env,
    );
    expect(failFin.status).toBe(500);
    expect(
      [...r2.activeMultiparts.values()].filter((mp) => mp.key.includes(created.shareId)),
    ).toHaveLength(0);
    expect(r2.objects.size).toBe(0);

    // 3. Cron purges abandoned shares with r2_deleted_at IS NULL
    await db
      .prepare(`UPDATE shares SET r2_deleted_at = NULL WHERE id = ?1`)
      .bind(created.shareId)
      .run();
    const summary = await runScheduledCleanup(env);
    expect(summary.sharesPurged).toBeGreaterThanOrEqual(1);
    const afterCron = await db
      .prepare(`SELECT r2_deleted_at FROM shares WHERE id = ?1`)
      .bind(created.shareId)
      .first<{ r2_deleted_at: number | null }>();
    expect(afterCron?.r2_deleted_at).not.toBeNull();

    // 4. Hourly share-notify cap skips emails without failing share activation (L3)
    const nowSec = Math.floor(Date.now() / 1000);
    for (let i = 0; i < 25; i++) {
      await db
        .prepare(
          `INSERT INTO audit_logs (share_id, actor_type, actor_id, event, created_at)
           VALUES ('prior', 'sender', 'u_audit', 'share_invites_sent', ?1)`,
        )
        .bind(nowSec)
        .run();
    }
    const cappedShare = await uploadE2eeShare({
      app,
      env,
      sessionCookie,
      accessMode: 'email_otp',
      recipients: ['client@example.com'],
      maxDownloads: 3,
      plaintext: pt,
      notifyRecipients: {
        enabled: true,
        emails: ['client@example.com'],
      },
    });
    expect(cappedShare.finalizeRes.status).toBe(200);
    const cappedJson = (await cappedShare.finalizeRes.json()) as {
      status: string;
      notifiedCount: number;
      notifyFailedCount: number;
      notifyRateLimited?: boolean;
    };
    expect(cappedJson.status).toBe('active');
    expect(cappedJson.notifiedCount).toBe(0);
    expect(cappedJson.notifyFailedCount).toBe(1);
    expect(cappedJson.notifyRateLimited).toBe(true);

    // 5. Public share JSON endpoints enforce strict 4 KiB streaming body cap (L5)
    const bigPayload = JSON.stringify({ email: 'a@b.com', pad: 'x'.repeat(5000) });
    for (const ep of ['otp/request', 'otp/verify', 'grant']) {
      const bigRes = await app.request(
        `${ORIGIN}/api/public/shares/${cappedShare.shareId}/${ep}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
          body: bigPayload,
        },
        env,
      );
      expect(bigRes.status).toBe(413);
    }
  });
});
