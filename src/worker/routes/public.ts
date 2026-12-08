import { Hono } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { z } from 'zod';
import {
  DOWNLOAD_GRANT_TTL_SECONDS,
  EMAIL_VERIFIED_COOKIE_TTL_SECONDS,
  OTP_MAX_ATTEMPTS,
  OTP_TTL_SECONDS,
  PASSWORD_MAX_FAILED_ATTEMPTS,
  PASSWORD_SOFT_LOCK_SECONDS,
  PASSWORD_SOFT_LOCK_THRESHOLD,
  SHARE_KEY_BYTES,
} from '../../shared/constants';
import { fromBase64Url } from '../../shared/crypto-format';
import {
  StrictEmailSchema,
  type AccessMode,
  type PublicShareInfo,
  type ShareStatus,
} from '../../shared/types';
import { requireHexSecret, type Env } from '../env';
import { insertAuditLog } from '../db/queries';
import {
  getCookieName,
  isHttpsOrigin,
  verifyCsrfOrigin,
} from '../middleware/auth';
import {
  getClientIp,
  normalizeIpForRateLimit,
  rateLimitMiddleware,
} from '../middleware/security';
import {
  computeEmailHmac,
  computeIpHash,
  computeOtpHmac,
  maskRecipientHint,
  openCookiePayload,
  randomBase64Url,
  randomNumericOtp,
  sealCookiePayload,
  sha256Hex,
  timingSafeEqualStrings,
} from '../services/crypto';
import {
  sendDownloadReceiptEmail,
  sendLockoutAlertEmail,
  sendOtpEmail,
} from '../services/email';
import { deleteShareObjects, getEncryptedObject } from '../services/r2';
import { verifyTurnstileToken } from '../services/turnstile';

const EMAIL_VERIFIED_COOKIE_PURPOSE = 'email-verified-v1';
const OTP_COOLDOWN_WINDOW_SECONDS = 15 * 60;
const OTP_MAX_SENDS_PER_WINDOW = 3;

interface EmailVerifiedCookiePayload {
  shareId: string;
  emailHmac: string;
  maskedEmail: string;
  exp: number;
}

interface PublicShareRow {
  id: string;
  owner_email: string;
  status: ShareStatus;
  expires_at: number;
  max_downloads: number | null;
  downloads_used: number;
  access_mode: AccessMode;
  password_verifier_hash: string | null;
  failed_auth_attempts: number;
  locked_until: number | null;
  crypto_version: number;
  share_salt_b64: string;
  manifest_iv_b64: string | null;
  manifest_ciphertext_b64: string | null;
  sender_label: string | null;
  file_count: number;
  total_ciphertext_bytes: number;
  notify_on_download: number;
}

const OtpRequestSchema = z.object({
  email: StrictEmailSchema,
  turnstileToken: z.string().max(4096).optional(),
});

const OtpVerifySchema = z.object({
  email: StrictEmailSchema,
  code: z.string().trim().regex(/^\d{6}$/, 'Verification code must be 6 digits'),
});

const GrantRequestSchema = z.object({
  authKeyB64: z
    .string()
    .max(64)
    .refine(
      (val) => {
        try {
          return fromBase64Url(val).byteLength === SHARE_KEY_BYTES;
        } catch {
          return false;
        }
      },
      { message: 'Invalid authKeyB64' },
    )
    .optional(),
  turnstileToken: z.string().max(4096).optional(),
});

function parseSingleByteRange(
  rangeHeader: string,
  totalSize: number,
): { offset: number; length: number; end: number } | 'invalid' {
  const match = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
  if (!match) return 'invalid';
  const [, startStr, endStr] = match;
  if (!startStr && !endStr) return 'invalid';

  let start: number;
  let end: number;
  if (!startStr && endStr) {
    // Suffix range: bytes=-500
    const suffix = Number.parseInt(endStr, 10);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return 'invalid';
    start = Math.max(0, totalSize - suffix);
    end = totalSize - 1;
  } else {
    start = Number.parseInt(startStr!, 10);
    end = endStr ? Number.parseInt(endStr, 10) : totalSize - 1;
  }

  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(end) ||
    start < 0 ||
    start >= totalSize ||
    end < start
  ) {
    return 'invalid';
  }
  const clampedEnd = Math.min(end, totalSize - 1);
  return { offset: start, length: clampedEnd - start + 1, end: clampedEnd };
}

export function createPublicShareRoutes() {
  const routes = new Hono<{ Bindings: Env }>();

  routes.use('/:id/otp/*', rateLimitMiddleware((env) => env.RL_OTP, 'pub-otp'));
  routes.use('/:id/grant', rateLimitMiddleware((env) => env.RL_GRANT, 'pub-grant'));

  // Enforce same-origin CSRF check on all state-changing public POST endpoints
  routes.use('*', async (c, next) => {
    if (c.req.method === 'POST' && !verifyCsrfOrigin(c.req.raw, c.env.APP_URL)) {
      return c.json({ error: 'Invalid request origin' }, 403);
    }
    await next();
  });

  // Safe-Links / scanner-immune read-only share status check (NEVER burns one-click shares!)
  routes.get('/:id/info', async (c) => {
    const shareId = c.req.param('id');
    const nowSec = Math.floor(Date.now() / 1000);

    const share = await c.env.DB.prepare(
      `SELECT id, status, expires_at, max_downloads, downloads_used, access_mode,
              crypto_version, share_salt_b64, file_count, total_ciphertext_bytes
       FROM shares WHERE id = ?1`,
    )
      .bind(shareId)
      .first<PublicShareRow>();

    if (!share || share.status === 'uploading' || share.status === 'abandoned') {
      return c.json({ error: 'Share not found' }, 404);
    }

    const isExpired = share.status === 'expired' || share.expires_at <= nowSec;
    const isExhausted =
      share.status === 'exhausted' ||
      (share.max_downloads !== null && share.downloads_used >= share.max_downloads);

    if (share.status === 'revoked') {
      return c.json({ error: 'This share has been revoked by the sender.', status: 'revoked' }, 410);
    }
    if (share.status === 'locked') {
      return c.json(
        { error: 'This share was locked after too many failed password attempts.', status: 'locked' },
        410,
      );
    }
    if (isExhausted) {
      return c.json(
        { error: 'This link has already been downloaded and permanently deleted.', status: 'exhausted' },
        410,
      );
    }
    if (isExpired) {
      return c.json({ error: 'This share link has expired.', status: 'expired' }, 410);
    }

    const requiresPassword =
      share.access_mode === 'password' || share.access_mode === 'email_otp_and_password';
    const requiresEmailOtp =
      share.access_mode === 'email_otp' || share.access_mode === 'email_otp_and_password';

    let emailVerified = !requiresEmailOtp;
    if (requiresEmailOtp && c.env.SESSION_SECRET) {
      const rawCookie = getCookie(c, getCookieName(c.env, 'email_verified'));
      if (rawCookie) {
        try {
          const secret = requireHexSecret(c.env.SESSION_SECRET, 'SESSION_SECRET');
          const opened = await openCookiePayload<EmailVerifiedCookiePayload>(
            secret,
            EMAIL_VERIFIED_COOKIE_PURPOSE,
            rawCookie,
          );
          if (opened && opened.shareId === shareId && opened.exp > nowSec) {
            emailVerified = true;
          }
        } catch {
          emailVerified = false;
        }
      }
    }

    const info: PublicShareInfo = {
      id: share.id,
      status: share.status,
      accessMode: share.access_mode,
      requiresPassword,
      requiresEmailOtp,
      emailVerified,
      expiresAt: share.expires_at,
      isOneClick: share.max_downloads === 1,
      downloadsRemaining:
        share.max_downloads !== null
          ? Math.max(0, share.max_downloads - share.downloads_used)
          : null,
      fileCount: share.file_count,
      totalCiphertextBytes: share.total_ciphertext_bytes,
      cryptoVersion: share.crypto_version,
      shareSaltB64: share.share_salt_b64,
      turnstileSiteKey: c.env.TURNSTILE_SITE_KEY || null,
    };

    return c.json(info);
  });

  // Request Email OTP (strict anti-enumeration: identical 200 response for authorized vs unauthorized)
  routes.post('/:id/otp/request', async (c) => {
    const shareId = c.req.param('id');
    const body = await c.req.json().catch(() => null);
    const parsed = OtpRequestSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Please enter a valid email address' }, 400);
    }

    const clientIp = getClientIp(c.req.raw);
    const turnstileOk = await verifyTurnstileToken(c.env, parsed.data.turnstileToken, clientIp);
    if (!turnstileOk) {
      return c.json({ error: 'Human verification failed. Please retry.' }, 400);
    }

    const uniformResponse = {
      sent: true,
      message: 'If that email is authorized for this share, a verification code has been sent.',
    };

    const nowSec = Math.floor(Date.now() / 1000);
    const share = await c.env.DB.prepare(
      `SELECT id, status, expires_at, max_downloads, downloads_used, access_mode
       FROM shares WHERE id = ?1`,
    )
      .bind(shareId)
      .first<PublicShareRow>();

    if (
      !share ||
      share.status !== 'active' ||
      share.expires_at <= nowSec ||
      (share.max_downloads !== null && share.downloads_used >= share.max_downloads) ||
      (share.access_mode !== 'email_otp' && share.access_mode !== 'email_otp_and_password')
    ) {
      return c.json(uniformResponse, 200);
    }

    const normalizedEmail = parsed.data.email;
    const domain = `@${normalizedEmail.split('@')[1] ?? ''}`;
    const [exactHmac, domainHmac] = await Promise.all([
      computeEmailHmac(c.env, shareId, normalizedEmail),
      computeEmailHmac(c.env, shareId, domain),
    ]);

    const match = await c.env.DB.prepare(
      `SELECT id FROM share_recipients
       WHERE share_id = ?1 AND email_hmac IN (?2, ?3)
       LIMIT 1`,
    )
      .bind(shareId, exactHmac, domainHmac)
      .first<{ id: number }>();

    if (!match) {
      return c.json(uniformResponse, 200);
    }

    // Per-email-per-share cooldown to prevent email bombing
    const recent = await c.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM otp_challenges
       WHERE share_id = ?1 AND email_hmac = ?2 AND created_at > ?3`,
    )
      .bind(shareId, exactHmac, nowSec - OTP_COOLDOWN_WINDOW_SECONDS)
      .first<{ cnt: number }>();

    if ((recent?.cnt ?? 0) >= OTP_MAX_SENDS_PER_WINDOW) {
      return c.json(uniformResponse, 200);
    }

    const challengeId = `otp_${randomBase64Url(12)}`;
    const codeSalt = randomBase64Url(16);
    const code = randomNumericOtp(6);
    const codeHmac = await computeOtpHmac(c.env, challengeId, codeSalt, code);

    await c.env.DB.prepare(
      `INSERT INTO otp_challenges
         (id, share_id, email_hmac, code_hmac, code_salt, attempts, max_attempts, expires_at, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?8)`,
    )
      .bind(
        challengeId,
        shareId,
        exactHmac,
        codeHmac,
        codeSalt,
        OTP_MAX_ATTEMPTS,
        nowSec + OTP_TTL_SECONDS,
        nowSec,
      )
      .run();

    await sendOtpEmail(c.env, {
      toEmail: normalizedEmail,
      code,
      shareId,
      expiresMinutes: Math.floor(OTP_TTL_SECONDS / 60),
    });

    const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(clientIp));
    await insertAuditLog(c.env.DB, {
      shareId,
      actorType: 'recipient',
      actorId: maskRecipientHint(normalizedEmail),
      event: 'otp_sent',
      ipHash,
      nowSec,
    });

    return c.json(uniformResponse, 200);
  });

  // Verify Email OTP and issue sealed short-lived __Host-email_verified cookie
  routes.post('/:id/otp/verify', async (c) => {
    const shareId = c.req.param('id');
    const body = await c.req.json().catch(() => null);
    const parsed = OtpVerifySchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid email or verification code format' }, 400);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const normalizedEmail = parsed.data.email;
    const exactHmac = await computeEmailHmac(c.env, shareId, normalizedEmail);
    const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));

    const challenge = await c.env.DB.prepare(
      `SELECT id, code_hmac, code_salt, attempts, max_attempts
       FROM otp_challenges
       WHERE share_id = ?1
         AND email_hmac = ?2
         AND consumed_at IS NULL
         AND expires_at > ?3
       ORDER BY created_at DESC
       LIMIT 1`,
    )
      .bind(shareId, exactHmac, nowSec)
      .first<{
        id: string;
        code_hmac: string;
        code_salt: string;
        attempts: number;
        max_attempts: number;
      }>();

    if (!challenge || challenge.attempts >= challenge.max_attempts) {
      await insertAuditLog(c.env.DB, {
        shareId,
        actorType: 'recipient',
        actorId: maskRecipientHint(normalizedEmail),
        event: 'otp_failed',
        ipHash,
        nowSec,
      });
      return c.json({ error: 'Invalid or expired verification code' }, 401);
    }

    // Atomically increment attempts before comparing so concurrent guesses cannot bypass max_attempts
    const incremented = await c.env.DB.prepare(
      `UPDATE otp_challenges
       SET attempts = attempts + 1
       WHERE id = ?1 AND consumed_at IS NULL AND expires_at > ?2 AND attempts < max_attempts
       RETURNING id`,
    )
      .bind(challenge.id, nowSec)
      .first<{ id: string }>();

    if (!incremented) {
      return c.json({ error: 'Invalid or expired verification code' }, 401);
    }

    const candidateHmac = await computeOtpHmac(
      c.env,
      challenge.id,
      challenge.code_salt,
      parsed.data.code,
    );
    const isValid = await timingSafeEqualStrings(candidateHmac, challenge.code_hmac);
    if (!isValid) {
      await insertAuditLog(c.env.DB, {
        shareId,
        actorType: 'recipient',
        actorId: maskRecipientHint(normalizedEmail),
        event: 'otp_failed',
        ipHash,
        nowSec,
      });
      return c.json({ error: 'Invalid or expired verification code' }, 401);
    }

    // Atomically mark consumed so the OTP cannot be replayed
    const consumed = await c.env.DB.prepare(
      `UPDATE otp_challenges
       SET consumed_at = ?2
       WHERE id = ?1 AND consumed_at IS NULL
       RETURNING id`,
    )
      .bind(challenge.id, nowSec)
      .first<{ id: string }>();

    if (!consumed) {
      return c.json({ error: 'Verification code already used' }, 401);
    }

    const sessionSecret = requireHexSecret(c.env.SESSION_SECRET, 'SESSION_SECRET');
    const maskedEmail = maskRecipientHint(normalizedEmail);
    const sealed = await sealCookiePayload(sessionSecret, EMAIL_VERIFIED_COOKIE_PURPOSE, {
      shareId,
      emailHmac: exactHmac,
      maskedEmail,
      exp: nowSec + EMAIL_VERIFIED_COOKIE_TTL_SECONDS,
    } satisfies EmailVerifiedCookiePayload);

    setCookie(c, getCookieName(c.env, 'email_verified'), sealed, {
      httpOnly: true,
      secure: isHttpsOrigin(c.env.APP_URL),
      sameSite: 'Lax',
      path: '/',
      maxAge: EMAIL_VERIFIED_COOKIE_TTL_SECONDS,
    });

    return c.json({ verified: true, maskedEmail });
  });

  // Issue Download Grant (the ONLY endpoint that atomically increments downloads_used)
  routes.post('/:id/grant', async (c) => {
    const shareId = c.req.param('id');
    const body = await c.req.json().catch(() => ({}));
    const parsed = GrantRequestSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid unlock request' }, 400);
    }

    const clientIp = getClientIp(c.req.raw);
    const turnstileOk = await verifyTurnstileToken(c.env, parsed.data.turnstileToken, clientIp);
    if (!turnstileOk) {
      return c.json({ error: 'Human verification failed. Please retry.' }, 400);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(clientIp));

    const share = await c.env.DB.prepare(`SELECT * FROM shares WHERE id = ?1`)
      .bind(shareId)
      .first<PublicShareRow>();

    if (!share || share.status === 'uploading' || share.status === 'abandoned') {
      return c.json({ error: 'Share not found' }, 404);
    }
    if (share.status === 'revoked') {
      return c.json({ error: 'This share has been revoked by the sender.' }, 410);
    }
    if (share.status === 'locked') {
      return c.json({ error: 'This share has been locked due to too many failed attempts.' }, 423);
    }
    if (share.status === 'expired' || share.expires_at <= nowSec) {
      return c.json({ error: 'This share link has expired.' }, 410);
    }
    if (
      share.status === 'exhausted' ||
      (share.max_downloads !== null && share.downloads_used >= share.max_downloads)
    ) {
      return c.json({ error: 'This link has already been used.' }, 410);
    }
    if (share.locked_until !== null && share.locked_until > nowSec) {
      const waitSec = share.locked_until - nowSec;
      c.header('Retry-After', String(waitSec));
      return c.json(
        { error: `Too many failed attempts. Try again in ${Math.ceil(waitSec / 60)} minute(s).` },
        429,
      );
    }

    // 1. Email OTP gate check
    const requiresEmailOtp =
      share.access_mode === 'email_otp' || share.access_mode === 'email_otp_and_password';
    let recipientEmailHmac: string | null = null;
    let recipientMasked: string | null = null;

    if (requiresEmailOtp) {
      const rawCookie = getCookie(c, getCookieName(c.env, 'email_verified'));
      if (!rawCookie) {
        return c.json({ error: 'Email verification is required first.' }, 401);
      }
      const secret = requireHexSecret(c.env.SESSION_SECRET, 'SESSION_SECRET');
      const verified = await openCookiePayload<EmailVerifiedCookiePayload>(
        secret,
        EMAIL_VERIFIED_COOKIE_PURPOSE,
        rawCookie,
      );
      if (!verified || verified.shareId !== shareId || verified.exp <= nowSec) {
        return c.json({ error: 'Email verification expired. Please request a new code.' }, 401);
      }
      recipientEmailHmac = verified.emailHmac;
      recipientMasked = verified.maskedEmail;
    }

    // 2. Password verifier check (with soft lockouts + permanent lockout at 20 failures)
    const requiresPassword =
      share.access_mode === 'password' || share.access_mode === 'email_otp_and_password';

    if (requiresPassword) {
      if (!parsed.data.authKeyB64 || !share.password_verifier_hash) {
        return c.json({ error: 'Password is required to unlock this share.' }, 401);
      }
      const candidateHash = await sha256Hex(fromBase64Url(parsed.data.authKeyB64));
      const pwdOk = await timingSafeEqualStrings(candidateHash, share.password_verifier_hash);
      if (!pwdOk) {
        const updated = await c.env.DB.prepare(
          `UPDATE shares
           SET failed_auth_attempts = failed_auth_attempts + 1
           WHERE id = ?1 AND status = 'active'
           RETURNING failed_auth_attempts`,
        )
          .bind(shareId)
          .first<{ failed_auth_attempts: number }>();

        const failures = updated?.failed_auth_attempts ?? share.failed_auth_attempts + 1;
        await insertAuditLog(c.env.DB, {
          shareId,
          actorType: 'recipient',
          actorId: recipientMasked,
          event: 'pwd_failed',
          ipHash,
          meta: { failures },
          nowSec,
        });

        if (failures >= PASSWORD_MAX_FAILED_ATTEMPTS) {
          await c.env.DB.prepare(`UPDATE shares SET status = 'locked' WHERE id = ?1`)
            .bind(shareId)
            .run();
          await sendLockoutAlertEmail(c.env, {
            toOwnerEmail: share.owner_email,
            shareId,
            senderLabel: share.sender_label,
          }).catch(() => undefined);
          return c.json(
            { error: 'Share permanently locked after too many failed password attempts.' },
            423,
          );
        }

        if (failures % PASSWORD_SOFT_LOCK_THRESHOLD === 0) {
          await c.env.DB.prepare(`UPDATE shares SET locked_until = ?2 WHERE id = ?1`)
            .bind(shareId, nowSec + PASSWORD_SOFT_LOCK_SECONDS)
            .run();
          c.header('Retry-After', String(PASSWORD_SOFT_LOCK_SECONDS));
          return c.json(
            { error: 'Incorrect password. Temporarily locked for 15 minutes.' },
            429,
          );
        }

        return c.json(
          {
            error: 'Incorrect password.',
            remainingAttemptsBeforeLock:
              PASSWORD_SOFT_LOCK_THRESHOLD - (failures % PASSWORD_SOFT_LOCK_THRESHOLD),
          },
          401,
        );
      }
    }

    // 3. Atomic download count reservation (prevents concurrent double-download of one-click shares!)
    const reserved = await c.env.DB.prepare(
      `UPDATE shares
       SET downloads_used = downloads_used + 1,
           last_downloaded_at = ?2,
           failed_auth_attempts = 0,
           locked_until = NULL
       WHERE id = ?1
         AND status = 'active'
         AND expires_at > ?2
         AND (max_downloads IS NULL OR downloads_used < max_downloads)
       RETURNING id, downloads_used, max_downloads, manifest_iv_b64, manifest_ciphertext_b64`,
    )
      .bind(shareId, nowSec)
      .first<{
        id: string;
        downloads_used: number;
        max_downloads: number | null;
        manifest_iv_b64: string;
        manifest_ciphertext_b64: string;
      }>();

    if (!reserved) {
      return c.json({ error: 'This link has expired or reached its download limit.' }, 410);
    }

    // 4. Issue 15-minute Download Grant lease
    const rawGrantToken = randomBase64Url(32);
    const grantIdHash = await sha256Hex(rawGrantToken);
    const grantExpiresAt = nowSec + DOWNLOAD_GRANT_TTL_SECONDS;

    await c.env.DB.prepare(
      `INSERT INTO download_grants (id, share_id, recipient_email_hmac, expires_at, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5)`,
    )
      .bind(grantIdHash, shareId, recipientEmailHmac, grantExpiresAt, nowSec)
      .run();

    const filesRes = await c.env.DB.prepare(
      `SELECT id, file_index, ciphertext_size, chunk_count
       FROM share_files
       WHERE share_id = ?1 AND status = 'ready'
       ORDER BY file_index ASC`,
    )
      .bind(shareId)
      .all<{
        id: string;
        file_index: number;
        ciphertext_size: number;
        chunk_count: number;
      }>();

    await insertAuditLog(c.env.DB, {
      shareId,
      actorType: 'recipient',
      actorId: recipientMasked,
      event: 'download_started',
      ipHash,
      meta: { downloadsUsed: reserved.downloads_used },
      nowSec,
    });

    setCookie(c, getCookieName(c.env, 'dl_grant'), rawGrantToken, {
      httpOnly: true,
      secure: isHttpsOrigin(c.env.APP_URL),
      sameSite: 'Lax',
      path: '/',
      maxAge: DOWNLOAD_GRANT_TTL_SECONDS,
    });

    return c.json({
      grantExpiresAt,
      manifestIvB64: reserved.manifest_iv_b64,
      manifestCiphertextB64: reserved.manifest_ciphertext_b64,
      files: filesRes.results.map((f) => ({
        id: f.id,
        fileIndex: f.file_index,
        ciphertextSize: f.ciphertext_size,
        chunkCount: f.chunk_count,
      })),
    });
  });

  // Stream encrypted ciphertext bytes directly from R2 (with SSE-C + optional Range support)
  routes.get('/:id/files/:fileId/stream', async (c) => {
    const shareId = c.req.param('id');
    const fileId = c.req.param('fileId');
    const nowSec = Math.floor(Date.now() / 1000);

    const rawGrant = getCookie(c, getCookieName(c.env, 'dl_grant'));
    if (!rawGrant) {
      return c.json({ error: 'Download authorization required' }, 401);
    }

    const grantHash = await sha256Hex(rawGrant);
    const grant = await c.env.DB.prepare(
      `SELECT id FROM download_grants
       WHERE id = ?1 AND share_id = ?2 AND completed_at IS NULL AND expires_at > ?3`,
    )
      .bind(grantHash, shareId, nowSec)
      .first<{ id: string }>();

    if (!grant) {
      return c.json({ error: 'Download grant expired or invalid' }, 401);
    }

    const fileRow = await c.env.DB.prepare(
      `SELECT r2_object_key, ciphertext_size
       FROM share_files
       WHERE id = ?1 AND share_id = ?2 AND status = 'ready'`,
    )
      .bind(fileId, shareId)
      .first<{ r2_object_key: string; ciphertext_size: number }>();

    if (!fileRow) {
      return c.json({ error: 'Encrypted file not found' }, 404);
    }

    const rangeHeader = c.req.header('Range');
    let r2Range: R2Range | undefined;
    let parsedRange: { offset: number; length: number; end: number } | undefined;

    if (rangeHeader) {
      const parsed = parseSingleByteRange(rangeHeader, fileRow.ciphertext_size);
      if (parsed === 'invalid') {
        c.header('Content-Range', `bytes */${fileRow.ciphertext_size}`);
        return c.text('Range Not Satisfiable', 416);
      }
      parsedRange = parsed;
      r2Range = { offset: parsed.offset, length: parsed.length };
    }

    const obj = await getEncryptedObject(c.env, shareId, fileRow.r2_object_key, r2Range);
    if (!obj) {
      return c.json({ error: 'Encrypted object no longer available' }, 410);
    }

    const headers = new Headers();
    headers.set('Content-Type', 'application/octet-stream');
    headers.set('Accept-Ranges', 'bytes');
    headers.set('Cache-Control', 'no-store, no-cache');
    headers.set('X-Content-Type-Options', 'nosniff');

    if (parsedRange) {
      headers.set('Content-Length', String(parsedRange.length));
      headers.set(
        'Content-Range',
        `bytes ${parsedRange.offset}-${parsedRange.end}/${fileRow.ciphertext_size}`,
      );
      return new Response(obj.body, { status: 206, headers });
    }

    headers.set('Content-Length', String(fileRow.ciphertext_size));
    return new Response(obj.body, { status: 200, headers });
  });

  // Finalize download grant: burn R2 objects immediately if exhausted + send optional receipt
  routes.post('/:id/complete', async (c) => {
    const shareId = c.req.param('id');
    const nowSec = Math.floor(Date.now() / 1000);
    const grantCookieName = getCookieName(c.env, 'dl_grant');
    const rawGrant = getCookie(c, grantCookieName);

    if (!rawGrant) {
      return c.json({ error: 'Missing download grant' }, 401);
    }

    const grantHash = await sha256Hex(rawGrant);
    const completedGrant = await c.env.DB.prepare(
      `UPDATE download_grants
       SET completed_at = ?3
       WHERE id = ?1 AND share_id = ?2 AND completed_at IS NULL
       RETURNING id, recipient_email_hmac`,
    )
      .bind(grantHash, shareId, nowSec)
      .first<{ id: string; recipient_email_hmac: string | null }>();

    deleteCookie(c, grantCookieName, {
      path: '/',
      secure: isHttpsOrigin(c.env.APP_URL),
      httpOnly: true,
      sameSite: 'Lax',
    });

    if (!completedGrant) {
      return c.json({ ok: true, alreadyCompleted: true });
    }

    const share = await c.env.DB.prepare(`SELECT * FROM shares WHERE id = ?1`)
      .bind(shareId)
      .first<PublicShareRow>();

    if (!share) {
      return c.json({ ok: true });
    }

    let burned = false;
    if (share.max_downloads !== null && share.downloads_used >= share.max_downloads) {
      // Only purge R2 if no other concurrent unexpired grant is still streaming
      const otherActive = await c.env.DB.prepare(
        `SELECT 1 FROM download_grants
         WHERE share_id = ?1 AND completed_at IS NULL AND expires_at > ?2
         LIMIT 1`,
      )
        .bind(shareId, nowSec)
        .first();

      if (!otherActive) {
        const filesRes = await c.env.DB.prepare(
          `SELECT r2_object_key FROM share_files WHERE share_id = ?1`,
        )
          .bind(shareId)
          .all<{ r2_object_key: string }>();

        try {
          await deleteShareObjects(
            c.env,
            filesRes.results.map((f) => f.r2_object_key),
          );
          await c.env.DB.prepare(`UPDATE share_files SET status = 'deleted' WHERE share_id = ?1`)
            .bind(shareId)
            .run();
          await c.env.DB.prepare(
            `UPDATE shares SET status = 'exhausted', r2_deleted_at = ?2 WHERE id = ?1`,
          )
            .bind(shareId, nowSec)
            .run();
          burned = true;
        } catch (err) {
          console.error('Immediate burn R2 delete failed; cron will retry:', err);
          await c.env.DB.prepare(`UPDATE shares SET status = 'exhausted' WHERE id = ?1`)
            .bind(shareId)
            .run();
        }
      }
    }

    let recipientHint: string | null = null;
    if (completedGrant.recipient_email_hmac) {
      const recRow = await c.env.DB.prepare(
        `SELECT masked_hint FROM share_recipients WHERE share_id = ?1 AND email_hmac = ?2 LIMIT 1`,
      )
        .bind(shareId, completedGrant.recipient_email_hmac)
        .first<{ masked_hint: string | null }>();
      recipientHint = recRow?.masked_hint ?? null;
    }

    const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));
    await insertAuditLog(c.env.DB, {
      shareId,
      actorType: 'recipient',
      actorId: recipientHint,
      event: 'download_completed',
      ipHash,
      meta: { burned, downloadsUsed: share.downloads_used },
      nowSec,
    });

    if (share.notify_on_download === 1) {
      await sendDownloadReceiptEmail(c.env, {
        toOwnerEmail: share.owner_email,
        shareId,
        senderLabel: share.sender_label,
        downloadsUsed: share.downloads_used,
        maxDownloads: share.max_downloads,
        recipientHint,
      }).catch((err) => console.error('Download receipt email failed:', err));
    }

    return c.json({ ok: true, burned });
  });

  return routes;
}
