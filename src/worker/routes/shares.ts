import { Hono } from 'hono';
import {
  AES_GCM_TAG_BYTES,
  CRYPTO_FRAME_PLAINTEXT_BYTES,
  DEFAULT_MAX_EXPIRY_DAYS,
  DEFAULT_MAX_SHARE_BYTES,
  MAX_UPLOAD_PART_BYTES,
} from '../../shared/constants';
import { fromBase64Url } from '../../shared/crypto-format';
import {
  CreateShareRequestSchema,
  FinalizeShareRequestSchema,
  PatchShareRequestSchema,
} from '../../shared/types';
import { parsePositiveInt, type Env } from '../env';
import { insertAuditLog } from '../db/queries';
import { requireAuthMiddleware, type AuthVariables } from '../middleware/auth';
import { getClientIp, normalizeIpForRateLimit } from '../middleware/security';
import {
  computeEmailHmac,
  computeIpHash,
  maskRecipientHint,
  randomBase64Url,
  sha256Hex,
} from '../services/crypto';
import { sendShareInviteEmail } from '../services/email';
import {
  abortMultipartUploadSafe,
  buildR2ObjectKey,
  completeEncryptedMultipartUpload,
  createEncryptedMultipartUpload,
  deleteShareObjects,
  uploadEncryptedPart,
} from '../services/r2';

const DEFAULT_MAX_USER_ACTIVE_BYTES = 10 * 1024 * 1024 * 1024; // 10 GiB
const DEFAULT_MAX_USER_ACTIVE_SHARES = 50;

interface ShareRow {
  id: string;
  owner_id: string;
  owner_email: string;
  status: string;
  created_at: number;
  finalized_at: number | null;
  expires_at: number;
  revoked_at: number | null;
  r2_deleted_at: number | null;
  max_downloads: number | null;
  downloads_used: number;
  last_downloaded_at: number | null;
  access_mode: string;
  sender_label: string | null;
  file_count: number;
  total_ciphertext_bytes: number;
  notify_on_download: number;
}

interface ShareFileRow {
  id: string;
  share_id: string;
  file_index: number;
  r2_object_key: string;
  r2_upload_id: string | null;
  expected_ciphertext_size: number;
  uploaded_bytes: number;
  ciphertext_size: number;
  chunk_count: number;
  status: string;
}

function createByteLimitStream(maxBytes: number): {
  transform: TransformStream<Uint8Array, Uint8Array>;
  getBytesRead: () => number;
} {
  let bytesRead = 0;
  const transform = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      bytesRead += chunk.byteLength;
      if (bytesRead > maxBytes) {
        controller.error(new Error(`Part exceeded maximum allowed size of ${maxBytes} bytes`));
        return;
      }
      controller.enqueue(chunk);
    },
  });
  return { transform, getBytesRead: () => bytesRead };
}

function isValidShareUrlForId(shareUrl: string, appUrl: string, shareId: string): boolean {
  try {
    const parsed = new URL(shareUrl);
    const expected = new URL(appUrl);
    if (parsed.origin !== expected.origin) return false;
    if (parsed.pathname !== `/s/${shareId}`) return false;
    if (parsed.search !== '') return false;
    return true;
  } catch {
    return false;
  }
}

export function createShareRoutes() {
  const routes = new Hono<{ Bindings: Env; Variables: AuthVariables }>();

  routes.use('*', requireAuthMiddleware);

  // Create new share & initialize R2 multipart upload(s)
  routes.post('/', async (c) => {
    const user = c.get('authUser')!;
    const body = await c.req.json().catch(() => null);
    const parsed = CreateShareRequestSchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: 'Invalid share configuration', details: parsed.error.flatten() },
        400,
      );
    }
    const input = parsed.data;
    const nowSec = Math.floor(Date.now() / 1000);

    const maxExpiryDays = parsePositiveInt(c.env.MAX_EXPIRY_DAYS, DEFAULT_MAX_EXPIRY_DAYS);
    if (input.expiresInSeconds > maxExpiryDays * 86400) {
      return c.json({ error: `Expiration cannot exceed ${maxExpiryDays} days` }, 400);
    }

    const maxShareBytes = parsePositiveInt(c.env.MAX_SHARE_BYTES, DEFAULT_MAX_SHARE_BYTES);
    const totalChunks = input.files.reduce((sum, f) => sum + f.chunkCount, 0);
    const totalExpectedCiphertext = input.files.reduce(
      (sum, f) => sum + f.expectedCiphertextSize,
      0,
    );
    const maxAllowedCiphertext = maxShareBytes + totalChunks * AES_GCM_TAG_BYTES;
    if (totalExpectedCiphertext > maxAllowedCiphertext) {
      return c.json({ error: 'Share exceeds maximum allowed size' }, 413);
    }

    // Per-user active share & storage quota enforcement
    const maxActiveShares = parsePositiveInt(
      c.env.MAX_USER_ACTIVE_SHARES,
      DEFAULT_MAX_USER_ACTIVE_SHARES,
    );
    const maxActiveBytes = parsePositiveInt(
      c.env.MAX_USER_ACTIVE_BYTES,
      DEFAULT_MAX_USER_ACTIVE_BYTES,
    );
    const usage = await c.env.DB.prepare(
      `SELECT COUNT(*) AS cnt, COALESCE(SUM(total_ciphertext_bytes), 0) AS bytes
       FROM shares
       WHERE owner_id = ?1
         AND status IN ('uploading', 'active')
         AND expires_at > ?2`,
    )
      .bind(user.id, nowSec)
      .first<{ cnt: number; bytes: number }>();

    if ((usage?.cnt ?? 0) >= maxActiveShares) {
      return c.json(
        { error: `Active share limit reached (${maxActiveShares}). Revoke old shares first.` },
        429,
      );
    }
    if ((usage?.bytes ?? 0) + totalExpectedCiphertext > maxActiveBytes) {
      return c.json(
        { error: 'Active storage quota exceeded. Revoke expired or unused shares first.' },
        413,
      );
    }

    const shareId = randomBase64Url(12); // 96 bits entropy -> 16 URL-safe chars
    const expiresAt = nowSec + input.expiresInSeconds;
    const passwordVerifierHash = input.passwordVerifierB64
      ? await sha256Hex(fromBase64Url(input.passwordVerifierB64))
      : null;

    // Initialize R2 multipart uploads (cleaning up on partial failure)
    const createdUploads: Array<{
      fileId: string;
      fileIndex: number;
      objectKey: string;
      uploadId: string;
      expectedCiphertextSize: number;
      chunkCount: number;
    }> = [];

    try {
      for (const f of input.files) {
        const fileId = `f_${randomBase64Url(12)}`;
        const objectKey = buildR2ObjectKey(shareId, fileId);
        const mp = await createEncryptedMultipartUpload(c.env, shareId, objectKey);
        createdUploads.push({
          fileId,
          fileIndex: f.fileIndex,
          objectKey,
          uploadId: mp.uploadId,
          expectedCiphertextSize: f.expectedCiphertextSize,
          chunkCount: f.chunkCount,
        });
      }

      await c.env.DB.prepare(
        `INSERT INTO shares (
           id, owner_id, owner_email, status, created_at, expires_at,
           max_downloads, access_mode, password_verifier_hash,
           crypto_version, share_salt_b64, sender_label,
           file_count, total_ciphertext_bytes, notify_on_download
         ) VALUES (?1, ?2, ?3, 'uploading', ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?11, ?12, ?13)`,
      )
        .bind(
          shareId,
          user.id,
          user.email,
          nowSec,
          expiresAt,
          input.maxDownloads,
          input.accessMode,
          passwordVerifierHash,
          input.shareSaltB64,
          input.senderLabel ?? null,
          input.files.length,
          totalExpectedCiphertext,
          input.notifyOnDownload ? 1 : 0,
        )
        .run();

      for (const u of createdUploads) {
        await c.env.DB.prepare(
          `INSERT INTO share_files (
             id, share_id, file_index, r2_object_key, r2_upload_id,
             expected_ciphertext_size, chunk_count, status, created_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'uploading', ?8)`,
        )
          .bind(
            u.fileId,
            shareId,
            u.fileIndex,
            u.objectKey,
            u.uploadId,
            u.expectedCiphertextSize,
            u.chunkCount,
            nowSec,
          )
          .run();
      }

      if (input.recipients && input.recipients.length > 0) {
        const uniqueRecipients = [...new Set(input.recipients.map((r) => r.trim().toLowerCase()))];
        for (const rec of uniqueRecipients) {
          const matchType = rec.startsWith('@') ? 'domain' : 'exact';
          const emailHmac = await computeEmailHmac(c.env, shareId, rec);
          const maskedHint = maskRecipientHint(rec);
          await c.env.DB.prepare(
            `INSERT INTO share_recipients (share_id, match_type, email_hmac, masked_hint, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)`,
          )
            .bind(shareId, matchType, emailHmac, maskedHint, nowSec)
            .run();
        }
      }
    } catch (err) {
      for (const u of createdUploads) {
        await abortMultipartUploadSafe(c.env, u.objectKey, u.uploadId);
      }
      throw err;
    }

    return c.json(
      {
        shareId,
        expiresAt,
        files: createdUploads.map((u) => ({
          fileId: u.fileId,
          fileIndex: u.fileIndex,
          uploadId: u.uploadId,
        })),
      },
      201,
    );
  });

  // Stream a single encrypted multipart chunk (<= 20 MiB) directly to R2 with SSE-C
  routes.put('/:id/files/:fileId/parts/:partNumber', async (c) => {
    const user = c.get('authUser')!;
    const shareId = c.req.param('id');
    const fileId = c.req.param('fileId');
    const partNumber = Number.parseInt(c.req.param('partNumber'), 10);
    const uploadId = c.req.header('X-Upload-Id');

    if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10_000 || !uploadId) {
      return c.json({ error: 'Invalid partNumber or missing X-Upload-Id header' }, 400);
    }

    const contentLengthHeader = c.req.header('Content-Length');
    if (contentLengthHeader !== undefined) {
      const contentLength = Number.parseInt(contentLengthHeader, 10);
      if (!Number.isFinite(contentLength) || contentLength <= 0 || contentLength > MAX_UPLOAD_PART_BYTES) {
        return c.json({ error: `Part size must be between 1 byte and ${MAX_UPLOAD_PART_BYTES} bytes` }, 413);
      }
    }

    const fileRow = await c.env.DB.prepare(
      `SELECT f.*, s.owner_id, s.status AS share_status
       FROM share_files f
       INNER JOIN shares s ON s.id = f.share_id
       WHERE f.id = ?1 AND f.share_id = ?2`,
    )
      .bind(fileId, shareId)
      .first<ShareFileRow & { owner_id: string; share_status: string }>();

    if (!fileRow || fileRow.owner_id !== user.id) {
      return c.json({ error: 'Upload target not found' }, 404);
    }
    if (fileRow.share_status !== 'uploading' || fileRow.status !== 'uploading') {
      return c.json({ error: 'Share is no longer accepting uploads' }, 409);
    }
    if (fileRow.r2_upload_id !== uploadId) {
      return c.json({ error: 'Upload ID mismatch' }, 400);
    }

    // Bound partNumber relative to expected size so clients cannot spray thousands of parts
    const maxExpectedParts =
      Math.max(1, Math.ceil(fileRow.expected_ciphertext_size / CRYPTO_FRAME_PLAINTEXT_BYTES)) + 2;
    if (partNumber > maxExpectedParts) {
      return c.json({ error: 'partNumber exceeds expected part count for this file' }, 400);
    }

    const bodyStream = c.req.raw.body;
    if (!bodyStream) {
      return c.json({ error: 'Empty request body' }, 400);
    }

    const { transform, getBytesRead } = createByteLimitStream(MAX_UPLOAD_PART_BYTES);
    const limitedStream = bodyStream.pipeThrough(transform);

    try {
      const uploaded = await uploadEncryptedPart(
        c.env,
        shareId,
        fileRow.r2_object_key,
        uploadId,
        partNumber,
        limitedStream,
      );
      if (getBytesRead() === 0) {
        return c.json({ error: 'Empty part payload' }, 400);
      }
      return c.json({ partNumber: uploaded.partNumber, etag: uploaded.etag });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Part upload failed';
      if (message.includes('exceeded maximum allowed size')) {
        return c.json({ error: message }, 413);
      }
      return c.json({ error: 'Failed to upload encrypted part' }, 500);
    }
  });

  // Finalize multipart uploads, verify exact R2 sizes, store encrypted manifest, activate share
  routes.post('/:id/finalize', async (c) => {
    const user = c.get('authUser')!;
    const shareId = c.req.param('id');
    const body = await c.req.json().catch(() => null);
    const parsed = FinalizeShareRequestSchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: 'Invalid finalize payload', details: parsed.error.flatten() },
        400,
      );
    }
    const input = parsed.data;
    const nowSec = Math.floor(Date.now() / 1000);

    const share = await c.env.DB.prepare(`SELECT * FROM shares WHERE id = ?1`)
      .bind(shareId)
      .first<ShareRow>();

    if (!share || share.owner_id !== user.id) {
      return c.json({ error: 'Share not found' }, 404);
    }
    if (share.status !== 'uploading') {
      return c.json({ error: 'Share cannot be finalized in its current state' }, 409);
    }
    if (share.expires_at <= nowSec) {
      return c.json({ error: 'Share expired before finalization' }, 410);
    }

    const dbFilesRes = await c.env.DB.prepare(
      `SELECT * FROM share_files WHERE share_id = ?1 ORDER BY file_index ASC`,
    )
      .bind(shareId)
      .all<ShareFileRow>();
    const dbFiles = dbFilesRes.results;

    if (dbFiles.length !== input.files.length) {
      return c.json({ error: 'Finalized file count does not match initialized files' }, 400);
    }

    const dbFileById = new Map(dbFiles.map((f) => [f.id, f]));
    for (const submitted of input.files) {
      const dbFile = dbFileById.get(submitted.fileId);
      if (!dbFile || dbFile.r2_upload_id !== submitted.uploadId) {
        return c.json({ error: `Unknown fileId or uploadId mismatch for ${submitted.fileId}` }, 400);
      }
      if (
        submitted.ciphertextSize !== dbFile.expected_ciphertext_size ||
        submitted.chunkCount !== dbFile.chunk_count
      ) {
        return c.json({ error: 'Submitted file size or chunkCount does not match initialized metadata' }, 400);
      }
    }

    // Validate optional notification email targets BEFORE activating
    let emailsToNotify: string[] = [];
    let validatedShareUrl: string | null = null;
    if (input.notifyRecipients?.enabled) {
      if (
        !input.notifyRecipients.shareUrl ||
        !isValidShareUrlForId(input.notifyRecipients.shareUrl, c.env.APP_URL, shareId)
      ) {
        return c.json(
          { error: 'notifyRecipients.shareUrl must match this service origin and share path' },
          400,
        );
      }
      validatedShareUrl = input.notifyRecipients.shareUrl;
      const requestedEmails = [
        ...new Set((input.notifyRecipients.emails ?? []).map((e) => e.trim().toLowerCase())),
      ];

      // For email-gated shares, restrict notifications strictly to authorized recipients
      const isEmailGated =
        share.access_mode === 'email_otp' || share.access_mode === 'email_otp_and_password';
      if (isEmailGated) {
        for (const email of requestedEmails) {
          const domain = `@${email.split('@')[1] ?? ''}`;
          const [exactHmac, domainHmac] = await Promise.all([
            computeEmailHmac(c.env, shareId, email),
            computeEmailHmac(c.env, shareId, domain),
          ]);
          const matched = await c.env.DB.prepare(
            `SELECT 1 FROM share_recipients WHERE share_id = ?1 AND email_hmac IN (?2, ?3) LIMIT 1`,
          )
            .bind(shareId, exactHmac, domainHmac)
            .first();
          if (!matched) {
            return c.json(
              { error: 'Notification email must match the share recipient allowlist' },
              400,
            );
          }
        }
      }
      emailsToNotify = requestedEmails;
    }

    // Complete each R2 multipart upload and strictly verify actual stored byte size
    const completedKeys: string[] = [];
    let actualTotalBytes = 0;
    try {
      for (const submitted of input.files) {
        const dbFile = dbFileById.get(submitted.fileId)!;
        const completed = await completeEncryptedMultipartUpload(
          c.env,
          dbFile.r2_object_key,
          submitted.uploadId,
          submitted.parts,
        );
        completedKeys.push(dbFile.r2_object_key);

        if (completed.size !== dbFile.expected_ciphertext_size) {
          throw new Error(
            `R2 size mismatch for ${dbFile.id}: expected ${dbFile.expected_ciphertext_size}, stored ${completed.size}`,
          );
        }
        actualTotalBytes += completed.size;
      }
    } catch (err) {
      await deleteShareObjects(c.env, completedKeys).catch(() => undefined);
      for (const dbFile of dbFiles) {
        if (dbFile.r2_upload_id) {
          await abortMultipartUploadSafe(c.env, dbFile.r2_object_key, dbFile.r2_upload_id);
        }
      }
      await c.env.DB.prepare(
        `UPDATE shares SET status = 'abandoned', r2_deleted_at = ?2 WHERE id = ?1`,
      )
        .bind(shareId, nowSec)
        .run();
      await c.env.DB.prepare(`UPDATE share_files SET status = 'deleted' WHERE share_id = ?1`)
        .bind(shareId)
        .run();
      return c.json(
        { error: err instanceof Error ? err.message : 'Failed to finalize upload' },
        400,
      );
    }

    // Activate share in D1
    for (const submitted of input.files) {
      await c.env.DB.prepare(
        `UPDATE share_files
         SET status = 'ready', ciphertext_size = ?2, uploaded_bytes = ?2, r2_upload_id = NULL
         WHERE id = ?1 AND share_id = ?3`,
      )
        .bind(submitted.fileId, submitted.ciphertextSize, shareId)
        .run();
    }

    await c.env.DB.prepare(
      `UPDATE shares
       SET status = 'active',
           finalized_at = ?2,
           manifest_iv_b64 = ?3,
           manifest_ciphertext_b64 = ?4,
           total_ciphertext_bytes = ?5
       WHERE id = ?1`,
    )
      .bind(shareId, nowSec, input.manifestIvB64, input.manifestCiphertextB64, actualTotalBytes)
      .run();

    const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));
    await insertAuditLog(c.env.DB, {
      shareId,
      actorType: 'sender',
      actorId: user.id,
      event: 'share_created',
      ipHash,
      meta: {
        accessMode: share.access_mode,
        fileCount: share.file_count,
        totalCiphertextBytes: actualTotalBytes,
        maxDownloads: share.max_downloads,
        expiresAt: share.expires_at,
      },
      nowSec,
    });

    // Optional notification emails (never store or log validatedShareUrl)
    let notifiedCount = 0;
    if (validatedShareUrl && emailsToNotify.length > 0) {
      const senderName =
        [user.firstName, user.lastName].filter(Boolean).join(' ') || user.email;
      for (const toEmail of emailsToNotify) {
        try {
          await sendShareInviteEmail(c.env, {
            toEmail,
            senderName,
            senderEmail: user.email,
            shareUrl: validatedShareUrl,
            expiresAt: share.expires_at,
            isOneClick: share.max_downloads === 1,
            requiresEmailOtp:
              share.access_mode === 'email_otp' || share.access_mode === 'email_otp_and_password',
            requiresPassword:
              share.access_mode === 'password' || share.access_mode === 'email_otp_and_password',
          });
          notifiedCount++;
        } catch (err) {
          console.error(
            'Failed sending invite email:',
            err instanceof Error ? err.message : 'unknown',
          );
        }
      }
    }

    return c.json({
      id: shareId,
      status: 'active',
      expiresAt: share.expires_at,
      notifiedCount,
    });
  });

  // List authenticated sender's shares (never returns manifest_ciphertext_b64 or password_verifier_hash)
  routes.get('/', async (c) => {
    const user = c.get('authUser')!;
    const nowSec = Math.floor(Date.now() / 1000);
    const statusFilter = c.req.query('status');
    const limit = Math.min(100, Math.max(1, Number.parseInt(c.req.query('limit') ?? '50', 10) || 50));

    let rows: ShareRow[];
    if (statusFilter && ['active', 'expired', 'exhausted', 'revoked', 'locked'].includes(statusFilter)) {
      const res = await c.env.DB.prepare(
        `SELECT id, owner_id, owner_email, status, created_at, finalized_at, expires_at,
                revoked_at, r2_deleted_at, max_downloads, downloads_used, last_downloaded_at,
                access_mode, sender_label, file_count, total_ciphertext_bytes, notify_on_download
         FROM shares
         WHERE owner_id = ?1 AND status = ?2
         ORDER BY created_at DESC
         LIMIT ?3`,
      )
        .bind(user.id, statusFilter, limit)
        .all<ShareRow>();
      rows = res.results;
    } else {
      const res = await c.env.DB.prepare(
        `SELECT id, owner_id, owner_email, status, created_at, finalized_at, expires_at,
                revoked_at, r2_deleted_at, max_downloads, downloads_used, last_downloaded_at,
                access_mode, sender_label, file_count, total_ciphertext_bytes, notify_on_download
         FROM shares
         WHERE owner_id = ?1 AND status != 'abandoned'
         ORDER BY created_at DESC
         LIMIT ?2`,
      )
        .bind(user.id, limit)
        .all<ShareRow>();
      rows = res.results;
    }

    const shares = rows.map((r) => {
      let effectiveStatus = r.status;
      if (effectiveStatus === 'active' && r.expires_at <= nowSec) {
        effectiveStatus = 'expired';
      } else if (
        effectiveStatus === 'active' &&
        r.max_downloads !== null &&
        r.downloads_used >= r.max_downloads
      ) {
        effectiveStatus = 'exhausted';
      }
      return {
        id: r.id,
        status: effectiveStatus,
        createdAt: r.created_at,
        finalizedAt: r.finalized_at,
        expiresAt: r.expires_at,
        revokedAt: r.revoked_at,
        maxDownloads: r.max_downloads,
        downloadsUsed: r.downloads_used,
        lastDownloadedAt: r.last_downloaded_at,
        accessMode: r.access_mode,
        senderLabel: r.sender_label,
        fileCount: r.file_count,
        totalCiphertextBytes: r.total_ciphertext_bytes,
        notifyOnDownload: r.notify_on_download === 1,
      };
    });

    return c.json({ shares });
  });

  // Get owner detail + masked recipients + recent audit events
  routes.get('/:id', async (c) => {
    const user = c.get('authUser')!;
    const shareId = c.req.param('id');
    const row = await c.env.DB.prepare(
      `SELECT id, owner_id, owner_email, status, created_at, finalized_at, expires_at,
              revoked_at, r2_deleted_at, max_downloads, downloads_used, last_downloaded_at,
              access_mode, sender_label, file_count, total_ciphertext_bytes, notify_on_download
       FROM shares WHERE id = ?1`,
    )
      .bind(shareId)
      .first<ShareRow>();

    if (!row || row.owner_id !== user.id) {
      return c.json({ error: 'Share not found' }, 404);
    }

    const [recipientsRes, logsRes] = await Promise.all([
      c.env.DB.prepare(
        `SELECT match_type, masked_hint FROM share_recipients WHERE share_id = ?1`,
      )
        .bind(shareId)
        .all<{ match_type: string; masked_hint: string | null }>(),
      c.env.DB.prepare(
        `SELECT id, actor_type, event, meta_json, created_at
         FROM audit_logs
         WHERE share_id = ?1
         ORDER BY created_at DESC
         LIMIT 50`,
      )
        .bind(shareId)
        .all<{
          id: number;
          actor_type: string;
          event: string;
          meta_json: string | null;
          created_at: number;
        }>(),
    ]);

    return c.json({
      share: {
        id: row.id,
        status: row.status,
        createdAt: row.created_at,
        finalizedAt: row.finalized_at,
        expiresAt: row.expires_at,
        revokedAt: row.revoked_at,
        maxDownloads: row.max_downloads,
        downloadsUsed: row.downloads_used,
        lastDownloadedAt: row.last_downloaded_at,
        accessMode: row.access_mode,
        senderLabel: row.sender_label,
        fileCount: row.file_count,
        totalCiphertextBytes: row.total_ciphertext_bytes,
        notifyOnDownload: row.notify_on_download === 1,
      },
      recipients: recipientsRes.results.map((r) => ({
        matchType: r.match_type,
        maskedHint: r.masked_hint,
      })),
      auditLogs: logsRes.results.map((l) => ({
        id: l.id,
        actorType: l.actor_type,
        event: l.event,
        meta: l.meta_json ? (JSON.parse(l.meta_json) as Record<string, unknown>) : null,
        createdAt: l.created_at,
      })),
    });
  });

  // Patch active share (extend expiry within max cap, toggle notify, update label)
  routes.patch('/:id', async (c) => {
    const user = c.get('authUser')!;
    const shareId = c.req.param('id');
    const body = await c.req.json().catch(() => null);
    const parsed = PatchShareRequestSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid update payload', details: parsed.error.flatten() }, 400);
    }

    const row = await c.env.DB.prepare(`SELECT * FROM shares WHERE id = ?1`)
      .bind(shareId)
      .first<ShareRow>();
    if (!row || row.owner_id !== user.id) {
      return c.json({ error: 'Share not found' }, 404);
    }
    if (row.status !== 'active') {
      return c.json({ error: 'Only active shares can be updated' }, 409);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const maxExpiryDays = parsePositiveInt(c.env.MAX_EXPIRY_DAYS, DEFAULT_MAX_EXPIRY_DAYS);
    let nextExpiresAt = row.expires_at;
    if (parsed.data.expiresAt !== undefined) {
      const hardMax = row.created_at + maxExpiryDays * 86400;
      if (parsed.data.expiresAt < nowSec + 300 || parsed.data.expiresAt > hardMax) {
        return c.json(
          { error: `New expiration must be between 5 minutes from now and ${maxExpiryDays} days from creation` },
          400,
        );
      }
      nextExpiresAt = parsed.data.expiresAt;
    }

    const nextNotify =
      parsed.data.notifyOnDownload !== undefined
        ? parsed.data.notifyOnDownload
          ? 1
          : 0
        : row.notify_on_download;
    const nextLabel =
      parsed.data.senderLabel !== undefined ? parsed.data.senderLabel : row.sender_label;

    await c.env.DB.prepare(
      `UPDATE shares SET expires_at = ?2, notify_on_download = ?3, sender_label = ?4 WHERE id = ?1`,
    )
      .bind(shareId, nextExpiresAt, nextNotify, nextLabel)
      .run();

    return c.json({
      id: shareId,
      expiresAt: nextExpiresAt,
      notifyOnDownload: nextNotify === 1,
      senderLabel: nextLabel,
    });
  });

  // Immediate Kill Switch: revoke active share or abort in-progress upload & delete R2 objects
  routes.delete('/:id', async (c) => {
    const user = c.get('authUser')!;
    const shareId = c.req.param('id');
    const nowSec = Math.floor(Date.now() / 1000);

    const row = await c.env.DB.prepare(`SELECT * FROM shares WHERE id = ?1`)
      .bind(shareId)
      .first<ShareRow>();
    if (!row || row.owner_id !== user.id) {
      return c.json({ error: 'Share not found' }, 404);
    }

    const filesRes = await c.env.DB.prepare(
      `SELECT id, r2_object_key, r2_upload_id FROM share_files WHERE share_id = ?1`,
    )
      .bind(shareId)
      .all<{ id: string; r2_object_key: string; r2_upload_id: string | null }>();

    // Revoke active download grants immediately
    await c.env.DB.prepare(`DELETE FROM download_grants WHERE share_id = ?1`).bind(shareId).run();

    for (const f of filesRes.results) {
      if (f.r2_upload_id) {
        await abortMultipartUploadSafe(c.env, f.r2_object_key, f.r2_upload_id);
      }
    }

    let r2DeletedAt: number | null = row.r2_deleted_at;
    try {
      await deleteShareObjects(
        c.env,
        filesRes.results.map((f) => f.r2_object_key),
      );
      r2DeletedAt = nowSec;
      await c.env.DB.prepare(`UPDATE share_files SET status = 'deleted', r2_upload_id = NULL WHERE share_id = ?1`)
        .bind(shareId)
        .run();
    } catch (err) {
      console.error('Immediate R2 delete failed; cron cleanup will retry:', err);
    }

    const nextStatus = row.status === 'uploading' ? 'abandoned' : 'revoked';
    await c.env.DB.prepare(
      `UPDATE shares SET status = ?2, revoked_at = ?3, r2_deleted_at = ?4 WHERE id = ?1`,
    )
      .bind(shareId, nextStatus, nowSec, r2DeletedAt)
      .run();

    const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));
    await insertAuditLog(c.env.DB, {
      shareId,
      actorType: 'sender',
      actorId: user.id,
      event: nextStatus === 'abandoned' ? 'upload_aborted' : 'share_revoked',
      ipHash,
      nowSec,
    });

    return c.json({ id: shareId, status: nextStatus, deleted: r2DeletedAt !== null });
  });

  return routes;
}
