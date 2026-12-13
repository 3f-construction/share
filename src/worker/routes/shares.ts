import { Hono } from 'hono';
import {
  AES_GCM_TAG_BYTES,
  DEFAULT_MAX_EXPIRY_DAYS,
  DEFAULT_MAX_SHARE_BYTES,
  MAX_FILES_PER_SHARE,
  MAX_RECIPIENTS_PER_SHARE,
  MAX_UPLOAD_PART_BYTES,
  MULTIPART_PART_CIPHERTEXT_BYTES,
} from '../../shared/constants';
import { fromBase64Url } from '../../shared/crypto-format';
import {
  CreateShareRequestSchema,
  FinalizeShareRequestSchema,
  PatchShareRequestSchema,
} from '../../shared/types';
import { checkShareNotifyAllowed } from '../../shared/security-policy';
import { parsePositiveInt, type Env } from '../env';
import {
  deleteAuditLogById,
  getOwnerActiveStorageBytes,
  insertAuditLog,
  reserveShareInviteBatchSlot,
  updateAuditLogMeta,
} from '../db/queries';
import {
  assertSessionStillActive,
  requireAuthMiddleware,
  type AuthVariables,
} from '../middleware/auth';
import {
  boundedJsonError,
  getClientIp,
  hasOversizedArrayProp,
  normalizeIpForRateLimit,
  rateLimitMiddleware,
  readBoundedJson,
} from '../middleware/security';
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
const MAX_SHARE_INVITE_BATCHES_PER_HOUR = 25;
const MAX_SHARE_CREATE_JSON_BYTES = 64 * 1024; // 64 KiB
const MAX_SHARE_PATCH_JSON_BYTES = 4096; // 4 KiB
const MAX_SHARE_FINALIZE_JSON_BYTES = 1024 * 1024; // 1 MiB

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

/**
 * Strictly validates shareUrl origin, path, absence of userinfo/query, and rebuilds
 * the canonical URL server-side preserving only the client-side #fragment.
 */
function rebuildValidatedShareUrl(
  shareUrl: string,
  appUrl: string,
  shareId: string,
): string | null {
  try {
    const parsed = new URL(shareUrl);
    const expected = new URL(appUrl);
    if (parsed.origin !== expected.origin) return null;
    if (parsed.username !== '' || parsed.password !== '') return null;
    if (parsed.pathname !== `/s/${shareId}`) return null;
    if (parsed.search !== '') return null;
    if (parsed.hash && !/^#[A-Za-z0-9_-]{43}$/.test(parsed.hash)) return null;
    return `${expected.origin}/s/${shareId}${parsed.hash}`;
  } catch {
    return null;
  }
}

export function createShareRoutes() {
  const routes = new Hono<{ Bindings: Env; Variables: AuthVariables }>();

  routes.use('*', requireAuthMiddleware);

  // Create new share & initialize R2 multipart upload(s)
  routes.post('/', async (c) => {
    const jsonRes = await readBoundedJson(c.req.raw, MAX_SHARE_CREATE_JSON_BYTES);
    if (!jsonRes.ok) {
      const err = boundedJsonError(jsonRes.reason);
      return c.json({ error: err.error }, err.status);
    }
    if (!(await assertSessionStillActive(c))) {
      return c.json({ error: 'Authentication required' }, 401);
    }
    const user = c.get('authUser')!;
    if (
      hasOversizedArrayProp(jsonRes.data, 'files', MAX_FILES_PER_SHARE) ||
      hasOversizedArrayProp(jsonRes.data, 'recipients', MAX_RECIPIENTS_PER_SHARE)
    ) {
      return c.json({ error: 'Invalid share configuration' }, 400);
    }
    const parsed = CreateShareRequestSchema.safeParse(jsonRes.data);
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

    const maxActiveShares = parsePositiveInt(
      c.env.MAX_USER_ACTIVE_SHARES,
      DEFAULT_MAX_USER_ACTIVE_SHARES,
    );
    const maxActiveBytes = parsePositiveInt(
      c.env.MAX_USER_ACTIVE_BYTES,
      DEFAULT_MAX_USER_ACTIVE_BYTES,
    );

    const checkUserQuota = async () => {
      const [shareCountRow, combinedBytes] = await Promise.all([
        c.env.DB.prepare(
          `SELECT COUNT(*) AS cnt
           FROM shares
           WHERE owner_id = ?1
             AND (status = 'uploading' OR (status IN ('active', 'locked') AND expires_at > ?2))`,
        )
          .bind(user.id, nowSec)
          .first<{ cnt: number }>(),
        getOwnerActiveStorageBytes(c.env.DB, user.id, nowSec),
      ]);
      return { cnt: shareCountRow?.cnt ?? 0, bytes: combinedBytes };
    };

    const preUsage = await checkUserQuota();
    if ((preUsage?.cnt ?? 0) >= maxActiveShares) {
      return c.json(
        { error: `Active share limit reached (${maxActiveShares}). Revoke old shares first.` },
        429,
      );
    }
    if ((preUsage?.bytes ?? 0) + totalExpectedCiphertext > maxActiveBytes) {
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

      // Post-insert quota re-check closes concurrent parallel-create burst races
      const postUsage = await checkUserQuota();
      if (
        (postUsage?.cnt ?? 0) > maxActiveShares ||
        (postUsage?.bytes ?? 0) > maxActiveBytes
      ) {
        await c.env.DB.prepare(`DELETE FROM shares WHERE id = ?1`).bind(shareId).run();
        for (const u of createdUploads) {
          await abortMultipartUploadSafe(c.env, u.objectKey, u.uploadId);
        }
        return c.json({ error: 'Active share or storage quota exceeded.' }, 429);
      }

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
      await c.env.DB.prepare(`DELETE FROM shares WHERE id = ?1`).bind(shareId).run().catch(() => undefined);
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

  // Stream a single encrypted multipart chunk directly to R2 with known length & SSE-C
  routes.put('/:id/files/:fileId/parts/:partNumber', async (c) => {
    const user = c.get('authUser')!;
    const shareId = c.req.param('id');
    const fileId = c.req.param('fileId');
    const partNumber = Number.parseInt(c.req.param('partNumber'), 10);
    const uploadId = c.req.header('X-Upload-Id');

    if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10_000 || !uploadId) {
      return c.json({ error: 'Invalid partNumber or missing X-Upload-Id header' }, 400);
    }

    // R2 multipart uploadPart requires a known-length stream (Content-Length + FixedLengthStream)
    const contentLengthHeader = c.req.header('Content-Length');
    if (!contentLengthHeader || !/^\d+$/.test(contentLengthHeader.trim())) {
      return c.json({ error: 'Valid Content-Length header is required for part uploads' }, 411);
    }
    const contentLength = Number.parseInt(contentLengthHeader.trim(), 10);
    if (!Number.isSafeInteger(contentLength) || contentLength <= 0 || contentLength > MAX_UPLOAD_PART_BYTES) {
      return c.json(
        { error: `Part size must be between 1 byte and ${MAX_UPLOAD_PART_BYTES} bytes` },
        413,
      );
    }

    const fileRow = await c.env.DB.prepare(
      `SELECT f.*, s.owner_id, s.status AS share_status, s.finalized_at
       FROM share_files f
       INNER JOIN shares s ON s.id = f.share_id
       WHERE f.id = ?1 AND f.share_id = ?2`,
    )
      .bind(fileId, shareId)
      .first<ShareFileRow & { owner_id: string; share_status: string; finalized_at: number | null }>();

    if (!fileRow || fileRow.owner_id !== user.id) {
      return c.json({ error: 'Upload target not found' }, 404);
    }
    if (
      fileRow.share_status !== 'uploading' ||
      fileRow.status !== 'uploading' ||
      fileRow.finalized_at !== null
    ) {
      return c.json({ error: 'Share is no longer accepting uploads' }, 409);
    }
    if (fileRow.r2_upload_id !== uploadId) {
      return c.json({ error: 'Upload ID mismatch' }, 400);
    }
    if (contentLength > fileRow.expected_ciphertext_size) {
      return c.json({ error: 'Part size exceeds declared file ciphertext size' }, 413);
    }

    // Bound partNumber relative to the 16 MiB multipart part size
    const maxExpectedParts =
      Math.max(1, Math.ceil(fileRow.expected_ciphertext_size / MULTIPART_PART_CIPHERTEXT_BYTES)) + 2;
    if (partNumber > maxExpectedParts) {
      return c.json({ error: 'partNumber exceeds expected part count for this file' }, 400);
    }

    const bodyStream = c.req.raw.body;
    if (!bodyStream) {
      return c.json({ error: 'Empty request body' }, 400);
    }

    // Use workerd's native FixedLengthStream when available so R2 gets an exact-length stream
    // with zero JS TransformStream overhead and strict runtime length enforcement.
    let uploadBody: ReadableStream = bodyStream;
    if (typeof FixedLengthStream === 'function') {
      const fixed = new FixedLengthStream(contentLength);
      void bodyStream.pipeTo(fixed.writable).catch(() => undefined);
      uploadBody = fixed.readable;
    }

    try {
      const uploaded = await uploadEncryptedPart(
        c.env,
        shareId,
        fileRow.r2_object_key,
        uploadId,
        partNumber,
        uploadBody,
      );
      return c.json({ partNumber: uploaded.partNumber, etag: uploaded.etag });
    } catch (err) {
      console.error('Part upload failed:', err instanceof Error ? err.message : 'unknown');
      return c.json({ error: 'Failed to upload encrypted part' }, 500);
    }
  });

  // Finalize multipart uploads atomically: claim -> complete & verify sizes -> batch activate
  routes.post(
    '/:id/finalize',
    rateLimitMiddleware((env) => env.RL_GRANT, 'share_fin', 60),
    async (c) => {
      const shareId = c.req.param('id');
      const jsonRes = await readBoundedJson(c.req.raw, MAX_SHARE_FINALIZE_JSON_BYTES);
      if (!jsonRes.ok) {
        const err = boundedJsonError(jsonRes.reason);
        return c.json({ error: err.error }, err.status);
      }
      if (!(await assertSessionStillActive(c))) {
        return c.json({ error: 'Authentication required' }, 401);
      }
      const user = c.get('authUser')!;
    if (hasOversizedArrayProp(jsonRes.data, 'files', MAX_FILES_PER_SHARE)) {
      return c.json({ error: 'Invalid finalize payload' }, 400);
    }
    const parsed = FinalizeShareRequestSchema.safeParse(jsonRes.data);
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
        return c.json(
          { error: 'Submitted file size or chunkCount does not match initialized metadata' },
          400,
        );
      }
    }

    // Validate & rebuild optional notification shareUrl BEFORE claiming finalize
    let emailsToNotify: string[] = [];
    let rebuiltShareUrl: string | null = null;
    let notifyRateLimited = false;
    if (input.notifyRecipients?.enabled) {
      if (!checkShareNotifyAllowed(share.access_mode)) {
        return c.json(
          { error: 'Direct email notifications are only allowed for email-verified shares' },
          400,
        );
      }

      rebuiltShareUrl = input.notifyRecipients.shareUrl
        ? rebuildValidatedShareUrl(input.notifyRecipients.shareUrl, c.env.APP_URL, shareId)
        : null;
      if (!rebuiltShareUrl) {
        return c.json(
          { error: 'notifyRecipients.shareUrl must match this service origin and share path' },
          400,
        );
      }
      const requestedEmails = [
        ...new Set((input.notifyRecipients.emails ?? []).map((e) => e.trim().toLowerCase())),
      ];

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
      emailsToNotify = requestedEmails;
    }

    // Atomically claim finalization so overlapping finalize calls cannot race
    const claimed = await c.env.DB.prepare(
      `UPDATE shares
       SET finalized_at = ?2
       WHERE id = ?1 AND status = 'uploading' AND finalized_at IS NULL
       RETURNING id`,
    )
      .bind(shareId, nowSec)
      .first<{ id: string }>();

    if (!claimed) {
      return c.json({ error: 'Share finalization is already in progress or completed' }, 409);
    }

    // Complete each R2 multipart upload and strictly verify actual stored byte size
    const completedKeys: string[] = [];
    let actualTotalBytes = 0;
    let sizeMismatch = false;

    try {
      for (const submitted of input.files) {
        const dbFile = dbFileById.get(submitted.fileId)!;
        const completed = await completeEncryptedMultipartUpload(
          c.env,
          shareId,
          dbFile.r2_object_key,
          submitted.uploadId,
          submitted.parts,
        );
        completedKeys.push(dbFile.r2_object_key);

        if (completed.size !== dbFile.expected_ciphertext_size) {
          sizeMismatch = true;
          throw new Error('Uploaded file size did not match declared ciphertext size');
        }
        actualTotalBytes += completed.size;
      }
    } catch (err) {
      console.error('Multipart complete error:', {
        shareId,
        fileCount: input.files.length,
        partsPerFile: input.files.map((f) => f.parts.length),
        message: err instanceof Error ? err.message : 'unknown',
      });
      if (sizeMismatch) {
        // Hard integrity mismatch: delete all completed objects and abandon share
        const allKeys = dbFiles.map((f) => f.r2_object_key);
        let deletedAt: number | null = null;
        try {
          await deleteShareObjects(c.env, allKeys);
          deletedAt = nowSec;
        } catch {
          deletedAt = null;
        }
        for (const dbFile of dbFiles) {
          if (dbFile.r2_upload_id) {
            await abortMultipartUploadSafe(c.env, dbFile.r2_object_key, dbFile.r2_upload_id);
          }
        }
        await c.env.DB.batch([
          c.env.DB.prepare(
            `UPDATE shares SET status = 'abandoned', r2_deleted_at = ?2 WHERE id = ?1 AND status = 'uploading'`,
          ).bind(shareId, deletedAt),
          c.env.DB.prepare(`UPDATE share_files SET status = 'deleted' WHERE share_id = ?1`).bind(
            shareId,
          ),
        ]);
        return c.json({ error: 'Uploaded file size did not match declared ciphertext size' }, 400);
      }

      // Transient R2 error: release claim if no parts were finalized yet so client can retry
      if (completedKeys.length === 0) {
        await c.env.DB.prepare(
          `UPDATE shares SET finalized_at = NULL WHERE id = ?1 AND status = 'uploading'`,
        )
          .bind(shareId)
          .run();
      } else {
        const allKeys = dbFiles.map((f) => f.r2_object_key);
        let deletedAt: number | null = null;
        try {
          await deleteShareObjects(c.env, allKeys);
          deletedAt = nowSec;
        } catch {
          deletedAt = null;
        }
        for (const dbFile of dbFiles) {
          if (dbFile.r2_upload_id) {
            await abortMultipartUploadSafe(c.env, dbFile.r2_object_key, dbFile.r2_upload_id);
          }
        }
        await c.env.DB.batch([
          c.env.DB.prepare(
            `UPDATE shares SET status = 'abandoned', r2_deleted_at = ?2 WHERE id = ?1 AND status = 'uploading'`,
          ).bind(shareId, deletedAt),
          c.env.DB.prepare(
            `UPDATE share_files SET status = 'deleted', r2_upload_id = NULL WHERE share_id = ?1`,
          ).bind(shareId),
        ]);
      }
      return c.json({ error: 'Failed to finalize upload' }, 500);
    }

    // Activate share & mark all files ready atomically in one D1 batch, guarding status='uploading'
    const batchStatements: D1PreparedStatement[] = input.files.map((submitted) =>
      c.env.DB.prepare(
        `UPDATE share_files
         SET status = 'ready', ciphertext_size = ?2, uploaded_bytes = ?2, r2_upload_id = NULL
         WHERE id = ?1 AND share_id = ?3 AND status = 'uploading'`,
      ).bind(submitted.fileId, submitted.ciphertextSize, shareId),
    );
    batchStatements.push(
      c.env.DB.prepare(
        `UPDATE shares
         SET status = 'active',
             manifest_iv_b64 = ?2,
             manifest_ciphertext_b64 = ?3,
             total_ciphertext_bytes = ?4
         WHERE id = ?1 AND status = 'uploading' AND finalized_at = ?5`,
      ).bind(shareId, input.manifestIvB64, input.manifestCiphertextB64, actualTotalBytes, nowSec),
    );

    try {
      await c.env.DB.batch(batchStatements);
    } catch (err) {
      console.error('D1 batch activation failed:', err instanceof Error ? err.message : 'unknown');
      await deleteShareObjects(c.env, completedKeys).catch(() => undefined);
      await c.env.DB.prepare(
        `UPDATE shares SET status = 'abandoned' WHERE id = ?1 AND status = 'uploading'`,
      )
        .bind(shareId)
        .run()
        .catch(() => undefined);
      return c.json({ error: 'Failed to activate share' }, 500);
    }

    // Verify share wasn't concurrently revoked during finalization
    const activated = await c.env.DB.prepare(`SELECT status FROM shares WHERE id = ?1`)
      .bind(shareId)
      .first<{ status: string }>();
    if (activated?.status !== 'active') {
      await deleteShareObjects(c.env, completedKeys).catch(() => undefined);
      return c.json({ error: 'Share was revoked during finalization' }, 409);
    }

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

    // Optional notification emails with atomic hourly batch quota reservation (never store or log rebuiltShareUrl)
    let notifiedCount = 0;
    let notifyFailedCount = 0;
    if (rebuiltShareUrl && emailsToNotify.length > 0) {
      const slot = await reserveShareInviteBatchSlot(c.env.DB, {
        shareId,
        ownerId: user.id,
        perOwnerHourCap: MAX_SHARE_INVITE_BATCHES_PER_HOUR,
        ipHash,
        meta: {
          pending: true,
          recipientHints: emailsToNotify.map((e) => maskRecipientHint(e)),
        },
        nowSec,
      });

      if (!slot.reserved) {
        // Do not fail share activation after upload completed; skip email dispatch instead
        notifyRateLimited = true;
        notifyFailedCount = emailsToNotify.length;
      } else {
        const senderName =
          [user.firstName, user.lastName].filter(Boolean).join(' ') || user.email;
        for (const toEmail of emailsToNotify) {
          try {
            const sent = await sendShareInviteEmail(c.env, {
              toEmail,
              senderName,
              senderEmail: user.email,
              shareUrl: rebuiltShareUrl,
              expiresAt: share.expires_at,
              isOneClick: share.max_downloads === 1,
              requiresEmailOtp:
                share.access_mode === 'email_otp' || share.access_mode === 'email_otp_and_password',
              requiresPassword:
                share.access_mode === 'password' || share.access_mode === 'email_otp_and_password',
            });
            if (sent) {
              notifiedCount++;
            } else {
              notifyFailedCount++;
            }
          } catch (err) {
            notifyFailedCount++;
            console.error(
              'Failed sending invite email:',
              err instanceof Error ? err.message : 'unknown',
            );
          }
        }
        if (notifiedCount > 0 || notifyFailedCount > 0) {
          await updateAuditLogMeta(c.env.DB, slot.id, {
            notifiedCount,
            notifyFailedCount,
            recipientHints: emailsToNotify.map((e) => maskRecipientHint(e)),
          }).catch(() => undefined);
        } else {
          await deleteAuditLogById(c.env.DB, slot.id).catch(() => undefined);
        }
      }
    }

    return c.json({
      id: shareId,
      status: 'active',
      expiresAt: share.expires_at,
      notifiedCount,
      notifyFailedCount,
      ...(notifyRateLimited ? { notifyRateLimited: true } : {}),
    });
  },
  );

  // List authenticated sender's shares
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
      if ((effectiveStatus === 'active' || effectiveStatus === 'locked') && r.expires_at <= nowSec) {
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

  // Patch active/locked share (extend unexpired expiry within max cap, toggle notify, update label, or unlock)
  routes.patch('/:id', async (c) => {
    const shareId = c.req.param('id');
    const jsonRes = await readBoundedJson(c.req.raw, MAX_SHARE_PATCH_JSON_BYTES);
    if (!jsonRes.ok) {
      const err = boundedJsonError(jsonRes.reason);
      return c.json({ error: err.error }, err.status);
    }
    if (!(await assertSessionStillActive(c))) {
      return c.json({ error: 'Authentication required' }, 401);
    }
    const user = c.get('authUser')!;
    const parsed = PatchShareRequestSchema.safeParse(jsonRes.data);
    if (!parsed.success) {
      return c.json({ error: 'Invalid update payload', details: parsed.error.flatten() }, 400);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const row = await c.env.DB.prepare(`SELECT * FROM shares WHERE id = ?1`)
      .bind(shareId)
      .first<ShareRow>();
    if (!row || row.owner_id !== user.id) {
      return c.json({ error: 'Share not found' }, 404);
    }
    if (row.expires_at <= nowSec || (row.status !== 'active' && row.status !== 'locked')) {
      return c.json({ error: 'Expired or inactive shares cannot be modified' }, 409);
    }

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

    const shouldUnlock = parsed.data.unlock === true && row.status === 'locked';
    if (shouldUnlock) {
      const res = await c.env.DB.prepare(
        `UPDATE shares
         SET status = 'active', failed_auth_attempts = 0, locked_until = NULL,
             expires_at = ?2, notify_on_download = ?3, sender_label = ?4
         WHERE id = ?1 AND status = 'locked' AND expires_at > ?5`,
      )
        .bind(shareId, nextExpiresAt, nextNotify, nextLabel, nowSec)
        .run();
      if ((res.meta.changes ?? 0) === 0) {
        return c.json({ error: 'Share is no longer locked or has expired' }, 409);
      }
      await insertAuditLog(c.env.DB, {
        shareId,
        actorType: 'sender',
        actorId: user.id,
        event: 'share_unlocked',
        nowSec,
      });
    } else {
      const res = await c.env.DB.prepare(
        `UPDATE shares SET expires_at = ?2, notify_on_download = ?3, sender_label = ?4
         WHERE id = ?1 AND status IN ('active', 'locked') AND expires_at > ?5`,
      )
        .bind(shareId, nextExpiresAt, nextNotify, nextLabel, nowSec)
        .run();
      if ((res.meta.changes ?? 0) === 0) {
        return c.json({ error: 'Share is no longer active or has expired' }, 409);
      }
    }

    return c.json({
      id: shareId,
      status: shouldUnlock ? 'active' : row.status,
      expiresAt: nextExpiresAt,
      notifyOnDownload: nextNotify === 1,
      senderLabel: nextLabel,
    });
  });

  // Immediate Kill Switch: flip status FIRST, then revoke grants, then delete R2 objects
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

    // Preserve already-terminal statuses (abandoned/exhausted/expired/revoked) idempotently
    const isAlreadyTerminal =
      row.status === 'abandoned' ||
      row.status === 'exhausted' ||
      row.status === 'expired' ||
      row.status === 'revoked';
    if (isAlreadyTerminal && row.r2_deleted_at !== null) {
      return c.json({ id: shareId, status: row.status, deleted: true });
    }

    const nextStatus = isAlreadyTerminal
      ? row.status
      : row.status === 'uploading'
        ? 'abandoned'
        : 'revoked';

    // 1. Flip status (if non-terminal) and revoke all download grants atomically FIRST
    const [statusUpdateRes] = await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE shares SET status = ?2, revoked_at = ?3
         WHERE id = ?1 AND status NOT IN ('abandoned', 'exhausted', 'expired', 'revoked')`,
      ).bind(shareId, nextStatus, nowSec),
      c.env.DB.prepare(`DELETE FROM download_grants WHERE share_id = ?1`).bind(shareId),
    ]);
    const statusFlipped = (statusUpdateRes?.meta.changes ?? 0) > 0;

    const filesRes = await c.env.DB.prepare(
      `SELECT id, r2_object_key, r2_upload_id FROM share_files WHERE share_id = ?1`,
    )
      .bind(shareId)
      .all<{ id: string; r2_object_key: string; r2_upload_id: string | null }>();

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
      await c.env.DB.batch([
        c.env.DB.prepare(
          `UPDATE share_files SET status = 'deleted', r2_upload_id = NULL WHERE share_id = ?1`,
        ).bind(shareId),
        c.env.DB.prepare(`UPDATE shares SET r2_deleted_at = ?2 WHERE id = ?1`).bind(
          shareId,
          nowSec,
        ),
      ]);
    } catch (err) {
      console.error('Immediate R2 delete failed; cron cleanup will retry:', err);
    }

    if (statusFlipped) {
      const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));
      await insertAuditLog(c.env.DB, {
        shareId,
        actorType: 'sender',
        actorId: user.id,
        event: nextStatus === 'abandoned' ? 'upload_aborted' : 'share_revoked',
        ipHash,
        nowSec,
      });
    }

    const current = await c.env.DB.prepare(`SELECT status FROM shares WHERE id = ?1`)
      .bind(shareId)
      .first<{ status: string }>();

    return c.json({
      id: shareId,
      status: current?.status ?? nextStatus,
      deleted: r2DeletedAt !== null,
    });
  });

  return routes;
}
