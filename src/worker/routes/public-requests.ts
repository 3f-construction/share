import { Hono } from 'hono';
import {
  AES_GCM_TAG_BYTES,
  CRYPTO_FRAME_PLAINTEXT_BYTES,
  DEFAULT_MAX_SHARE_BYTES,
  MAX_FILES_PER_SHARE,
  MAX_UPLOAD_PART_BYTES,
  MULTIPART_PART_CIPHERTEXT_BYTES,
  STALE_FINALIZE_CLAIM_SECONDS,
  STALE_UPLOAD_CLAIM_SECONDS,
} from '../../shared/constants';
import {
  FinalizeFileRequestUploadSchema,
  StartFileRequestUploadSchema,
  type PublicFileRequestInfo,
} from '../../shared/types';
import {
  checkPlaintextMetadataAllowed,
  checkRequestAbortFence,
  checkRequestFinalizePostAction,
  checkRequestUploadWindow,
} from '../../shared/security-policy';
import {
  deleteScopedRequestFiles,
  getOwnerActiveStorageBytes,
  insertAuditLog,
} from '../db/queries';
import { isOwnerAuthorized, parsePositiveInt, type Env } from '../env';
import {
  boundedJsonError,
  getClientIp,
  hasOversizedArrayProp,
  normalizeIpForRateLimit,
  rateLimitMiddleware,
  readBoundedJson,
} from '../middleware/security';
import {
  computeIpHash,
  randomBase64Url,
  sha256Hex,
  timingSafeEqualStrings,
} from '../services/crypto';
import { sendFileRequestFulfilledEmail } from '../services/email';
import {
  abortMultipartUploadSafe,
  buildRequestR2ObjectKey,
  completeEncryptedMultipartUpload,
  createEncryptedMultipartUpload,
  deleteShareObjects,
  requestSsecScope,
  uploadEncryptedPart,
} from '../services/r2';
import { verifyTurnstileToken } from '../services/turnstile';
import type { FileRequestFileRow, FileRequestRow } from './requests';

const DEFAULT_MAX_USER_ACTIVE_BYTES = 10 * 1024 * 1024 * 1024; // 10 GiB
const MAX_START_JSON_BYTES = 64 * 1024; // 64 KiB
const MAX_FINALIZE_JSON_BYTES = 1024 * 1024; // 1 MiB (covers 384 KiB manifest + 50 files x parts)

interface FileRequestWithOwnerRow extends FileRequestRow {
  live_owner_email: string;
  live_owner_domain: string;
  live_owner_email_verified: number;
  live_owner_deauthorized_at: number | null;
}

/**
 * Deletes only R2 objects from `completedKeys` that are NOT currently marked 'ready'
 * in file_request_files. This cleans up orphaned objects from losing finalize races
 * (e.g. concurrent revoke/expiry/reclaim) while strictly preserving any ready objects
 * committed by a winning finalize (Bend law: fulfilled_request_never_cleaned_by_losing_finalize).
 */
async function cleanupOrphanedCompletedKeys(
  env: Env,
  requestId: string,
  completedKeys: string[],
): Promise<void> {
  if (completedKeys.length === 0) return;
  try {
    const readyRows = await env.DB.prepare(
      `SELECT r2_object_key FROM file_request_files WHERE request_id = ?1 AND status = 'ready'`,
    )
      .bind(requestId)
      .all<{ r2_object_key: string }>();
    const readyKeys = new Set(readyRows.results.map((r) => r.r2_object_key));
    const orphaned = completedKeys.filter((k) => !readyKeys.has(k));
    if (orphaned.length > 0) {
      await deleteShareObjects(env, orphaned).catch(() => undefined);
    }
  } catch {
    // Fail safe: never delete R2 keys if ready-row verification fails
  }
}

async function releaseFinalizeClaimToPending(
  env: Env,
  requestId: string,
  claimTokenHash: string | null,
  finalizeClaimTs: number,
  files: Array<{ id: string; r2_object_key: string; r2_upload_id: string | null }>,
): Promise<boolean> {
  if (!claimTokenHash) return false;
  let released: { id: string } | null = null;
  try {
    released = await env.DB.prepare(
      `UPDATE file_requests
       SET status = 'pending',
           upload_claim_token_hash = NULL,
           upload_claimed_at = NULL,
           fulfilled_at = NULL
       WHERE id = ?1
         AND status = 'uploading'
         AND upload_claim_token_hash = ?2
         AND fulfilled_at = ?3
       RETURNING id`,
    )
      .bind(requestId, claimTokenHash, finalizeClaimTs)
      .first<{ id: string }>();
  } catch {
    return false;
  }

  if (!released) {
    return false;
  }

  for (const f of files) {
    if (f.r2_upload_id) {
      await abortMultipartUploadSafe(env, f.r2_object_key, f.r2_upload_id);
    }
  }
  if (files.length > 0) {
    await deleteShareObjects(
      env,
      files.map((f) => f.r2_object_key),
    ).catch(() => undefined);
    await deleteScopedRequestFiles(
      env.DB,
      requestId,
      files.map((f) => f.id),
    ).catch(() => undefined);
  }
  return true;
}

async function verifyUploadClaimToken(
  tokenHeader: string | undefined,
  storedHash: string | null,
): Promise<boolean> {
  if (!tokenHeader || !storedHash) return false;
  const presentedHash = await sha256Hex(tokenHeader.trim());
  return timingSafeEqualStrings(presentedHash, storedHash);
}

function isValidP256PublicJwk(raw: string): boolean {
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    return (
      parsed.kty === 'EC' &&
      parsed.crv === 'P-256' &&
      typeof parsed.x === 'string' &&
      typeof parsed.y === 'string' &&
      !('d' in parsed)
    );
  } catch {
    return false;
  }
}

export function createPublicFileRequestRoutes() {
  const routes = new Hono<{ Bindings: Env }>();

  // Public request info for 3rd-party upload page (NEVER exposes owner email or private keys)
  routes.get('/:id', async (c) => {
    const requestId = c.req.param('id');
    const nowSec = Math.floor(Date.now() / 1000);

    const row = await c.env.DB.prepare(
      `SELECT r.*,
              u.email AS live_owner_email,
              u.domain AS live_owner_domain,
              u.email_verified AS live_owner_email_verified,
              u.deauthorized_at AS live_owner_deauthorized_at
       FROM file_requests r
       INNER JOIN users u ON u.id = r.owner_id
       WHERE r.id = ?1`,
    )
      .bind(requestId)
      .first<FileRequestWithOwnerRow>();

    if (!row) {
      return c.json({ error: 'File request not found' }, 404);
    }

    if (row.status === 'fulfilled' || row.status === 'burned') {
      return c.json(
        { error: 'This one-time file request link has already been used.', status: 'fulfilled' },
        410,
      );
    }
    if (
      row.status === 'revoked' ||
      !isOwnerAuthorized(
        c.env,
        row.live_owner_domain,
        row.live_owner_email_verified,
        row.live_owner_deauthorized_at,
      )
    ) {
      return c.json(
        { error: 'This file request has been cancelled by the requester.', status: 'revoked' },
        410,
      );
    }
    if (row.status === 'expired' || row.link_expires_at <= nowSec) {
      return c.json(
        { error: 'This file request link has expired.', status: 'expired' },
        410,
      );
    }

    const isActivelyUploading =
      row.status === 'uploading' &&
      row.upload_claimed_at !== null &&
      row.upload_claimed_at > nowSec - STALE_UPLOAD_CLAIM_SECONDS &&
      (row.fulfilled_at === null || row.fulfilled_at > nowSec - STALE_FINALIZE_CLAIM_SECONDS);

    if (isActivelyUploading) {
      return c.json(
        {
          error: 'An upload is currently in progress for this one-time link. Please wait or ask the requester for a new link.',
          status: 'uploading',
        },
        409,
      );
    }

    const maxShareBytes = parsePositiveInt(c.env.MAX_SHARE_BYTES, DEFAULT_MAX_SHARE_BYTES);
    const info: PublicFileRequestInfo = {
      id: row.id,
      status: 'pending',
      title: row.title,
      instructions: row.instructions,
      requesterName:
        row.owner_name && !row.owner_name.includes('@')
          ? row.owner_name
          : '3F Construction Team',
      linkExpiresAt: row.link_expires_at,
      maxShareBytes,
      encryptionMode: row.encryption_mode,
      publicKeyJwk: row.encryption_mode === 'e2ee_passphrase' ? row.public_key_jwk : null,
      turnstileSiteKey: c.env.TURNSTILE_SITE_KEY || null,
    };

    return c.json(info);
  });

  // Atomically claim the one-time link and initialize R2 multipart upload(s)
  routes.post(
    '/:id/start',
    rateLimitMiddleware((env) => env.RL_GRANT, 'req_start', 60),
    async (c) => {
      const requestId = c.req.param('id');
      const jsonRes = await readBoundedJson(c.req.raw, MAX_START_JSON_BYTES);
      if (!jsonRes.ok) {
        const err = boundedJsonError(jsonRes.reason);
        return c.json({ error: err.error }, err.status);
      }
      if (hasOversizedArrayProp(jsonRes.data, 'files', MAX_FILES_PER_SHARE)) {
        return c.json({ error: 'Invalid upload initialization payload' }, 400);
      }
      const parsed = StartFileRequestUploadSchema.safeParse(jsonRes.data);
      if (!parsed.success) {
        return c.json(
          { error: 'Invalid upload initialization payload', details: parsed.error.flatten() },
          400,
        );
      }
      const input = parsed.data;
      const nowSec = Math.floor(Date.now() / 1000);

      const clientIp = getClientIp(c.req.raw);
      const turnstileOk = await verifyTurnstileToken(c.env, input.turnstileToken, clientIp);
      if (!turnstileOk) {
        return c.json({ error: 'Human verification failed. Please complete the check and try again.' }, 400);
      }

      const row = await c.env.DB.prepare(
        `SELECT r.*,
                u.email AS live_owner_email,
                u.domain AS live_owner_domain,
                u.email_verified AS live_owner_email_verified,
                u.deauthorized_at AS live_owner_deauthorized_at
         FROM file_requests r
         INNER JOIN users u ON u.id = r.owner_id
         WHERE r.id = ?1`,
      )
        .bind(requestId)
        .first<FileRequestWithOwnerRow>();

      if (!row) {
        return c.json({ error: 'File request not found' }, 404);
      }
      if (row.status === 'fulfilled' || row.status === 'burned') {
        return c.json({ error: 'This one-time upload link has already been used' }, 410);
      }
      if (
        row.status === 'revoked' ||
        !isOwnerAuthorized(
          c.env,
          row.live_owner_domain,
          row.live_owner_email_verified,
          row.live_owner_deauthorized_at,
        )
      ) {
        return c.json({ error: 'This file request has been cancelled' }, 410);
      }
      if (row.status === 'expired' || row.link_expires_at <= nowSec) {
        return c.json({ error: 'This file request link has expired' }, 410);
      }

      const maxShareBytes = parsePositiveInt(c.env.MAX_SHARE_BYTES, DEFAULT_MAX_SHARE_BYTES);
      const totalChunks = input.files.reduce((sum, f) => sum + f.chunkCount, 0);
      const totalExpected = input.files.reduce((sum, f) => sum + f.expectedSize, 0);
      const maxAllowed =
        row.encryption_mode === 'e2ee_passphrase'
          ? maxShareBytes + totalChunks * AES_GCM_TAG_BYTES
          : maxShareBytes;
      if (totalExpected > maxAllowed) {
        return c.json({ error: 'Upload exceeds the maximum allowed size' }, 413);
      }

      // Enforce requester's combined MAX_USER_ACTIVE_BYTES storage quota across shares + file requests
      const maxUserActiveBytes = parsePositiveInt(
        c.env.MAX_USER_ACTIVE_BYTES,
        DEFAULT_MAX_USER_ACTIVE_BYTES,
      );
      const existingActiveBytes = await getOwnerActiveStorageBytes(
        c.env.DB,
        row.owner_id,
        nowSec,
      );
      const isStaleExistingClaim =
        row.status === 'uploading' &&
        ((row.upload_claimed_at !== null &&
          row.upload_claimed_at <= nowSec - STALE_UPLOAD_CLAIM_SECONDS &&
          (row.fulfilled_at === null || row.fulfilled_at <= nowSec - STALE_FINALIZE_CLAIM_SECONDS)) ||
          (row.fulfilled_at !== null && row.fulfilled_at <= nowSec - STALE_FINALIZE_CLAIM_SECONDS));
      const ownStaleBytes = isStaleExistingClaim
        ? ((
            await c.env.DB.prepare(
              `SELECT COALESCE(SUM(expected_size), 0) AS bytes
               FROM file_request_files
               WHERE request_id = ?1 AND status = 'uploading'`,
            )
              .bind(requestId)
              .first<{ bytes: number }>()
          )?.bytes ?? 0)
        : 0;
      if (Math.max(0, existingActiveBytes - ownStaleBytes) + totalExpected > maxUserActiveBytes) {
        return c.json(
          { error: 'Requester active storage quota exceeded. Please contact the requester.' },
          413,
        );
      }

      // Per-mode file metadata validation
      for (const f of input.files) {
        if (row.encryption_mode === 'e2ee_passphrase') {
          if (f.chunkCount < 1) {
            return c.json({ error: 'Encrypted files must specify chunkCount >= 1' }, 400);
          }
          const minSize =
            f.chunkCount === 1
              ? AES_GCM_TAG_BYTES
              : (f.chunkCount - 1) * (CRYPTO_FRAME_PLAINTEXT_BYTES + AES_GCM_TAG_BYTES) +
                1 +
                AES_GCM_TAG_BYTES;
          const maxSize = f.chunkCount * (CRYPTO_FRAME_PLAINTEXT_BYTES + AES_GCM_TAG_BYTES);
          if (f.expectedSize < minSize || f.expectedSize > maxSize) {
            return c.json({ error: 'Encrypted file size is inconsistent with chunkCount' }, 400);
          }
        } else if (!f.fileName || f.fileName.trim().length === 0) {
          return c.json({ error: 'Each file must include a filename' }, 400);
        }
      }

      // Atomically claim the one-time upload slot
      const uploadToken = randomBase64Url(32);
      const uploadTokenHash = await sha256Hex(uploadToken);
      const staleCutoff = nowSec - STALE_UPLOAD_CLAIM_SECONDS;
      const staleFinalizeCutoff = nowSec - STALE_FINALIZE_CLAIM_SECONDS;

      const claimed = await c.env.DB.prepare(
        `UPDATE file_requests
         SET status = 'uploading',
             upload_claim_token_hash = ?2,
             upload_claimed_at = ?3,
             fulfilled_at = NULL
         WHERE id = ?1
           AND link_expires_at > ?3
           AND (
             status = 'pending' OR
             (
               status = 'uploading'
               AND (
                 (
                   upload_claimed_at IS NOT NULL
                   AND upload_claimed_at <= ?4
                   AND (fulfilled_at IS NULL OR fulfilled_at <= ?5)
                 )
                 OR (fulfilled_at IS NOT NULL AND fulfilled_at <= ?5)
               )
             )
           )
         RETURNING id`,
      )
        .bind(requestId, uploadTokenHash, nowSec, staleCutoff, staleFinalizeCutoff)
        .first<{ id: string }>();

      if (!claimed) {
        return c.json(
          { error: 'This one-time link is already in use, fulfilled, or expired' },
          409,
        );
      }

      // Clean up any leftover files from a reclaimed stale uploading attempt
      const staleFiles = await c.env.DB.prepare(
        `SELECT id, r2_object_key, r2_upload_id FROM file_request_files WHERE request_id = ?1 AND status = 'uploading'`,
      )
        .bind(requestId)
        .all<{ id: string; r2_object_key: string; r2_upload_id: string | null }>();
      for (const sf of staleFiles.results) {
        if (sf.r2_upload_id) {
          await abortMultipartUploadSafe(c.env, sf.r2_object_key, sf.r2_upload_id);
        }
      }
      if (staleFiles.results.length > 0) {
        await deleteShareObjects(
          c.env,
          staleFiles.results.map((sf) => sf.r2_object_key),
        ).catch(() => undefined);
        await deleteScopedRequestFiles(
          c.env.DB,
          requestId,
          staleFiles.results.map((sf) => sf.id),
        ).catch(() => undefined);
      }

      const createdUploads: Array<{
        fileId: string;
        fileIndex: number;
        objectKey: string;
        uploadId: string;
        fileName: string | null;
        mimeType: string | null;
        expectedSize: number;
        chunkCount: number;
      }> = [];

      const ssecScope = requestSsecScope(requestId);
      try {
        for (const f of input.files) {
          const fileId = `rf_${randomBase64Url(12)}`;
          const objectKey = buildRequestR2ObjectKey(requestId, fileId);
          const mp = await createEncryptedMultipartUpload(c.env, ssecScope, objectKey);
          createdUploads.push({
            fileId,
            fileIndex: f.fileIndex,
            objectKey,
            uploadId: mp.uploadId,
            fileName: row.encryption_mode === 'e2ee_passphrase' ? null : (f.fileName ?? null),
            mimeType:
              row.encryption_mode === 'e2ee_passphrase'
                ? null
                : (f.mimeType || 'application/octet-stream'),
            expectedSize: f.expectedSize,
            chunkCount: f.chunkCount,
          });
        }

        for (const u of createdUploads) {
          await c.env.DB.prepare(
            `INSERT INTO file_request_files (
               id, request_id, file_index, r2_object_key, r2_upload_id,
               file_name, mime_type, expected_size, chunk_count, status, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'uploading', ?10)`,
          )
            .bind(
              u.fileId,
              requestId,
              u.fileIndex,
              u.objectKey,
              u.uploadId,
              u.fileName,
              u.mimeType,
              u.expectedSize,
              u.chunkCount,
              nowSec,
            )
            .run();
        }

        // Post-insert quota re-check & claim verification closes concurrent burst & revoke-vs-start races
        const postActiveBytes = await getOwnerActiveStorageBytes(c.env.DB, row.owner_id, nowSec);
        const stillClaimed = await c.env.DB.prepare(
          `SELECT id FROM file_requests
           WHERE id = ?1 AND status = 'uploading' AND upload_claim_token_hash = ?2`,
        )
          .bind(requestId, uploadTokenHash)
          .first<{ id: string }>();

        if (!stillClaimed || postActiveBytes > maxUserActiveBytes) {
          for (const u of createdUploads) {
            await abortMultipartUploadSafe(c.env, u.objectKey, u.uploadId);
          }
          await deleteScopedRequestFiles(
            c.env.DB,
            requestId,
            createdUploads.map((u) => u.fileId),
          ).catch(() => undefined);
          await c.env.DB.prepare(
            `UPDATE file_requests
             SET status = 'pending', upload_claim_token_hash = NULL, upload_claimed_at = NULL, fulfilled_at = NULL
             WHERE id = ?1 AND status = 'uploading' AND upload_claim_token_hash = ?2`,
          )
            .bind(requestId, uploadTokenHash)
            .run()
            .catch(() => undefined);
          if (!stillClaimed) {
            return c.json({ error: 'This file request is no longer active' }, 409);
          }
          return c.json(
            { error: 'Requester active storage quota exceeded. Please contact the requester.' },
            413,
          );
        }
      } catch (err) {
        for (const u of createdUploads) {
          await abortMultipartUploadSafe(c.env, u.objectKey, u.uploadId);
        }
        await deleteScopedRequestFiles(
          c.env.DB,
          requestId,
          createdUploads.map((u) => u.fileId),
        ).catch(() => undefined);
        await c.env.DB.prepare(
          `UPDATE file_requests
           SET status = 'pending', upload_claim_token_hash = NULL, upload_claimed_at = NULL, fulfilled_at = NULL
           WHERE id = ?1 AND upload_claim_token_hash = ?2`,
        )
          .bind(requestId, uploadTokenHash)
          .run()
          .catch(() => undefined);
        throw err;
      }

      return c.json(
        {
          uploadToken,
          files: createdUploads.map((u) => ({
            fileId: u.fileId,
            fileIndex: u.fileIndex,
            uploadId: u.uploadId,
          })),
        },
        201,
      );
    },
  );

  // Stream one 16 MiB multipart chunk to R2 with per-request SSE-C
  routes.put('/:id/files/:fileId/parts/:partNumber', async (c) => {
    const requestId = c.req.param('id');
    const fileId = c.req.param('fileId');
    const partNumber = Number.parseInt(c.req.param('partNumber'), 10);
    const uploadId = c.req.header('X-Upload-Id');
    const uploadToken = c.req.header('X-Request-Upload-Token');

    if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10_000 || !uploadId || !uploadToken) {
      return c.json({ error: 'Missing required upload headers or invalid partNumber' }, 400);
    }

    const contentLengthHeader = c.req.header('Content-Length');
    if (!contentLengthHeader || !/^\d+$/.test(contentLengthHeader.trim())) {
      return c.json({ error: 'Valid Content-Length header is required for part uploads' }, 411);
    }
    const contentLength = Number.parseInt(contentLengthHeader.trim(), 10);
    if (!Number.isSafeInteger(contentLength) || contentLength < 0 || contentLength > MAX_UPLOAD_PART_BYTES) {
      return c.json({ error: `Part size exceeds maximum (${MAX_UPLOAD_PART_BYTES} bytes)` }, 413);
    }

    const fileRow = await c.env.DB.prepare(
      `SELECT f.*,
              r.status AS req_status,
              r.upload_claim_token_hash,
              r.link_expires_at,
              r.upload_claimed_at,
              u.domain AS live_owner_domain,
              u.email_verified AS live_owner_email_verified,
              u.deauthorized_at AS live_owner_deauthorized_at
       FROM file_request_files f
       INNER JOIN file_requests r ON r.id = f.request_id
       INNER JOIN users u ON u.id = r.owner_id
       WHERE f.id = ?1 AND f.request_id = ?2`,
    )
      .bind(fileId, requestId)
      .first<
        FileRequestFileRow & {
          req_status: string;
          upload_claim_token_hash: string | null;
          link_expires_at: number;
          upload_claimed_at: number | null;
          live_owner_domain: string;
          live_owner_email_verified: number;
          live_owner_deauthorized_at: number | null;
        }
      >();

    if (!fileRow) {
      return c.json({ error: 'Upload target not found' }, 404);
    }
    const tokenValid = await verifyUploadClaimToken(uploadToken, fileRow.upload_claim_token_hash);
    if (!tokenValid) {
      return c.json({ error: 'Invalid or expired upload session token' }, 403);
    }
    if (
      !isOwnerAuthorized(
        c.env,
        fileRow.live_owner_domain,
        fileRow.live_owner_email_verified,
        fileRow.live_owner_deauthorized_at,
      )
    ) {
      return c.json({ error: 'This file request has been cancelled' }, 410);
    }
    const nowSec = Math.floor(Date.now() / 1000);
    const linkExpired = fileRow.link_expires_at <= nowSec;
    const uploadClaimStale =
      fileRow.upload_claimed_at === null ||
      fileRow.upload_claimed_at <= nowSec - STALE_UPLOAD_CLAIM_SECONDS;
    if (linkExpired) {
      return c.json({ error: 'This file request link has expired' }, 410);
    }
    if (uploadClaimStale) {
      return c.json({ error: 'Upload session has expired' }, 410);
    }
    if (
      !checkRequestUploadWindow({
        status: fileRow.req_status,
        tokenValid,
        linkExpired,
        claimStale: uploadClaimStale,
      }) ||
      fileRow.status !== 'uploading'
    ) {
      return c.json({ error: 'File request is no longer accepting uploads' }, 409);
    }
    if (fileRow.r2_upload_id !== uploadId) {
      return c.json({ error: 'Upload ID mismatch' }, 400);
    }
    if (contentLength === 0 && fileRow.expected_size !== 0) {
      return c.json({ error: 'Empty part is only valid for 0-byte files' }, 400);
    }
    if (contentLength > fileRow.expected_size) {
      return c.json({ error: 'Part size exceeds declared file size' }, 413);
    }

    const maxExpectedParts =
      Math.max(1, Math.ceil(Math.max(1, fileRow.expected_size) / MULTIPART_PART_CIPHERTEXT_BYTES)) + 2;
    if (partNumber > maxExpectedParts) {
      return c.json({ error: 'partNumber exceeds expected part count' }, 400);
    }

    let uploadBody: ReadableStream | ArrayBuffer;
    if (contentLength === 0) {
      uploadBody = new ArrayBuffer(0);
    } else {
      const bodyStream = c.req.raw.body;
      if (!bodyStream) {
        return c.json({ error: 'Empty request body' }, 400);
      }
      if (typeof FixedLengthStream === 'function') {
        const fixed = new FixedLengthStream(contentLength);
        void bodyStream.pipeTo(fixed.writable).catch(() => undefined);
        uploadBody = fixed.readable;
      } else {
        uploadBody = bodyStream;
      }
    }

    try {
      const uploaded = await uploadEncryptedPart(
        c.env,
        requestSsecScope(requestId),
        fileRow.r2_object_key,
        uploadId,
        partNumber,
        uploadBody,
      );
      return c.json({ partNumber: uploaded.partNumber, etag: uploaded.etag });
    } catch (err) {
      console.error('Request part upload failed:', err instanceof Error ? err.message : 'unknown');
      return c.json({ error: 'Failed to upload file part' }, 500);
    }
  });

  // Finalize one-time 3rd-party upload: verify token/expiry before parsing body, atomically claim finalize, complete R2 multipart, notify requester
  routes.post(
    '/:id/finalize',
    rateLimitMiddleware((env) => env.RL_GRANT, 'req_finalize', 60),
    async (c) => {
      const requestId = c.req.param('id');
      const uploadToken = c.req.header('X-Request-Upload-Token');
      if (!uploadToken || uploadToken.length < 16 || uploadToken.length > 256) {
        return c.json({ error: 'Invalid or missing upload session token' }, 403);
      }

      const preBodyNowSec = Math.floor(Date.now() / 1000);
      const row = await c.env.DB.prepare(
        `SELECT r.*,
                u.email AS live_owner_email,
                u.domain AS live_owner_domain,
                u.email_verified AS live_owner_email_verified,
                u.deauthorized_at AS live_owner_deauthorized_at
         FROM file_requests r
         INNER JOIN users u ON u.id = r.owner_id
         WHERE r.id = ?1`,
      )
        .bind(requestId)
        .first<FileRequestWithOwnerRow>();

      if (!row) {
        return c.json({ error: 'File request not found' }, 404);
      }
      const tokenValid = await verifyUploadClaimToken(uploadToken, row.upload_claim_token_hash);
      if (!tokenValid) {
        return c.json({ error: 'Invalid or expired upload session token' }, 403);
      }
      if (
        !isOwnerAuthorized(
          c.env,
          row.live_owner_domain,
          row.live_owner_email_verified,
          row.live_owner_deauthorized_at,
        )
      ) {
        return c.json({ error: 'This file request has been cancelled' }, 410);
      }
      if (row.link_expires_at <= preBodyNowSec) {
        return c.json({ error: 'This file request link expired before finalization' }, 410);
      }
      if (
        row.upload_claimed_at === null ||
        row.upload_claimed_at <= preBodyNowSec - STALE_UPLOAD_CLAIM_SECONDS
      ) {
        return c.json({ error: 'Upload session has expired' }, 410);
      }
      const preBodyStaleFinalizeCutoff = preBodyNowSec - STALE_FINALIZE_CLAIM_SECONDS;
      if (
        row.status !== 'uploading' ||
        (row.fulfilled_at !== null && row.fulfilled_at > preBodyStaleFinalizeCutoff)
      ) {
        return c.json({ error: 'File request cannot be finalized in its current state' }, 409);
      }

      const jsonRes = await readBoundedJson(c.req.raw, MAX_FINALIZE_JSON_BYTES);
      if (!jsonRes.ok) {
        const err = boundedJsonError(jsonRes.reason);
        return c.json({ error: err.error }, err.status);
      }
      if (hasOversizedArrayProp(jsonRes.data, 'files', MAX_FILES_PER_SHARE)) {
        return c.json({ error: 'Invalid finalize payload' }, 400);
      }
      const parsed = FinalizeFileRequestUploadSchema.safeParse(jsonRes.data);
      if (!parsed.success) {
        return c.json(
          { error: 'Invalid finalize payload', details: parsed.error.flatten() },
          400,
        );
      }
      const input = parsed.data;

      // Strict mode-specific validation
      const isE2ee = row.encryption_mode === 'e2ee_passphrase';
      if (isE2ee) {
        if (
          !input.ephemeralPublicKeyJwk ||
          !isValidP256PublicJwk(input.ephemeralPublicKeyJwk) ||
          !input.wrappedFileKeyB64 ||
          !input.wrappedFileKeyIvB64 ||
          !input.shareSaltB64 ||
          !input.manifestIvB64 ||
          !input.manifestCiphertextB64
        ) {
          return c.json({ error: 'Missing or invalid E2EE encryption envelope' }, 400);
        }
      } else {
        if (!input.submitterName || !input.fileDescription) {
          return c.json({ error: 'Your name and a file description are required' }, 400);
        }
      }

      // Recompute fresh post-body timestamp before claiming finalization so slow-streamed
      // bodies cannot bypass link_expires_at or mint an immediately stale fulfilled_at fence.
      const claimNowSec = Math.floor(Date.now() / 1000);
      const claimLinkExpired = row.link_expires_at <= claimNowSec;
      const claimUploadStale =
        row.upload_claimed_at === null ||
        row.upload_claimed_at <= claimNowSec - STALE_UPLOAD_CLAIM_SECONDS;
      if (claimLinkExpired) {
        return c.json({ error: 'This file request link expired before finalization' }, 410);
      }
      if (claimUploadStale) {
        return c.json({ error: 'Upload session has expired' }, 410);
      }
      if (
        !checkRequestUploadWindow({
          status: row.status,
          tokenValid,
          linkExpired: claimLinkExpired,
          claimStale: claimUploadStale,
        })
      ) {
        return c.json({ error: 'File request cannot be finalized in its current state' }, 409);
      }
      const staleFinalizeCutoff = claimNowSec - STALE_FINALIZE_CLAIM_SECONDS;

      const dbFilesRes = await c.env.DB.prepare(
        `SELECT * FROM file_request_files WHERE request_id = ?1 AND status = 'uploading' ORDER BY file_index ASC`,
      )
        .bind(requestId)
        .all<FileRequestFileRow>();
      const dbFiles = dbFilesRes.results;

      if (dbFiles.length !== input.files.length) {
        const latest = await c.env.DB.prepare(
          `SELECT status, fulfilled_at FROM file_requests WHERE id = ?1`,
        )
          .bind(requestId)
          .first<{ status: string; fulfilled_at: number | null }>();
        if (
          !latest ||
          latest.status !== 'uploading' ||
          (latest.fulfilled_at !== null && latest.fulfilled_at > staleFinalizeCutoff)
        ) {
          return c.json({ error: 'Upload finalization is already in progress or completed' }, 409);
        }
        return c.json({ error: 'Finalized file count does not match initialized files' }, 400);
      }

      const dbFileById = new Map(dbFiles.map((f) => [f.id, f]));
      for (const submitted of input.files) {
        const dbFile = dbFileById.get(submitted.fileId);
        if (!dbFile || dbFile.r2_upload_id !== submitted.uploadId) {
          return c.json({ error: 'Unknown fileId or uploadId mismatch' }, 400);
        }
        if (submitted.actualSize !== dbFile.expected_size) {
          return c.json({ error: 'Submitted file size does not match initialized size' }, 400);
        }
      }

      // Atomically claim finalization using fresh claimNowSec so concurrent /finalize requests
      // cannot race R2 completion, audit logs, or emails, nor bypass link_expires_at.
      const finClaim = await c.env.DB.prepare(
        `UPDATE file_requests
         SET fulfilled_at = ?2
         WHERE id = ?1
           AND status = 'uploading'
           AND upload_claim_token_hash = ?3
           AND (fulfilled_at IS NULL OR fulfilled_at <= ?4)
           AND link_expires_at > ?2
         RETURNING id`,
      )
        .bind(requestId, claimNowSec, row.upload_claim_token_hash, staleFinalizeCutoff)
        .first<{ id: string }>();

      if (!finClaim) {
        return c.json({ error: 'Upload finalization is already in progress or completed' }, 409);
      }

      const ssecScope = requestSsecScope(requestId);
      const completedKeys: string[] = [];
      let actualTotalBytes = 0;
      let sizeMismatch = false;

      try {
        for (const submitted of input.files) {
          const dbFile = dbFileById.get(submitted.fileId)!;
          const completed = await completeEncryptedMultipartUpload(
            c.env,
            ssecScope,
            dbFile.r2_object_key,
            submitted.uploadId,
            submitted.parts,
          );
          completedKeys.push(dbFile.r2_object_key);

          if (completed.size !== dbFile.expected_size) {
            sizeMismatch = true;
            throw new Error('Uploaded file size did not match declared size');
          }
          actualTotalBytes += completed.size;
        }
      } catch (err) {
        console.error('File request multipart complete error:', {
          requestId,
          fileCount: input.files.length,
          message: err instanceof Error ? err.message : 'unknown',
        });
        if (sizeMismatch) {
          const released = await releaseFinalizeClaimToPending(
            c.env,
            requestId,
            row.upload_claim_token_hash,
            claimNowSec,
            dbFiles,
          );
          if (!released) {
            await cleanupOrphanedCompletedKeys(c.env, requestId, completedKeys);
          }
          return c.json({ error: 'Uploaded file size did not match declared size' }, 400);
        }
        // Transient R2 error: if no files committed yet, release finalize claim so client can retry
        if (completedKeys.length === 0) {
          await c.env.DB.prepare(
            `UPDATE file_requests
             SET fulfilled_at = NULL
             WHERE id = ?1
               AND status = 'uploading'
               AND upload_claim_token_hash = ?2
               AND fulfilled_at = ?3`,
          )
            .bind(requestId, row.upload_claim_token_hash, claimNowSec)
            .run()
            .catch(() => undefined);
        } else {
          // Delete ALL dbFiles keys (including the failing file in case R2 committed it) and release claim to pending
          const released = await releaseFinalizeClaimToPending(
            c.env,
            requestId,
            row.upload_claim_token_hash,
            claimNowSec,
            dbFiles,
          );
          if (!released) {
            await cleanupOrphanedCompletedKeys(c.env, requestId, completedKeys);
          }
        }
        return c.json({ error: 'Failed to finalize upload' }, 500);
      }

      // Recompute fresh post-R2 timestamp before final activation
      const activateNowSec = Math.floor(Date.now() / 1000);
      if (row.link_expires_at <= activateNowSec) {
        const released = await releaseFinalizeClaimToPending(
          c.env,
          requestId,
          row.upload_claim_token_hash,
          claimNowSec,
          dbFiles,
        );
        if (!released) {
          await cleanupOrphanedCompletedKeys(c.env, requestId, completedKeys);
        }
        return c.json({ error: 'This file request link expired before finalization' }, 410);
      }

      // Final quota check before activating (guarded so any D1 error releases the finalize claim)
      const maxUserActiveBytes = parsePositiveInt(
        c.env.MAX_USER_ACTIVE_BYTES,
        DEFAULT_MAX_USER_ACTIVE_BYTES,
      );
      let currentActiveBytes: number;
      try {
        currentActiveBytes = await getOwnerActiveStorageBytes(c.env.DB, row.owner_id, activateNowSec);
      } catch (err) {
        console.error(
          'Final quota check failed during request finalize:',
          err instanceof Error ? err.message : 'unknown',
        );
        const released = await releaseFinalizeClaimToPending(
          c.env,
          requestId,
          row.upload_claim_token_hash,
          claimNowSec,
          dbFiles,
        );
        if (!released) {
          await cleanupOrphanedCompletedKeys(c.env, requestId, completedKeys);
        }
        return c.json({ error: 'Failed to finalize upload' }, 500);
      }
      if (currentActiveBytes > maxUserActiveBytes) {
        const released = await releaseFinalizeClaimToPending(
          c.env,
          requestId,
          row.upload_claim_token_hash,
          claimNowSec,
          dbFiles,
        );
        if (!released) {
          await cleanupOrphanedCompletedKeys(c.env, requestId, completedKeys);
        }
        return c.json(
          { error: 'Requester active storage quota exceeded. Please contact the requester.' },
          413,
        );
      }

      const retentionExpiresAt = activateNowSec + row.retention_days * 86400;
      const allowPlaintextMetadata = checkPlaintextMetadataAllowed(row.encryption_mode);
      const metadataJson =
        allowPlaintextMetadata && input.metadata ? JSON.stringify(input.metadata) : null;

      // Fence every file-row transition on our exact active finalize claim AND fresh link_expires_at
      // so a superseded or expired finalize can never flip rows to 'ready' or leave orphan rows
      const batchStatements: D1PreparedStatement[] = input.files.map((submitted) =>
        c.env.DB.prepare(
          `UPDATE file_request_files
           SET status = 'ready', actual_size = ?2, r2_upload_id = NULL
           WHERE id = ?1
             AND request_id = ?3
             AND status = 'uploading'
             AND EXISTS (
               SELECT 1 FROM file_requests
               WHERE id = ?3
                 AND status = 'uploading'
                 AND upload_claim_token_hash = ?4
                 AND fulfilled_at = ?5
                 AND link_expires_at > ?6
             )`,
        ).bind(
          submitted.fileId,
          submitted.actualSize,
          requestId,
          row.upload_claim_token_hash,
          claimNowSec,
          activateNowSec,
        ),
      );
      batchStatements.push(
        c.env.DB.prepare(
          `UPDATE file_requests
           SET status = 'fulfilled',
               fulfilled_at = ?16,
               retention_expires_at = ?3,
               upload_claim_token_hash = NULL,
               upload_claimed_at = NULL,
               submitter_name = ?4,
               file_description = ?5,
               metadata_json = ?6,
               ephemeral_public_key_jwk = ?7,
               wrapped_file_key_b64 = ?8,
               wrapped_file_key_iv_b64 = ?9,
               share_salt_b64 = ?10,
               manifest_iv_b64 = ?11,
               manifest_ciphertext_b64 = ?12,
               file_count = ?13,
               total_bytes = ?14
           WHERE id = ?1
             AND status = 'uploading'
             AND upload_claim_token_hash = ?15
             AND fulfilled_at = ?2
             AND link_expires_at > ?16
           RETURNING id`,
        ).bind(
          requestId,
          claimNowSec,
          retentionExpiresAt,
          allowPlaintextMetadata ? (input.submitterName ?? null) : null,
          allowPlaintextMetadata ? (input.fileDescription ?? null) : null,
          metadataJson,
          isE2ee ? (input.ephemeralPublicKeyJwk ?? null) : null,
          isE2ee ? (input.wrappedFileKeyB64 ?? null) : null,
          isE2ee ? (input.wrappedFileKeyIvB64 ?? null) : null,
          isE2ee ? (input.shareSaltB64 ?? null) : null,
          isE2ee ? (input.manifestIvB64 ?? null) : null,
          isE2ee ? (input.manifestCiphertextB64 ?? null) : null,
          input.files.length,
          actualTotalBytes,
          row.upload_claim_token_hash,
          activateNowSec,
        ),
      );

      let batchResults: D1Result<unknown>[];
      try {
        batchResults = await c.env.DB.batch(batchStatements);
      } catch (err) {
        console.error('D1 batch request activation failed:', err instanceof Error ? err.message : 'unknown');
        const released = await releaseFinalizeClaimToPending(
          c.env,
          requestId,
          row.upload_claim_token_hash,
          claimNowSec,
          dbFiles,
        );
        if (!released) {
          await cleanupOrphanedCompletedKeys(c.env, requestId, completedKeys);
        }
        return c.json({ error: 'Failed to finalize upload' }, 500);
      }

      // Check the atomic RETURNING id from our exact activation UPDATE (immune to same-second collisions)
      const reqUpdateRes = batchResults[batchResults.length - 1];
      const activatedByThisCall = (reqUpdateRes?.results?.length ?? 0) === 1;
      if (!activatedByThisCall) {
        // Consult Bend-proven fencing policy: only release the DB claim if WE still exclusively own it.
        const check = await c.env.DB.prepare(
          `SELECT status, fulfilled_at, upload_claim_token_hash FROM file_requests WHERE id = ?1`,
        )
          .bind(requestId)
          .first<{
            status: string;
            fulfilled_at: number | null;
            upload_claim_token_hash: string | null;
          }>();
        const postAction = checkRequestFinalizePostAction({
          activatedByThisCall: false,
          currentStatus: check?.status ?? 'expired',
          tokenStillMatches: check?.upload_claim_token_hash === row.upload_claim_token_hash,
          finalizeTsStillMatches: check?.fulfilled_at === claimNowSec,
        });
        if (postAction === 'release_own_claim') {
          const released = await releaseFinalizeClaimToPending(
            c.env,
            requestId,
            row.upload_claim_token_hash,
            claimNowSec,
            dbFiles,
          );
          if (!released) {
            await cleanupOrphanedCompletedKeys(c.env, requestId, completedKeys);
          }
        } else {
          // Never touch ready objects of a fulfilled request, but clean up orphaned R2 keys
          // left behind when concurrent revoke/expiry/reclaim superseded this finalize.
          await cleanupOrphanedCompletedKeys(c.env, requestId, completedKeys);
        }
        return c.json({ error: 'File request was cancelled or expired during upload' }, 409);
      }

      const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));
      await insertAuditLog(c.env.DB, {
        shareId: requestId,
        actorType: 'recipient',
        actorId: isE2ee ? 'zero-knowledge-uploader' : (input.submitterName ?? null),
        event: 'request_fulfilled',
        ipHash,
        meta: {
          fileCount: input.files.length,
          totalBytes: actualTotalBytes,
          encryptionMode: row.encryption_mode,
        },
        nowSec: activateNowSec,
      });

      if (row.notify_on_upload === 1) {
        const liveOwner = await c.env.DB.prepare(
          `SELECT email, domain, email_verified, deauthorized_at FROM users WHERE id = ?1`,
        )
          .bind(row.owner_id)
          .first<{
            email: string;
            domain: string;
            email_verified: number;
            deauthorized_at: number | null;
          }>();

        if (
          liveOwner &&
          isOwnerAuthorized(
            c.env,
            liveOwner.domain,
            liveOwner.email_verified,
            liveOwner.deauthorized_at,
          )
        ) {
          const sendNotification = sendFileRequestFulfilledEmail(c.env, {
            toOwnerEmail: liveOwner.email,
            requestId,
            title: row.title,
            submitterName: isE2ee ? null : (input.submitterName ?? null),
            fileDescription: isE2ee ? null : (input.fileDescription ?? null),
            fileCount: input.files.length,
            totalBytes: actualTotalBytes,
            retentionExpiresAt,
            isZeroKnowledge: isE2ee,
          }).catch((err) => {
            console.error(
              'Failed sending request fulfilled email:',
              err instanceof Error ? err.message : 'unknown',
            );
          });

          try {
            c.executionCtx.waitUntil(sendNotification);
          } catch {
            await sendNotification;
          }
        }
      }

      return c.json({
        status: 'fulfilled',
        fileCount: input.files.length,
        totalBytes: actualTotalBytes,
      });
    },
  );

  // Abort an in-progress 3rd-party upload and release the one-time link back to pending
  routes.post(
    '/:id/abort',
    rateLimitMiddleware((env) => env.RL_GRANT, 'req_abort', 60),
    async (c) => {
      const requestId = c.req.param('id');
      const uploadToken = c.req.header('X-Request-Upload-Token');

      const row = await c.env.DB.prepare(`SELECT * FROM file_requests WHERE id = ?1`)
        .bind(requestId)
        .first<FileRequestRow>();

      if (!row) {
        return c.json({ error: 'File request not found' }, 404);
      }
      const tokenValid = await verifyUploadClaimToken(uploadToken, row.upload_claim_token_hash);
      if (!tokenValid) {
        return c.json({ error: 'Invalid upload session token' }, 403);
      }
      const nowSec = Math.floor(Date.now() / 1000);
      const staleFinalizeCutoff = nowSec - STALE_FINALIZE_CLAIM_SECONDS;
      if (row.status !== 'uploading') {
        return c.json({ status: row.status, aborted: false });
      }
      if (row.fulfilled_at !== null && row.fulfilled_at > staleFinalizeCutoff) {
        return c.json({ status: row.status, aborted: false }, 409);
      }

      // Snapshot file IDs/keys before transitioning status; never mutate R2 until the guarded UPDATE wins
      const files = await c.env.DB.prepare(
        `SELECT id, r2_object_key, r2_upload_id FROM file_request_files WHERE request_id = ?1 AND status = 'uploading'`,
      )
        .bind(requestId)
        .all<{ id: string; r2_object_key: string; r2_upload_id: string | null }>();

      const abortedClaim = await c.env.DB.prepare(
        `UPDATE file_requests
         SET status = 'pending',
             upload_claim_token_hash = NULL,
             upload_claimed_at = NULL,
             fulfilled_at = NULL
         WHERE id = ?1
           AND status = 'uploading'
           AND upload_claim_token_hash = ?2
           AND (fulfilled_at IS NULL OR fulfilled_at <= ?3)
         RETURNING id`,
      )
        .bind(requestId, row.upload_claim_token_hash, staleFinalizeCutoff)
        .first<{ id: string }>();

      const hasFreshFinalizeClaim =
        row.fulfilled_at !== null && row.fulfilled_at > staleFinalizeCutoff;
      const abortDecision = checkRequestAbortFence({
        currentStatus: row.status,
        tokenValid,
        hasFreshFinalizeClaim,
        wonGuardedUpdate: Boolean(abortedClaim),
      });
      if (abortDecision !== 'abort_and_clean') {
        const latest = await c.env.DB.prepare(`SELECT status FROM file_requests WHERE id = ?1`)
          .bind(requestId)
          .first<{ status: string }>();
        return c.json({ status: latest?.status ?? row.status, aborted: false }, 409);
      }

      for (const f of files.results) {
        if (f.r2_upload_id) {
          await abortMultipartUploadSafe(c.env, f.r2_object_key, f.r2_upload_id);
        }
      }
      if (files.results.length > 0) {
        await deleteShareObjects(
          c.env,
          files.results.map((f) => f.r2_object_key),
        ).catch(() => undefined);
        await deleteScopedRequestFiles(
          c.env.DB,
          requestId,
          files.results.map((f) => f.id),
        ).catch(() => undefined);
      }

      return c.json({ status: 'pending', aborted: true });
    },
  );

  return routes;
}
