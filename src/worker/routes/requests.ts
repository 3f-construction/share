import { Hono } from 'hono';
import { DEFAULT_MAX_EXPIRY_DAYS } from '../../shared/constants';
import { checkRequestOwnerAccess } from '../../shared/security-policy';
import {
  CreateFileRequestSchema,
  SendFileRequestInviteSchema,
  type FileRequestEncryptionMode,
  type FileRequestStatus,
  type FileRequestSubmissionMetadata,
  type OwnerFileRequestDetail,
  type OwnerFileRequestSummary,
} from '../../shared/types';
import {
  deleteAuditLogById,
  insertAuditLog,
  reserveRequestInviteSlot,
} from '../db/queries';
import { parsePositiveInt, type Env } from '../env';
import {
  assertSessionStillActive,
  requireAuthMiddleware,
  type AuthVariables,
} from '../middleware/auth';
import {
  boundedJsonError,
  getClientIp,
  normalizeIpForRateLimit,
  rateLimitMiddleware,
  readBoundedJson,
} from '../middleware/security';
import { computeIpHash, maskRecipientHint, randomBase64Url } from '../services/crypto';
import { sendFileRequestInviteEmail } from '../services/email';
import {
  abortMultipartUploadSafe,
  deleteShareObjects,
  getEncryptedObject,
  requestSsecScope,
} from '../services/r2';

const DEFAULT_MAX_USER_ACTIVE_REQUESTS = 50;
const MAX_INVITES_PER_REQUEST = 5;
const MAX_REQUEST_INVITES_PER_USER_PER_HOUR = 25;
const MAX_REQUEST_JSON_BYTES = 32 * 1024; // 32 KiB

export interface FileRequestRow {
  id: string;
  owner_id: string;
  owner_email: string;
  owner_name: string | null;
  status: FileRequestStatus;
  created_at: number;
  link_expires_at: number;
  retention_days: number;
  retention_expires_at: number | null;
  fulfilled_at: number | null;
  revoked_at: number | null;
  r2_deleted_at: number | null;
  title: string;
  instructions: string | null;
  recipient_email: string | null;
  burn_after_download: number;
  notify_on_upload: number;
  encryption_mode: FileRequestEncryptionMode;
  public_key_jwk: string | null;
  wrapped_private_key_b64: string | null;
  private_key_iv_b64: string | null;
  passphrase_salt_b64: string | null;
  ephemeral_public_key_jwk: string | null;
  wrapped_file_key_b64: string | null;
  wrapped_file_key_iv_b64: string | null;
  share_salt_b64: string | null;
  manifest_iv_b64: string | null;
  manifest_ciphertext_b64: string | null;
  upload_claim_token_hash: string | null;
  upload_claimed_at: number | null;
  submitter_name: string | null;
  file_description: string | null;
  metadata_json: string | null;
  file_count: number;
  total_bytes: number;
  downloads_used: number;
  last_downloaded_at: number | null;
}

export interface FileRequestFileRow {
  id: string;
  request_id: string;
  file_index: number;
  r2_object_key: string;
  r2_upload_id: string | null;
  file_name: string | null;
  mime_type: string | null;
  expected_size: number;
  actual_size: number;
  chunk_count: number;
  status: string;
}

function computeEffectiveStatus(row: FileRequestRow, nowSec: number): FileRequestStatus {
  if (row.status === 'pending' && row.link_expires_at <= nowSec) {
    return 'expired';
  }
  if (
    row.status === 'fulfilled' &&
    row.retention_expires_at !== null &&
    row.retention_expires_at <= nowSec
  ) {
    return 'expired';
  }
  return row.status;
}

function formatSummary(
  row: FileRequestRow,
  appUrl: string,
  nowSec: number,
): OwnerFileRequestSummary {
  const baseUrl = (appUrl || 'https://share.3fconstruction.net').replace(/\/$/, '');
  return {
    id: row.id,
    status: computeEffectiveStatus(row, nowSec),
    title: row.title,
    instructions: row.instructions,
    recipientEmail: row.recipient_email,
    encryptionMode: row.encryption_mode,
    burnAfterDownload: row.burn_after_download === 1,
    notifyOnUpload: row.notify_on_upload === 1,
    createdAt: row.created_at,
    linkExpiresAt: row.link_expires_at,
    retentionDays: row.retention_days,
    retentionExpiresAt: row.retention_expires_at,
    fulfilledAt: row.fulfilled_at,
    submitterName: row.submitter_name,
    fileDescription: row.file_description,
    fileCount: row.file_count,
    totalBytes: row.total_bytes,
    downloadsUsed: row.downloads_used,
    lastDownloadedAt: row.last_downloaded_at,
    requestUrl: `${baseUrl}/r/${row.id}`,
  };
}

const WINDOWS_RESERVED_BASENAME_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;

export function buildContentDisposition(rawName: string | null, fallbackName: string): string {
  const raw = rawName || fallbackName;
  const wellFormed =
    typeof (raw as unknown as { toWellFormed?: () => string }).toWellFormed === 'function'
      ? (raw as unknown as { toWellFormed: () => string }).toWellFormed()
      : raw;
  let cleaned = wellFormed
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069/\\:<>|?*"]+/g, '_')
    .trim();
  if (!cleaned || /^\.+$/.test(cleaned)) {
    cleaned = fallbackName;
  } else {
    cleaned = cleaned
      .replace(/[. ]+$/g, '')
      .replace(/\.\.+/g, '_')
      .replace(/^\.+/, '_')
      .replace(/[. ]+$/g, '')
      .trim();
  }
  const codePoints = Array.from(cleaned);
  if (codePoints.length > 180) {
    cleaned = codePoints.slice(0, 180).join('').replace(/[. ]+$/g, '').trim();
  }
  if (!cleaned || /^\.+$/.test(cleaned)) {
    cleaned = fallbackName;
  }
  const dotIdx = cleaned.indexOf('.');
  const baseName = dotIdx === -1 ? cleaned : cleaned.slice(0, dotIdx);
  if (WINDOWS_RESERVED_BASENAME_RE.test(baseName)) {
    cleaned = `_${cleaned}`;
  }
  const asciiFallback = cleaned.replace(/[^\x20-\x7E]/g, '_').replace(/"/g, "'");
  const encoded = encodeURIComponent(cleaned);
  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encoded}`;
}

function parseSingleByteRange(
  header: string | null,
  totalSize: number,
): { offset: number; length: number; end: number } | 'unsatisfiable' | null {
  if (!header) return null;
  const match = /^bytes=(\d*)-(\d*)$/i.exec(header.trim());
  if (!match) return null;
  const startRaw = match[1];
  const endRaw = match[2];
  if (!startRaw && !endRaw) return null;

  let start: number;
  let end: number;
  if (!startRaw && endRaw) {
    const suffixLen = Number.parseInt(endRaw, 10);
    if (!Number.isSafeInteger(suffixLen) || suffixLen <= 0) return 'unsatisfiable';
    start = Math.max(0, totalSize - suffixLen);
    end = totalSize - 1;
  } else {
    start = Number.parseInt(startRaw!, 10);
    end = endRaw ? Number.parseInt(endRaw, 10) : totalSize - 1;
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end)) return 'unsatisfiable';
  }
  if (totalSize === 0 || start < 0 || start >= totalSize || end < start) {
    return 'unsatisfiable';
  }
  const clampedEnd = Math.min(end, totalSize - 1);
  return { offset: start, length: clampedEnd - start + 1, end: clampedEnd };
}

export function createFileRequestRoutes() {
  const routes = new Hono<{ Bindings: Env; Variables: AuthVariables }>();

  routes.use('*', requireAuthMiddleware);

  // Create a unique one-time 3rd-party file request
  routes.post('/', rateLimitMiddleware((env) => env.RL_GRANT, 'req_create', 60), async (c) => {
    const jsonRes = await readBoundedJson(c.req.raw, MAX_REQUEST_JSON_BYTES);
    if (!jsonRes.ok) {
      const err = boundedJsonError(jsonRes.reason);
      return c.json({ error: err.error }, err.status);
    }
    if (!(await assertSessionStillActive(c))) {
      return c.json({ error: 'Authentication required' }, 401);
    }
    const user = c.get('authUser')!;
    const parsed = CreateFileRequestSchema.safeParse(jsonRes.data);
    if (!parsed.success) {
      return c.json(
        { error: 'Invalid file request configuration', details: parsed.error.flatten() },
        400,
      );
    }
    const input = parsed.data;
    const nowSec = Math.floor(Date.now() / 1000);

    const maxExpiryDays = parsePositiveInt(c.env.MAX_EXPIRY_DAYS, DEFAULT_MAX_EXPIRY_DAYS);
    if (input.linkExpiresInSeconds > maxExpiryDays * 86400) {
      return c.json({ error: `Link expiration cannot exceed ${maxExpiryDays} days` }, 400);
    }

    const maxActiveRequests = parsePositiveInt(
      c.env.MAX_USER_ACTIVE_SHARES,
      DEFAULT_MAX_USER_ACTIVE_REQUESTS,
    );
    const countActiveRequests = () =>
      c.env.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM file_requests
         WHERE owner_id = ?1
           AND (
             (status = 'pending' AND link_expires_at > ?2) OR
             status = 'uploading' OR
             (status = 'fulfilled' AND (retention_expires_at IS NULL OR retention_expires_at > ?2))
           )`,
      )
        .bind(user.id, nowSec)
        .first<{ cnt: number }>();

    const activeCountRow = await countActiveRequests();
    if ((activeCountRow?.cnt ?? 0) >= maxActiveRequests) {
      return c.json(
        { error: `Active file request limit reached (${maxActiveRequests}). Delete old requests first.` },
        429,
      );
    }

    const requestId = randomBase64Url(12);
    const linkExpiresAt = nowSec + input.linkExpiresInSeconds;
    const ownerName =
      [user.firstName, user.lastName].filter(Boolean).join(' ') || '3F Construction Team';
    const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));

    // Atomically reserve the hourly invite email quota slot before persisting or emailing
    let inviteReservationId: number | null = null;
    if (input.sendInviteEmail && input.recipientEmail) {
      const slot = await reserveRequestInviteSlot(c.env.DB, {
        requestId,
        ownerId: user.id,
        perRequestCap: MAX_INVITES_PER_REQUEST,
        perOwnerHourCap: MAX_REQUEST_INVITES_PER_USER_PER_HOUR,
        ipHash,
        meta: { recipientHint: maskRecipientHint(input.recipientEmail) },
        nowSec,
      });
      if (!slot.reserved) {
        return c.json(
          { error: 'Hourly invitation email limit reached. Copy and share the link manually.' },
          429,
        );
      }
      inviteReservationId = slot.id;
    }

    try {
      await c.env.DB.prepare(
        `INSERT INTO file_requests (
           id, owner_id, owner_email, owner_name, status, created_at, link_expires_at,
           retention_days, title, instructions, recipient_email,
           burn_after_download, notify_on_upload, encryption_mode,
           public_key_jwk, wrapped_private_key_b64, private_key_iv_b64, passphrase_salt_b64
         ) VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)`,
      )
        .bind(
          requestId,
          user.id,
          user.email,
          ownerName,
          nowSec,
          linkExpiresAt,
          input.retentionDays,
          input.title,
          input.instructions ?? null,
          input.recipientEmail ?? null,
          input.burnAfterDownload ? 1 : 0,
          input.notifyOnUpload ? 1 : 0,
          input.encryptionMode,
          input.publicKeyJwk ?? null,
          input.wrappedPrivateKeyB64 ?? null,
          input.privateKeyIvB64 ?? null,
          input.passphraseSaltB64 ?? null,
        )
        .run();
    } catch (err) {
      if (inviteReservationId !== null) {
        await deleteAuditLogById(c.env.DB, inviteReservationId).catch(() => undefined);
      }
      throw err;
    }

    // Post-insert quota re-check closes concurrent parallel-create burst races before sending email or logging
    const postCountRow = await countActiveRequests();
    if ((postCountRow?.cnt ?? 0) > maxActiveRequests) {
      await c.env.DB.prepare(`DELETE FROM file_requests WHERE id = ?1`).bind(requestId).run();
      if (inviteReservationId !== null) {
        await deleteAuditLogById(c.env.DB, inviteReservationId).catch(() => undefined);
      }
      return c.json(
        { error: `Active file request limit reached (${maxActiveRequests}). Delete old requests first.` },
        429,
      );
    }

    const baseUrl = (c.env.APP_URL || 'https://share.3fconstruction.net').replace(/\/$/, '');
    const requestUrl = `${baseUrl}/r/${requestId}`;

    let inviteSent = false;
    let inviteFailed = false;
    if (input.sendInviteEmail && input.recipientEmail) {
      try {
        const sent = await sendFileRequestInviteEmail(c.env, {
          toEmail: input.recipientEmail,
          requesterName: ownerName,
          requesterEmail: user.email,
          title: input.title,
          instructions: input.instructions ?? null,
          requestUrl,
          linkExpiresAt,
          isZeroKnowledge: input.encryptionMode === 'e2ee_passphrase',
        });
        if (sent) {
          inviteSent = true;
        } else {
          inviteFailed = true;
          if (inviteReservationId !== null) {
            await deleteAuditLogById(c.env.DB, inviteReservationId).catch(() => undefined);
          }
        }
      } catch (err) {
        inviteFailed = true;
        if (inviteReservationId !== null) {
          await deleteAuditLogById(c.env.DB, inviteReservationId).catch(() => undefined);
        }
        console.error(
          'Failed sending file request invite email:',
          err instanceof Error ? err.message : 'unknown',
        );
      }
    }

    await insertAuditLog(c.env.DB, {
      shareId: requestId,
      actorType: 'sender',
      actorId: user.id,
      event: 'request_created',
      ipHash,
      meta: {
        encryptionMode: input.encryptionMode,
        burnAfterDownload: input.burnAfterDownload,
        retentionDays: input.retentionDays,
        inviteSent,
      },
      nowSec,
    });

    const createdRow = await c.env.DB.prepare(`SELECT * FROM file_requests WHERE id = ?1`)
      .bind(requestId)
      .first<FileRequestRow>();

    return c.json(
      {
        request: formatSummary(createdRow!, c.env.APP_URL, nowSec),
        inviteSent,
        inviteFailed,
      },
      201,
    );
  });

  // List requester's file requests
  routes.get('/', async (c) => {
    const user = c.get('authUser')!;
    const nowSec = Math.floor(Date.now() / 1000);
    const res = await c.env.DB.prepare(
      `SELECT * FROM file_requests WHERE owner_id = ?1 ORDER BY created_at DESC LIMIT 100`,
    )
      .bind(user.id)
      .all<FileRequestRow>();

    return c.json({
      requests: res.results.map((r) => formatSummary(r, c.env.APP_URL, nowSec)),
    });
  });

  // Get full detail for one file request (including submitted metadata, files, E2EE envelope, audit logs)
  routes.get('/:id', async (c) => {
    const user = c.get('authUser')!;
    const requestId = c.req.param('id');
    const nowSec = Math.floor(Date.now() / 1000);

    const row = await c.env.DB.prepare(`SELECT * FROM file_requests WHERE id = ?1`)
      .bind(requestId)
      .first<FileRequestRow>();

    if (
      !row ||
      !checkRequestOwnerAccess({
        authenticated: Boolean(user),
        isOwner: row.owner_id === user.id,
      })
    ) {
      return c.json({ error: 'File request not found' }, 404);
    }

    const [filesRes, logsRes] = await Promise.all([
      c.env.DB.prepare(
        `SELECT * FROM file_request_files WHERE request_id = ?1 ORDER BY file_index ASC`,
      )
        .bind(requestId)
        .all<FileRequestFileRow>(),
      c.env.DB.prepare(
        `SELECT event, actor_type, actor_id, created_at, meta_json
         FROM audit_logs WHERE share_id = ?1 ORDER BY created_at DESC LIMIT 50`,
      )
        .bind(requestId)
        .all<{
          event: string;
          actor_type: string;
          actor_id: string | null;
          created_at: number;
          meta_json: string | null;
        }>(),
    ]);

    let parsedMetadata: FileRequestSubmissionMetadata | null = null;
    if (row.metadata_json) {
      try {
        parsedMetadata = JSON.parse(row.metadata_json) as FileRequestSubmissionMetadata;
      } catch {
        parsedMetadata = null;
      }
    }

    const detail: OwnerFileRequestDetail = {
      request: {
        ...formatSummary(row, c.env.APP_URL, nowSec),
        metadata: parsedMetadata,
        e2ee:
          row.encryption_mode === 'e2ee_passphrase' &&
          row.wrapped_private_key_b64 &&
          row.private_key_iv_b64 &&
          row.passphrase_salt_b64
            ? {
                wrappedPrivateKeyB64: row.wrapped_private_key_b64,
                privateKeyIvB64: row.private_key_iv_b64,
                passphraseSaltB64: row.passphrase_salt_b64,
                ephemeralPublicKeyJwk: row.ephemeral_public_key_jwk,
                wrappedFileKeyB64: row.wrapped_file_key_b64,
                wrappedFileKeyIvB64: row.wrapped_file_key_iv_b64,
                shareSaltB64: row.share_salt_b64,
                manifestIvB64: row.manifest_iv_b64,
                manifestCiphertextB64: row.manifest_ciphertext_b64,
              }
            : null,
      },
      files: filesRes.results.map((f) => ({
        id: f.id,
        fileIndex: f.file_index,
        fileName: f.file_name,
        mimeType: f.mime_type,
        size: f.actual_size || f.expected_size,
        chunkCount: f.chunk_count,
        status: f.status,
      })),
      auditLogs: logsRes.results.map((l) => ({
        event: l.event,
        actorType: l.actor_type,
        actorId: l.actor_id,
        createdAt: l.created_at,
        meta: l.meta_json ? JSON.parse(l.meta_json) : null,
      })),
    };

    return c.json(detail);
  });

  // Send or resend the one-time link invitation email to a 3rd party
  routes.post(
    '/:id/send-invite',
    rateLimitMiddleware((env) => env.RL_GRANT, 'req_invite', 60),
    async (c) => {
      const requestId = c.req.param('id');
      const jsonRes = await readBoundedJson(c.req.raw, 4096);
      if (!jsonRes.ok) {
        const err = boundedJsonError(jsonRes.reason);
        return c.json({ error: err.error }, err.status);
      }
      if (!(await assertSessionStillActive(c))) {
        return c.json({ error: 'Authentication required' }, 401);
      }
      const user = c.get('authUser')!;
      const parsed = SendFileRequestInviteSchema.safeParse(jsonRes.data);
      if (!parsed.success) {
        return c.json({ error: 'Valid recipient email is required' }, 400);
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const row = await c.env.DB.prepare(`SELECT * FROM file_requests WHERE id = ?1`)
        .bind(requestId)
        .first<FileRequestRow>();

      if (
        !row ||
        !checkRequestOwnerAccess({
          authenticated: Boolean(user),
          isOwner: row.owner_id === user.id,
        })
      ) {
        return c.json({ error: 'File request not found' }, 404);
      }
      if (row.status !== 'pending' || row.link_expires_at <= nowSec) {
        return c.json({ error: 'Invite emails can only be sent for active pending requests' }, 409);
      }

      // Atomically reserve per-request and per-user rolling invite email quota slot before emailing
      const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));
      const slot = await reserveRequestInviteSlot(c.env.DB, {
        requestId,
        ownerId: user.id,
        perRequestCap: MAX_INVITES_PER_REQUEST,
        perOwnerHourCap: MAX_REQUEST_INVITES_PER_USER_PER_HOUR,
        ipHash,
        meta: { recipientHint: maskRecipientHint(parsed.data.recipientEmail) },
        nowSec,
      });
      if (!slot.reserved) {
        if (slot.reason === 'per_request') {
          return c.json(
            { error: `Maximum invite emails (${MAX_INVITES_PER_REQUEST}) reached for this request. Copy and share the link manually.` },
            429,
          );
        }
        return c.json(
          { error: 'Hourly invitation email limit reached. Copy and share the link manually.' },
          429,
        );
      }

      const baseUrl = (c.env.APP_URL || 'https://share.3fconstruction.net').replace(/\/$/, '');
      const requestUrl = `${baseUrl}/r/${row.id}`;
      const requesterName = row.owner_name || '3F Construction Team';

      try {
        const sent = await sendFileRequestInviteEmail(c.env, {
          toEmail: parsed.data.recipientEmail,
          requesterName,
          requesterEmail: user.email,
          title: row.title,
          instructions: row.instructions,
          requestUrl,
          linkExpiresAt: row.link_expires_at,
          isZeroKnowledge: row.encryption_mode === 'e2ee_passphrase',
        });
        if (!sent) {
          await deleteAuditLogById(c.env.DB, slot.id).catch(() => undefined);
          return c.json({ error: 'Email service is not configured; please copy the link manually' }, 503);
        }
      } catch (err) {
        await deleteAuditLogById(c.env.DB, slot.id).catch(() => undefined);
        console.error('Failed to send file request invite:', err instanceof Error ? err.message : 'unknown');
        return c.json({ error: 'Failed to send invitation email' }, 500);
      }

      await c.env.DB.prepare(
        `UPDATE file_requests SET recipient_email = ?2 WHERE id = ?1 AND status = 'pending'`,
      )
        .bind(requestId, parsed.data.recipientEmail)
        .run();

      return c.json({ sent: true, recipientEmail: parsed.data.recipientEmail });
    },
  );

  // Stream a received file directly to the authenticated requester (supports Range for E2EE streaming)
  routes.get('/:id/files/:fileId/stream', async (c) => {
    const user = c.get('authUser')!;
    const requestId = c.req.param('id');
    const fileId = c.req.param('fileId');
    const nowSec = Math.floor(Date.now() / 1000);

    const row = await c.env.DB.prepare(`SELECT * FROM file_requests WHERE id = ?1`)
      .bind(requestId)
      .first<FileRequestRow>();

    if (
      !row ||
      !checkRequestOwnerAccess({
        authenticated: Boolean(user),
        isOwner: row.owner_id === user.id,
      })
    ) {
      return c.json({ error: 'File request not found' }, 404);
    }
    if (row.status !== 'fulfilled' || row.r2_deleted_at !== null) {
      return c.json({ error: 'Files are no longer available for download' }, 410);
    }
    if (row.retention_expires_at !== null && row.retention_expires_at <= nowSec) {
      return c.json({ error: 'Files have expired and are scheduled for deletion' }, 410);
    }

    const fileRow = await c.env.DB.prepare(
      `SELECT * FROM file_request_files WHERE id = ?1 AND request_id = ?2 AND status = 'ready'`,
    )
      .bind(fileId, requestId)
      .first<FileRequestFileRow>();

    if (!fileRow) {
      return c.json({ error: 'File not found' }, 404);
    }

    const totalSize = fileRow.actual_size;
    const parsedRange = parseSingleByteRange(c.req.header('Range') ?? null, totalSize);
    if (parsedRange === 'unsatisfiable') {
      c.header('Content-Range', `bytes */${totalSize}`);
      return c.body(null, 416);
    }

    const obj = await getEncryptedObject(
      c.env,
      requestSsecScope(requestId),
      fileRow.r2_object_key,
      parsedRange ? { offset: parsedRange.offset, length: parsedRange.length } : undefined,
    );
    if (!obj) {
      return c.json({ error: 'File object no longer exists in storage' }, 404);
    }

    const headers = new Headers();
    headers.set('Content-Type', 'application/octet-stream');
    headers.set('Cache-Control', 'no-store');
    headers.set('X-Content-Type-Options', 'nosniff');
    headers.set('X-Robots-Tag', 'noindex, nofollow, noarchive');
    headers.set('Accept-Ranges', 'bytes');

    // Only set attachment filename for non-E2EE direct downloads (E2EE streams are decrypted in JS)
    if (row.encryption_mode === 'r2_ssec') {
      headers.set(
        'Content-Disposition',
        buildContentDisposition(fileRow.file_name, `file-${fileRow.file_index + 1}`),
      );
    }

    if (parsedRange) {
      headers.set('Content-Range', `bytes ${parsedRange.offset}-${parsedRange.end}/${totalSize}`);
      headers.set('Content-Length', String(parsedRange.length));
      return new Response(obj.body, { status: 206, headers });
    }

    headers.set('Content-Length', String(totalSize));
    return new Response(obj.body, { status: 200, headers });
  });

  // Confirm requester download complete (tracks downloads_used and burns immediately if burn_after_download=1)
  routes.post('/:id/complete', async (c) => {
    const user = c.get('authUser')!;
    const requestId = c.req.param('id');
    const nowSec = Math.floor(Date.now() / 1000);

    const row = await c.env.DB.prepare(`SELECT * FROM file_requests WHERE id = ?1`)
      .bind(requestId)
      .first<FileRequestRow>();

    if (
      !row ||
      !checkRequestOwnerAccess({
        authenticated: Boolean(user),
        isOwner: row.owner_id === user.id,
      })
    ) {
      return c.json({ error: 'File request not found' }, 404);
    }
    if (row.status !== 'fulfilled') {
      return c.json({ status: row.status, burned: row.status === 'burned' });
    }

    let burned = false;
    if (row.burn_after_download === 1) {
      const claimBurn = await c.env.DB.prepare(
        `UPDATE file_requests
         SET status = 'burned', downloads_used = downloads_used + 1, last_downloaded_at = ?2
         WHERE id = ?1 AND status = 'fulfilled'
         RETURNING id`,
      )
        .bind(requestId, nowSec)
        .first<{ id: string }>();

      if (claimBurn) {
        burned = true;
        const filesRes = await c.env.DB.prepare(
          `SELECT r2_object_key FROM file_request_files WHERE request_id = ?1`,
        )
          .bind(requestId)
          .all<{ r2_object_key: string }>();
        const keys = filesRes.results.map((f) => f.r2_object_key);
        try {
          await deleteShareObjects(c.env, keys);
          await c.env.DB.batch([
            c.env.DB.prepare(
              `UPDATE file_request_files SET status = 'deleted' WHERE request_id = ?1`,
            ).bind(requestId),
            c.env.DB.prepare(
              `UPDATE file_requests SET r2_deleted_at = ?2 WHERE id = ?1`,
            ).bind(requestId, nowSec),
          ]);
        } catch (err) {
          console.error('Immediate request burn R2 delete failed (cron will retry):', err);
        }
      }
    } else {
      await c.env.DB.prepare(
        `UPDATE file_requests
         SET downloads_used = downloads_used + 1, last_downloaded_at = ?2
         WHERE id = ?1 AND status = 'fulfilled'`,
      )
        .bind(requestId, nowSec)
        .run();
    }

    const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));
    await insertAuditLog(c.env.DB, {
      shareId: requestId,
      actorType: 'sender',
      actorId: user.id,
      event: burned ? 'request_burned' : 'request_downloaded',
      ipHash,
      meta: { burned },
      nowSec,
    });

    return c.json({ status: burned ? 'burned' : 'fulfilled', burned });
  });

  // Revoke/delete a file request and purge any stored R2 objects
  routes.delete('/:id', async (c) => {
    const user = c.get('authUser')!;
    const requestId = c.req.param('id');
    const nowSec = Math.floor(Date.now() / 1000);

    const row = await c.env.DB.prepare(`SELECT * FROM file_requests WHERE id = ?1`)
      .bind(requestId)
      .first<FileRequestRow>();

    if (
      !row ||
      !checkRequestOwnerAccess({
        authenticated: Boolean(user),
        isOwner: row.owner_id === user.id,
      })
    ) {
      return c.json({ error: 'File request not found' }, 404);
    }

    const isTerminal =
      row.status === 'revoked' || row.status === 'burned' || row.status === 'expired';
    if (isTerminal && row.r2_deleted_at !== null) {
      return c.json({ status: row.status, deleted: true });
    }

    const updateRes = await c.env.DB.prepare(
      `UPDATE file_requests
       SET status = 'revoked', revoked_at = ?2, upload_claim_token_hash = NULL
       WHERE id = ?1 AND status IN ('pending', 'uploading', 'fulfilled')`,
    )
      .bind(requestId, nowSec)
      .run();
    const statusChanged = (updateRes.meta.changes ?? 0) > 0;

    const filesRes = await c.env.DB.prepare(
      `SELECT r2_object_key, r2_upload_id FROM file_request_files WHERE request_id = ?1`,
    )
      .bind(requestId)
      .all<{ r2_object_key: string; r2_upload_id: string | null }>();

    for (const f of filesRes.results) {
      if (f.r2_upload_id) {
        await abortMultipartUploadSafe(c.env, f.r2_object_key, f.r2_upload_id);
      }
    }

    let deletedAll = true;
    if (filesRes.results.length > 0) {
      try {
        await deleteShareObjects(
          c.env,
          filesRes.results.map((f) => f.r2_object_key),
        );
      } catch (err) {
        deletedAll = false;
        console.error('Failed deleting file request objects during revoke:', err);
      }
    }

    if (deletedAll) {
      if (row.status === 'uploading') {
        // Leave r2_deleted_at NULL when revoking an actively uploading request so Cron
        // re-sweeps any concurrent /start or /finalize R2 objects that land after revocation.
        await c.env.DB.prepare(
          `UPDATE file_request_files SET status = 'deleted', r2_upload_id = NULL WHERE request_id = ?1`,
        )
          .bind(requestId)
          .run();
      } else {
        await c.env.DB.batch([
          c.env.DB.prepare(
            `UPDATE file_request_files SET status = 'deleted', r2_upload_id = NULL WHERE request_id = ?1`,
          ).bind(requestId),
          c.env.DB.prepare(
            `UPDATE file_requests SET r2_deleted_at = COALESCE(r2_deleted_at, ?2) WHERE id = ?1`,
          ).bind(requestId, nowSec),
        ]);
      }
    }

    if (statusChanged) {
      const ipHash = await computeIpHash(c.env, normalizeIpForRateLimit(getClientIp(c.req.raw)));
      await insertAuditLog(c.env.DB, {
        shareId: requestId,
        actorType: 'sender',
        actorId: user.id,
        event: 'request_revoked',
        ipHash,
        nowSec,
      });
    }

    const current = await c.env.DB.prepare(`SELECT status FROM file_requests WHERE id = ?1`)
      .bind(requestId)
      .first<{ status: string }>();

    return c.json({ status: current?.status ?? row.status, deleted: deletedAll });
  });

  return routes;
}
