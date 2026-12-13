import {
  STALE_FINALIZE_CLAIM_SECONDS,
  STALE_UPLOAD_CLAIM_SECONDS,
} from '../../shared/constants';
import type { Env } from '../env';
import { deleteScopedRequestFiles, insertAuditLog } from '../db/queries';
import { abortMultipartUploadSafe, deleteShareObjects } from './r2';

const ABANDONED_UPLOAD_TTL_SECONDS = 24 * 60 * 60;
const AUDIT_RETENTION_SECONDS = 90 * 24 * 60 * 60;
const EPHEMERAL_PURGE_GRACE_SECONDS = 24 * 60 * 60;

export interface CleanupSummary {
  expiredMarked: number;
  sharesPurged: number;
  abandonedAborted: number;
  requestsExpired: number;
  requestsPurged: number;
  sessionsDeleted: number;
  otpsDeleted: number;
  grantsDeleted: number;
}

export async function runScheduledCleanup(
  env: Pick<Env, 'DB' | 'FILES_BUCKET'>,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<CleanupSummary> {
  const summary: CleanupSummary = {
    expiredMarked: 0,
    sharesPurged: 0,
    abandonedAborted: 0,
    requestsExpired: 0,
    requestsPurged: 0,
    sessionsDeleted: 0,
    otpsDeleted: 0,
    grantsDeleted: 0,
  };

  // 1. Mark active or locked shares past expires_at as expired
  const expiredRes = await env.DB.prepare(
    `UPDATE shares SET status = 'expired'
     WHERE status IN ('active', 'locked') AND expires_at <= ?1`,
  )
    .bind(nowSec)
    .run();
  summary.expiredMarked = expiredRes.meta.changes ?? 0;

  // 2. Mark active shares whose download cap is reached and have no remaining active grants as exhausted
  await env.DB.prepare(
    `UPDATE shares SET status = 'exhausted'
     WHERE status = 'active'
       AND max_downloads IS NOT NULL
       AND downloads_used >= max_downloads
       AND NOT EXISTS (
         SELECT 1 FROM download_grants g
         WHERE g.share_id = shares.id AND g.completed_at IS NULL AND g.expires_at > ?1
       )`,
  )
    .bind(nowSec)
    .run();

  // 3. Delete R2 objects and abort leftover multiparts for terminal shares (NOT 'locked' — owner may review/unlock before expiry)
  // Only gate on active download_grants for 'exhausted' shares; expired/revoked/abandoned shares are already denied by /stream
  try {
    const toPurge = await env.DB.prepare(
      `SELECT id FROM shares
       WHERE status IN ('expired', 'exhausted', 'revoked', 'abandoned')
         AND r2_deleted_at IS NULL
         AND (
           status != 'exhausted' OR NOT EXISTS (
             SELECT 1 FROM download_grants g
             WHERE g.share_id = shares.id AND g.completed_at IS NULL AND g.expires_at > ?1
           )
         )
       LIMIT 100`,
    )
      .bind(nowSec)
      .all<{ id: string }>();

    for (const row of toPurge.results) {
      const files = await env.DB.prepare(
        `SELECT id, r2_object_key, r2_upload_id FROM share_files WHERE share_id = ?1`,
      )
        .bind(row.id)
        .all<{ id: string; r2_object_key: string; r2_upload_id: string | null }>();

      for (const f of files.results) {
        if (f.r2_upload_id) {
          await abortMultipartUploadSafe(env, f.r2_object_key, f.r2_upload_id);
        }
      }
      const keysToDelete = files.results.map((f) => f.r2_object_key);
      try {
        await deleteShareObjects(env, keysToDelete);
        await env.DB.prepare(
          `UPDATE share_files SET status = 'deleted', r2_upload_id = NULL WHERE share_id = ?1`,
        )
          .bind(row.id)
          .run();
        await env.DB.prepare(
          `UPDATE shares SET r2_deleted_at = ?2 WHERE id = ?1`,
        )
          .bind(row.id, nowSec)
          .run();
        await insertAuditLog(env.DB, {
          shareId: row.id,
          actorType: 'system',
          event: 'share_purged',
          meta: { deletedObjects: keysToDelete.length },
          nowSec,
        });
        summary.sharesPurged++;
      } catch (err) {
        console.error(`Failed to purge R2 objects for share ${row.id}:`, err);
      }
    }
  } catch (err) {
    console.error('Cleanup step 3 (share purge) failed:', err);
  }

  // 4. Abort abandoned multipart uploads older than 24 hours
  try {
    const abandoned = await env.DB.prepare(
      `SELECT id FROM shares
       WHERE status = 'uploading' AND finalized_at IS NULL AND created_at <= ?1
       LIMIT 50`,
    )
      .bind(nowSec - ABANDONED_UPLOAD_TTL_SECONDS)
      .all<{ id: string }>();

    for (const row of abandoned.results) {
      // Win the guarded transition BEFORE aborting/deleting R2 so a concurrent finalize cannot lose its objects
      const transitioned = await env.DB.prepare(
        `UPDATE shares
         SET status = 'abandoned'
         WHERE id = ?1 AND status = 'uploading' AND finalized_at IS NULL
         RETURNING id`,
      )
        .bind(row.id)
        .first<{ id: string }>();

      if (!transitioned) {
        continue;
      }

      const files = await env.DB.prepare(
        `SELECT r2_object_key, r2_upload_id FROM share_files WHERE share_id = ?1`,
      )
        .bind(row.id)
        .all<{ r2_object_key: string; r2_upload_id: string | null }>();

      for (const f of files.results) {
        if (f.r2_upload_id) {
          await abortMultipartUploadSafe(env, f.r2_object_key, f.r2_upload_id);
        }
      }
      try {
        await deleteShareObjects(
          env,
          files.results.map((f) => f.r2_object_key),
        );
        await env.DB.batch([
          env.DB.prepare(
            `UPDATE share_files SET status = 'deleted', r2_upload_id = NULL WHERE share_id = ?1`,
          ).bind(row.id),
          env.DB.prepare(
            `UPDATE shares SET r2_deleted_at = ?2 WHERE id = ?1 AND status = 'abandoned'`,
          ).bind(row.id, nowSec),
        ]);
      } catch (err) {
        console.error(`Failed deleting abandoned R2 objects for ${row.id}:`, err);
      }
      summary.abandonedAborted++;
    }
  } catch (err) {
    console.error('Cleanup step 4 (abandoned share uploads) failed:', err);
  }

  // 4b. File requests lifecycle cleanup: expire pending links, expire past-retention files, reclaim stale/expired uploads, purge R2
  try {
    const reqExpiredPending = await env.DB.prepare(
      `UPDATE file_requests SET status = 'expired'
       WHERE status = 'pending' AND link_expires_at <= ?1`,
    )
      .bind(nowSec)
      .run();
    const reqExpiredFulfilled = await env.DB.prepare(
      `UPDATE file_requests SET status = 'expired'
       WHERE status = 'fulfilled' AND retention_expires_at IS NOT NULL AND retention_expires_at <= ?1`,
    )
      .bind(nowSec)
      .run();
    summary.requestsExpired =
      (reqExpiredPending.meta.changes ?? 0) + (reqExpiredFulfilled.meta.changes ?? 0);

    const staleCutoff = nowSec - STALE_UPLOAD_CLAIM_SECONDS;
    const staleFinalizeCutoff = nowSec - STALE_FINALIZE_CLAIM_SECONDS;
    const staleReqUploads = await env.DB.prepare(
      `SELECT id, link_expires_at, upload_claim_token_hash FROM file_requests
       WHERE status = 'uploading'
         AND (fulfilled_at IS NULL OR fulfilled_at <= ?3)
         AND (
           link_expires_at <= ?2
           OR (upload_claimed_at IS NOT NULL AND upload_claimed_at <= ?1)
           OR (fulfilled_at IS NOT NULL AND fulfilled_at <= ?3)
         )
       LIMIT 50`,
    )
      .bind(staleCutoff, nowSec, staleFinalizeCutoff)
      .all<{ id: string; link_expires_at: number; upload_claim_token_hash: string | null }>();

    for (const reqRow of staleReqUploads.results) {
      const reqFiles = await env.DB.prepare(
        `SELECT id, r2_object_key, r2_upload_id FROM file_request_files WHERE request_id = ?1 AND status = 'uploading'`,
      )
        .bind(reqRow.id)
        .all<{ id: string; r2_object_key: string; r2_upload_id: string | null }>();

      // Win the guarded status transition BEFORE mutating R2 or deleting rows so a concurrent /finalize cannot lose its objects
      const nextStatus = reqRow.link_expires_at <= nowSec ? 'expired' : 'pending';
      const transitioned = await env.DB.prepare(
        `UPDATE file_requests
         SET status = ?2,
             upload_claim_token_hash = NULL,
             upload_claimed_at = NULL,
             fulfilled_at = NULL
         WHERE id = ?1
           AND status = 'uploading'
           AND ((?5 IS NULL AND upload_claim_token_hash IS NULL) OR upload_claim_token_hash = ?5)
           AND (fulfilled_at IS NULL OR fulfilled_at <= ?6)
           AND (
             link_expires_at <= ?3
             OR (upload_claimed_at IS NOT NULL AND upload_claimed_at <= ?4)
             OR (fulfilled_at IS NOT NULL AND fulfilled_at <= ?6)
           )
         RETURNING id`,
      )
        .bind(
          reqRow.id,
          nextStatus,
          nowSec,
          staleCutoff,
          reqRow.upload_claim_token_hash,
          staleFinalizeCutoff,
        )
        .first<{ id: string }>();

      if (!transitioned) {
        continue;
      }

      for (const f of reqFiles.results) {
        if (f.r2_upload_id) {
          await abortMultipartUploadSafe(env, f.r2_object_key, f.r2_upload_id);
        }
      }
      let r2Cleared = true;
      if (reqFiles.results.length > 0) {
        try {
          await deleteShareObjects(
            env,
            reqFiles.results.map((f) => f.r2_object_key),
          );
        } catch (err) {
          r2Cleared = false;
          console.error(`Failed deleting stale file request R2 objects for ${reqRow.id}:`, err);
        }
      }

      if (r2Cleared && reqFiles.results.length > 0) {
        await deleteScopedRequestFiles(
          env.DB,
          reqRow.id,
          reqFiles.results.map((f) => f.id),
        );
      }
      // Leave r2_deleted_at NULL when nextStatus === 'expired' so reqsToPurge below
      // re-queries file_request_files post-transition, purges any concurrent multiparts/objects,
      // and stamps r2_deleted_at only after the terminal post-transition sweep succeeds.
    }

    const reqsToPurge = await env.DB.prepare(
      `SELECT id FROM file_requests
       WHERE status IN ('expired', 'revoked', 'burned')
         AND r2_deleted_at IS NULL
       LIMIT 100`,
    ).all<{ id: string }>();

    for (const reqRow of reqsToPurge.results) {
      const reqFiles = await env.DB.prepare(
        `SELECT r2_object_key, r2_upload_id FROM file_request_files WHERE request_id = ?1`,
      )
        .bind(reqRow.id)
        .all<{ r2_object_key: string; r2_upload_id: string | null }>();
      for (const f of reqFiles.results) {
        if (f.r2_upload_id) {
          await abortMultipartUploadSafe(env, f.r2_object_key, f.r2_upload_id);
        }
      }
      const keys = reqFiles.results.map((f) => f.r2_object_key);
      try {
        await deleteShareObjects(env, keys);
        await env.DB.batch([
          env.DB.prepare(
            `UPDATE file_request_files SET status = 'deleted', r2_upload_id = NULL WHERE request_id = ?1`,
          ).bind(reqRow.id),
          env.DB.prepare(`UPDATE file_requests SET r2_deleted_at = ?2 WHERE id = ?1`).bind(
            reqRow.id,
            nowSec,
          ),
        ]);
        if (keys.length > 0) {
          await insertAuditLog(env.DB, {
            shareId: reqRow.id,
            actorType: 'system',
            event: 'request_purged',
            meta: { deletedObjects: keys.length },
            nowSec,
          });
        }
        summary.requestsPurged++;
      } catch (err) {
        console.error(`Failed to purge R2 objects for file request ${reqRow.id}:`, err);
      }
    }
  } catch (err) {
    console.error('Cleanup step 4b (file requests) failed:', err);
  }

  // 5. Clean up expired sessions (keyed properly for both web and extension refresh lifetimes)
  const sessRes = await env.DB.prepare(
    `DELETE FROM sessions
     WHERE absolute_expires_at <= ?1
        OR (client_type = 'web' AND expires_at <= ?1)
        OR (client_type = 'extension' AND (refresh_expires_at IS NULL OR refresh_expires_at <= ?1))`,
  )
    .bind(nowSec)
    .run();
  summary.sessionsDeleted = sessRes.meta.changes ?? 0;

  await env.DB.prepare(`DELETE FROM extension_auth_codes WHERE expires_at <= ?1`)
    .bind(nowSec)
    .run();

  const otpRes = await env.DB.prepare(`DELETE FROM otp_challenges WHERE expires_at <= ?1`)
    .bind(nowSec - EPHEMERAL_PURGE_GRACE_SECONDS)
    .run();
  summary.otpsDeleted = otpRes.meta.changes ?? 0;

  const grantRes = await env.DB.prepare(`DELETE FROM download_grants WHERE expires_at <= ?1`)
    .bind(nowSec - EPHEMERAL_PURGE_GRACE_SECONDS)
    .run();
  summary.grantsDeleted = grantRes.meta.changes ?? 0;

  await env.DB.prepare(`DELETE FROM audit_logs WHERE created_at <= ?1`)
    .bind(nowSec - AUDIT_RETENTION_SECONDS)
    .run();

  return summary;
}
