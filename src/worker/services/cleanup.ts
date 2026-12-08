import type { Env } from '../env';
import { insertAuditLog } from '../db/queries';
import { abortMultipartUploadSafe, deleteShareObjects } from './r2';

const ABANDONED_UPLOAD_TTL_SECONDS = 24 * 60 * 60;
const AUDIT_RETENTION_SECONDS = 90 * 24 * 60 * 60;
const EPHEMERAL_PURGE_GRACE_SECONDS = 24 * 60 * 60;

export interface CleanupSummary {
  expiredMarked: number;
  sharesPurged: number;
  abandonedAborted: number;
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

  // 3. Delete R2 objects for terminal shares (NOT 'locked' — owner may review/unlock before expiry)
  const toPurge = await env.DB.prepare(
    `SELECT id FROM shares
     WHERE status IN ('expired', 'exhausted', 'revoked')
       AND r2_deleted_at IS NULL
       AND NOT EXISTS (
         SELECT 1 FROM download_grants g
         WHERE g.share_id = shares.id AND g.completed_at IS NULL AND g.expires_at > ?1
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

    const keysToDelete = files.results.map((f) => f.r2_object_key);
    try {
      await deleteShareObjects(env, keysToDelete);
      await env.DB.prepare(
        `UPDATE share_files SET status = 'deleted' WHERE share_id = ?1`,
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

  // 4. Abort abandoned multipart uploads older than 24 hours
  const abandoned = await env.DB.prepare(
    `SELECT id FROM shares
     WHERE status = 'uploading' AND created_at <= ?1
     LIMIT 50`,
  )
    .bind(nowSec - ABANDONED_UPLOAD_TTL_SECONDS)
    .all<{ id: string }>();

  for (const row of abandoned.results) {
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
    let deletedAt: number | null = null;
    try {
      await deleteShareObjects(
        env,
        files.results.map((f) => f.r2_object_key),
      );
      deletedAt = nowSec;
      await env.DB.prepare(`UPDATE share_files SET status = 'deleted' WHERE share_id = ?1`)
        .bind(row.id)
        .run();
    } catch (err) {
      console.error(`Failed deleting abandoned R2 objects for ${row.id}:`, err);
    }

    await env.DB.prepare(
      `UPDATE shares SET status = 'abandoned', r2_deleted_at = ?2 WHERE id = ?1`,
    )
      .bind(row.id, deletedAt)
      .run();
    summary.abandonedAborted++;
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
