import type { AuthUser } from '../../shared/types';

export interface SessionRecord {
  sessionIdHash: string;
  clientType: 'web' | 'extension';
  expiresAt: number;
  user: AuthUser;
}

export interface ExtensionAuthCodeRecord {
  codeHash: string;
  userId: string;
  codeChallenge: string;
  redirectUri: string;
  expiresAt: number;
}

export async function upsertUser(
  db: D1Database,
  user: AuthUser,
  nowSec: number,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO users (id, email, domain, first_name, last_name, created_at, last_login_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
       ON CONFLICT(id) DO UPDATE SET
         email = excluded.email,
         domain = excluded.domain,
         first_name = excluded.first_name,
         last_name = excluded.last_name,
         last_login_at = excluded.last_login_at`,
    )
    .bind(
      user.id,
      user.email,
      user.domain,
      user.firstName ?? null,
      user.lastName ?? null,
      nowSec,
    )
    .run();
}

export async function getUserById(db: D1Database, userId: string): Promise<AuthUser | null> {
  const row = await db
    .prepare(
      `SELECT id, email, domain, first_name, last_name FROM users WHERE id = ?1`,
    )
    .bind(userId)
    .first<{
      id: string;
      email: string;
      domain: string;
      first_name: string | null;
      last_name: string | null;
    }>();
  if (!row) return null;
  return {
    id: row.id,
    email: row.email,
    domain: row.domain,
    firstName: row.first_name,
    lastName: row.last_name,
  };
}

export async function createSession(
  db: D1Database,
  params: {
    idHash: string;
    userId: string;
    clientType: 'web' | 'extension';
    refreshTokenHash?: string | null;
    refreshExpiresAt?: number | null;
    absoluteExpiresAt: number;
    expiresAt: number;
    nowSec: number;
    userAgent: string | null;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO sessions
         (id, user_id, client_type, refresh_token_hash, refresh_expires_at, absolute_expires_at, expires_at, created_at, last_seen_at, user_agent)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?9)`,
    )
    .bind(
      params.idHash,
      params.userId,
      params.clientType,
      params.refreshTokenHash ?? null,
      params.refreshExpiresAt ?? null,
      params.absoluteExpiresAt,
      params.expiresAt,
      params.nowSec,
      params.userAgent ? params.userAgent.slice(0, 256) : null,
    )
    .run();
}

export async function getSessionWithUser(
  db: D1Database,
  idHash: string,
  nowSec: number,
): Promise<SessionRecord | null> {
  const row = await db
    .prepare(
      `SELECT
         s.id AS session_id,
         s.client_type AS client_type,
         s.expires_at AS expires_at,
         u.id AS user_id,
         u.email AS email,
         u.domain AS domain,
         u.first_name AS first_name,
         u.last_name AS last_name
       FROM sessions s
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.id = ?1 AND s.expires_at > ?2 AND s.absolute_expires_at > ?2`,
    )
    .bind(idHash, nowSec)
    .first<{
      session_id: string;
      client_type: 'web' | 'extension';
      expires_at: number;
      user_id: string;
      email: string;
      domain: string;
      first_name: string | null;
      last_name: string | null;
    }>();

  if (!row) return null;
  return {
    sessionIdHash: row.session_id,
    clientType: row.client_type,
    expiresAt: row.expires_at,
    user: {
      id: row.user_id,
      email: row.email,
      domain: row.domain,
      firstName: row.first_name,
      lastName: row.last_name,
    },
  };
}

export async function touchSession(
  db: D1Database,
  idHash: string,
  nowSec: number,
): Promise<void> {
  await db
    .prepare(`UPDATE sessions SET last_seen_at = ?2 WHERE id = ?1`)
    .bind(idHash, nowSec)
    .run();
}

export async function deleteSession(db: D1Database, idHash: string): Promise<void> {
  await db.prepare(`DELETE FROM sessions WHERE id = ?1`).bind(idHash).run();
}

export async function deleteSessionByRefreshHash(
  db: D1Database,
  refreshTokenHash: string,
): Promise<void> {
  await db
    .prepare(`DELETE FROM sessions WHERE refresh_token_hash = ?1`)
    .bind(refreshTokenHash)
    .run();
}

export async function deleteUserSessions(db: D1Database, userId: string): Promise<void> {
  await db.prepare(`DELETE FROM sessions WHERE user_id = ?1`).bind(userId).run();
}

export async function findAndConsumeExtensionRefreshSession(
  db: D1Database,
  refreshTokenHash: string,
  nowSec: number,
): Promise<{ userId: string; absoluteExpiresAt: number } | null> {
  const row = await db
    .prepare(
      `DELETE FROM sessions
       WHERE refresh_token_hash = ?1
         AND client_type = 'extension'
         AND refresh_expires_at > ?2
         AND absolute_expires_at > ?2
       RETURNING user_id, absolute_expires_at`,
    )
    .bind(refreshTokenHash, nowSec)
    .first<{ user_id: string; absolute_expires_at: number }>();
  if (!row) return null;
  return { userId: row.user_id, absoluteExpiresAt: row.absolute_expires_at };
}

export async function createExtensionAuthCode(
  db: D1Database,
  params: {
    codeHash: string;
    userId: string;
    codeChallenge: string;
    redirectUri: string;
    expiresAt: number;
    nowSec: number;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO extension_auth_codes
         (code_hash, user_id, code_challenge, redirect_uri, expires_at, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
    )
    .bind(
      params.codeHash,
      params.userId,
      params.codeChallenge,
      params.redirectUri,
      params.expiresAt,
      params.nowSec,
    )
    .run();
}

export async function consumeExtensionAuthCode(
  db: D1Database,
  codeHash: string,
  nowSec: number,
): Promise<ExtensionAuthCodeRecord | null> {
  const row = await db
    .prepare(
      `UPDATE extension_auth_codes
       SET consumed_at = ?2
       WHERE code_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2
       RETURNING code_hash, user_id, code_challenge, redirect_uri, expires_at`,
    )
    .bind(codeHash, nowSec)
    .first<{
      code_hash: string;
      user_id: string;
      code_challenge: string;
      redirect_uri: string;
      expires_at: number;
    }>();
  if (!row) return null;
  return {
    codeHash: row.code_hash,
    userId: row.user_id,
    codeChallenge: row.code_challenge,
    redirectUri: row.redirect_uri,
    expiresAt: row.expires_at,
  };
}

export async function insertAuditLog(
  db: D1Database,
  params: {
    shareId?: string | null;
    actorType: 'sender' | 'recipient' | 'system';
    actorId?: string | null;
    event: string;
    ipHash?: string | null;
    meta?: Record<string, unknown> | null;
    nowSec?: number;
  },
): Promise<void> {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  await db
    .prepare(
      `INSERT INTO audit_logs (share_id, actor_type, actor_id, event, ip_hash, meta_json, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
    )
    .bind(
      params.shareId ?? null,
      params.actorType,
      params.actorId ?? null,
      params.event,
      params.ipHash ?? null,
      params.meta ? JSON.stringify(params.meta) : null,
      nowSec,
    )
    .run();
}

/**
 * Computes an owner's combined active and in-flight storage bytes across both
 * outgoing shares and incoming file requests (fulfilled + currently uploading).
 */
export async function getOwnerActiveStorageBytes(
  db: D1Database,
  ownerId: string,
  nowSec: number,
): Promise<number> {
  const row = await db
    .prepare(
      `SELECT
         COALESCE((
           SELECT SUM(total_ciphertext_bytes)
           FROM shares
           WHERE owner_id = ?1
             AND (status = 'uploading' OR (status IN ('active', 'locked') AND expires_at > ?2))
         ), 0) +
         COALESCE((
           SELECT SUM(total_bytes)
           FROM file_requests
           WHERE owner_id = ?1
             AND status = 'fulfilled'
             AND (retention_expires_at IS NULL OR retention_expires_at > ?2)
         ), 0) +
         COALESCE((
           SELECT SUM(f.expected_size)
           FROM file_request_files f
           INNER JOIN file_requests r ON r.id = f.request_id
           WHERE r.owner_id = ?1
             AND r.status = 'uploading'
             AND r.link_expires_at > ?2
             AND f.status = 'uploading'
         ), 0) AS total_bytes`,
    )
    .bind(ownerId, nowSec)
    .first<{ total_bytes: number }>();
  return row?.total_bytes ?? 0;
}

/**
 * Deletes only the exact uploading file_request_files rows belonging to a captured claim,
 * ensuring rollback/abort/cron never deletes a newer claimant's rows.
 */
export async function deleteScopedRequestFiles(
  db: D1Database,
  requestId: string,
  fileIds: string[],
): Promise<void> {
  if (fileIds.length === 0) return;
  const placeholders = fileIds.map((_, idx) => `?${idx + 2}`).join(', ');
  await db
    .prepare(
      `DELETE FROM file_request_files
       WHERE request_id = ?1 AND status = 'uploading' AND id IN (${placeholders})`,
    )
    .bind(requestId, ...fileIds)
    .run();
}
