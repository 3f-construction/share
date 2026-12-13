import type { AuthUser } from '../../shared/types';

export interface SessionRecord {
  sessionIdHash: string;
  clientType: 'web' | 'extension';
  extensionOrigin: string | null;
  expiresAt: number;
  userEmailVerified: boolean;
  userDeauthorizedAt: number | null;
  user: AuthUser;
}

export interface UserWithStatus extends AuthUser {
  emailVerified: boolean;
  deauthorizedAt: number | null;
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
      `INSERT INTO users
         (id, email, domain, first_name, last_name, email_verified, deauthorized_at, created_at, last_login_at)
       VALUES (?1, ?2, ?3, ?4, ?5, 1, NULL, ?6, ?6)
       ON CONFLICT(id) DO UPDATE SET
         email = excluded.email,
         domain = excluded.domain,
         first_name = excluded.first_name,
         last_name = excluded.last_name,
         email_verified = 1,
         deauthorized_at = NULL,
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

export async function getUserWithStatusById(
  db: D1Database,
  userId: string,
): Promise<UserWithStatus | null> {
  const row = await db
    .prepare(
      `SELECT id, email, domain, first_name, last_name, email_verified, deauthorized_at
       FROM users WHERE id = ?1`,
    )
    .bind(userId)
    .first<{
      id: string;
      email: string;
      domain: string;
      first_name: string | null;
      last_name: string | null;
      email_verified: number;
      deauthorized_at: number | null;
    }>();
  if (!row) return null;
  return {
    id: row.id,
    email: row.email,
    domain: row.domain,
    firstName: row.first_name,
    lastName: row.last_name,
    emailVerified: row.email_verified === 1,
    deauthorizedAt: row.deauthorized_at,
  };
}

export async function createSession(
  db: D1Database,
  params: {
    idHash: string;
    userId: string;
    clientType: 'web' | 'extension';
    extensionOrigin?: string | null;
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
         (id, user_id, client_type, extension_origin, refresh_token_hash, refresh_expires_at, absolute_expires_at, expires_at, created_at, last_seen_at, user_agent)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?10)`,
    )
    .bind(
      params.idHash,
      params.userId,
      params.clientType,
      params.extensionOrigin ?? null,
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
         s.extension_origin AS extension_origin,
         s.expires_at AS expires_at,
         u.id AS user_id,
         u.email AS email,
         u.domain AS domain,
         u.first_name AS first_name,
         u.last_name AS last_name,
         u.email_verified AS email_verified,
         u.deauthorized_at AS deauthorized_at
       FROM sessions s
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.id = ?1 AND s.expires_at > ?2 AND s.absolute_expires_at > ?2`,
    )
    .bind(idHash, nowSec)
    .first<{
      session_id: string;
      client_type: 'web' | 'extension';
      extension_origin: string | null;
      expires_at: number;
      user_id: string;
      email: string;
      domain: string;
      first_name: string | null;
      last_name: string | null;
      email_verified: number;
      deauthorized_at: number | null;
    }>();

  if (!row) return null;
  return {
    sessionIdHash: row.session_id,
    clientType: row.client_type,
    extensionOrigin: row.extension_origin,
    expiresAt: row.expires_at,
    userEmailVerified: row.email_verified === 1,
    userDeauthorizedAt: row.deauthorized_at,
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
  await db.batch([
    db.prepare(`DELETE FROM sessions WHERE user_id = ?1`).bind(userId),
    db.prepare(`DELETE FROM extension_auth_codes WHERE user_id = ?1`).bind(userId),
  ]);
}

/**
 * Atomically revokes all active auth credentials, pending/active outgoing shares,
 * and pending/uploading incoming file requests for a deauthorized or displaced user.
 * R2 objects are left with r2_deleted_at = NULL for the scheduled cleanup worker to purge.
 */
export async function deauthorizeUserState(
  db: D1Database,
  userId: string,
  nowSec: number,
  opts?: { email?: string; domain?: string; emailVerified?: boolean },
): Promise<void> {
  const statements: D1PreparedStatement[] = [
    db.prepare(`DELETE FROM sessions WHERE user_id = ?1`).bind(userId),
    db.prepare(`DELETE FROM extension_auth_codes WHERE user_id = ?1`).bind(userId),
  ];

  if (opts?.email !== undefined && opts?.domain !== undefined) {
    statements.push(
      db
        .prepare(
          `UPDATE users
           SET email = ?2, domain = ?3, email_verified = ?4, deauthorized_at = ?5
           WHERE id = ?1`,
        )
        .bind(userId, opts.email, opts.domain, opts.emailVerified ? 1 : 0, nowSec),
    );
  } else {
    statements.push(
      db
        .prepare(
          `UPDATE users
           SET email_verified = 0, deauthorized_at = ?2
           WHERE id = ?1`,
        )
        .bind(userId, nowSec),
    );
  }

  statements.push(
    db
      .prepare(
        `DELETE FROM download_grants
         WHERE share_id IN (
           SELECT id FROM shares
           WHERE owner_id = ?1 AND status IN ('uploading', 'active', 'locked')
         )`,
      )
      .bind(userId),
    db
      .prepare(
        `UPDATE shares
         SET status = 'revoked', revoked_at = COALESCE(revoked_at, ?2)
         WHERE owner_id = ?1 AND status IN ('uploading', 'active', 'locked')`,
      )
      .bind(userId, nowSec),
    db
      .prepare(
        `UPDATE file_requests
         SET status = 'revoked',
             revoked_at = COALESCE(revoked_at, ?2),
             upload_claim_token_hash = NULL,
             upload_claimed_at = NULL
         WHERE owner_id = ?1 AND status IN ('pending', 'uploading')`,
      )
      .bind(userId, nowSec),
  );

  await db.batch(statements);
}

/**
 * Reconciles a verified WorkOS user login/refresh:
 * 1. Deauthorizes any distinct prior user ID holding the same email address
 *    (preventing post-reassignment session/code/link persistence).
 * 2. Upserts the verified user row (clearing any prior deauthorized_at).
 * 3. Synchronizes denormalized owner_email on the user's own shares and file requests.
 */
export async function reconcileVerifiedUserEmail(
  db: D1Database,
  user: AuthUser,
  nowSec: number,
): Promise<{ displacedUserIds: string[] }> {
  const displacedRes = await db
    .prepare(`SELECT id FROM users WHERE email = ?1 AND id != ?2`)
    .bind(user.email, user.id)
    .all<{ id: string }>();

  const displacedUserIds = displacedRes.results.map((r) => r.id);
  for (const displacedId of displacedUserIds) {
    await deauthorizeUserState(db, displacedId, nowSec);
  }

  await upsertUser(db, user, nowSec);

  await db.batch([
    db
      .prepare(
        `UPDATE shares SET owner_email = ?2 WHERE owner_id = ?1 AND owner_email != ?2`,
      )
      .bind(user.id, user.email),
    db
      .prepare(
        `UPDATE file_requests SET owner_email = ?2 WHERE owner_id = ?1 AND owner_email != ?2`,
      )
      .bind(user.id, user.email),
  ]);

  return { displacedUserIds };
}

export async function findAndConsumeExtensionRefreshSession(
  db: D1Database,
  refreshTokenHash: string,
  nowSec: number,
): Promise<{ userId: string; absoluteExpiresAt: number; extensionOrigin: string | null } | null> {
  const row = await db
    .prepare(
      `DELETE FROM sessions
       WHERE refresh_token_hash = ?1
         AND client_type = 'extension'
         AND refresh_expires_at > ?2
         AND absolute_expires_at > ?2
       RETURNING user_id, absolute_expires_at, extension_origin`,
    )
    .bind(refreshTokenHash, nowSec)
    .first<{ user_id: string; absolute_expires_at: number; extension_origin: string | null }>();
  if (!row) return null;
  return {
    userId: row.user_id,
    absoluteExpiresAt: row.absolute_expires_at,
    extensionOrigin: row.extension_origin,
  };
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
 * Atomically reserves a file-request invitation email quota slot in audit_logs
 * under both the per-request cap and the per-user rolling 1-hour cap.
 */
export async function reserveRequestInviteSlot(
  db: D1Database,
  params: {
    requestId: string;
    ownerId: string;
    perRequestCap: number;
    perOwnerHourCap: number;
    ipHash: string | null;
    meta: Record<string, unknown>;
    nowSec: number;
  },
): Promise<{ reserved: true; id: number } | { reserved: false; reason: 'per_request' | 'hourly' }> {
  const inserted = await db
    .prepare(
      `INSERT INTO audit_logs (share_id, actor_type, actor_id, event, ip_hash, meta_json, created_at)
       SELECT ?1, 'sender', ?2, 'request_invite_sent', ?3, ?4, ?5
       WHERE (
         SELECT COUNT(*) FROM audit_logs
         WHERE share_id = ?1 AND event = 'request_invite_sent'
       ) < ?6
         AND (
         SELECT COUNT(*) FROM audit_logs
         WHERE actor_id = ?2 AND event = 'request_invite_sent' AND created_at > ?7
       ) < ?8
       RETURNING id`,
    )
    .bind(
      params.requestId,
      params.ownerId,
      params.ipHash,
      JSON.stringify(params.meta),
      params.nowSec,
      params.perRequestCap,
      params.nowSec - 3600,
      params.perOwnerHourCap,
    )
    .first<{ id: number }>();

  if (inserted) {
    return { reserved: true, id: inserted.id };
  }

  const reqCount = await db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM audit_logs
       WHERE share_id = ?1 AND event = 'request_invite_sent'`,
    )
    .bind(params.requestId)
    .first<{ cnt: number }>();
  return {
    reserved: false,
    reason: (reqCount?.cnt ?? 0) >= params.perRequestCap ? 'per_request' : 'hourly',
  };
}

/**
 * Atomically reserves an outgoing share invite batch quota slot in audit_logs
 * under the per-user rolling 1-hour cap.
 */
export async function reserveShareInviteBatchSlot(
  db: D1Database,
  params: {
    shareId: string;
    ownerId: string;
    perOwnerHourCap: number;
    ipHash: string | null;
    meta: Record<string, unknown>;
    nowSec: number;
  },
): Promise<{ reserved: true; id: number } | { reserved: false }> {
  const inserted = await db
    .prepare(
      `INSERT INTO audit_logs (share_id, actor_type, actor_id, event, ip_hash, meta_json, created_at)
       SELECT ?1, 'sender', ?2, 'share_invites_sent', ?3, ?4, ?5
       WHERE (
         SELECT COUNT(*) FROM audit_logs
         WHERE actor_id = ?2 AND event = 'share_invites_sent' AND created_at > ?6
       ) < ?7
       RETURNING id`,
    )
    .bind(
      params.shareId,
      params.ownerId,
      params.ipHash,
      JSON.stringify(params.meta),
      params.nowSec,
      params.nowSec - 3600,
      params.perOwnerHourCap,
    )
    .first<{ id: number }>();

  if (!inserted) {
    return { reserved: false };
  }
  return { reserved: true, id: inserted.id };
}

export async function updateAuditLogMeta(
  db: D1Database,
  id: number,
  meta: Record<string, unknown>,
): Promise<void> {
  await db
    .prepare(`UPDATE audit_logs SET meta_json = ?2 WHERE id = ?1`)
    .bind(id, JSON.stringify(meta))
    .run();
}

export async function deleteAuditLogById(db: D1Database, id: number): Promise<void> {
  await db.prepare(`DELETE FROM audit_logs WHERE id = ?1`).bind(id).run();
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
