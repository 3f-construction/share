import { describe, expect, it } from 'vitest';
import { createApp } from '../src/worker/index';
import type { Env } from '../src/worker/env';
import { createSession, upsertUser } from '../src/worker/db/queries';
import { sha256Hex } from '../src/worker/services/crypto';
import { runScheduledCleanup } from '../src/worker/services/cleanup';
import {
  decryptChunk,
  deriveShareKeys,
  encryptChunk,
  generateNoncePrefix,
  generateShareKey,
  generateShareSalt,
} from '../src/client/crypto/engine';
import {
  createPassphraseWrappedKeypair,
  decryptRequestManifest,
  encryptRequestManifest,
  unlockRequestSubmission,
  validateRequestManifestShape,
  wrapFileKeyForRequester,
} from '../src/client/crypto/request-e2ee';
import { toBase64Url } from '../src/shared/crypto-format';
import { CRYPTO_FRAME_PLAINTEXT_BYTES } from '../src/shared/constants';
import type {
  EncryptedRequestManifest,
  OwnerFileRequestDetail,
  OwnerFileRequestSummary,
  PublicFileRequestInfo,
} from '../src/shared/types';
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
  firstName = 'Casey',
  lastName = 'Builder',
): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const domain = email.split('@')[1]!;
  await upsertUser(db, { id: userId, email, domain, firstName, lastName }, nowSec);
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

describe('One-Time 3rd-Party File Requests (/api/requests & /api/public/requests)', () => {
  it('completes full r2_ssec lifecycle: invite email, atomic one-time claim, metadata, Range download, and burn-after-download', async () => {
    const { db, r2, env, sentEmails } = makeTestEnv();
    const app = createApp();
    const ownerCookie = await seedAuthenticatedUser(db, 'u_owner', 'casey@3fconstruction.net');
    const otherCookie = await seedAuthenticatedUser(db, 'u_other', 'alex@3fconstruction.net');

    // 1. Authenticated requester creates file request & sends invite email
    const createRes = await app.request(
      `${ORIGIN}/api/requests`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          Cookie: ownerCookie,
        },
        body: JSON.stringify({
          title: 'Subcontractor COI & W-9',
          instructions: 'Please upload signed PDF copies.',
          recipientEmail: 'vendor@external-sub.com',
          sendInviteEmail: true,
          linkExpiresInSeconds: 7 * 86400,
          retentionDays: 14,
          burnAfterDownload: true,
          notifyOnUpload: true,
          encryptionMode: 'r2_ssec',
        }),
      },
      env,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      request: OwnerFileRequestSummary;
      inviteSent: boolean;
    };
    expect(created.inviteSent).toBe(true);
    expect(created.request.status).toBe('pending');
    expect(created.request.requestUrl).toBe(`${ORIGIN}/r/${created.request.id}`);
    expect(sentEmails).toHaveLength(1);
    expect(sentEmails[0]!.to).toBe('vendor@external-sub.com');
    expect(sentEmails[0]!.text).toContain(`/r/${created.request.id}`);

    // Another authenticated user cannot view or delete owner's request
    const forbiddenDetail = await app.request(
      `${ORIGIN}/api/requests/${created.request.id}`,
      { headers: { Cookie: otherCookie } },
      env,
    );
    expect(forbiddenDetail.status).toBe(404);

    // 2. 3rd-party fetches public request info (no auth cookie, no sensitive leaks)
    const pubRes = await app.request(
      `${ORIGIN}/api/public/requests/${created.request.id}`,
      { method: 'GET' },
      env,
    );
    expect(pubRes.status).toBe(200);
    const pubRaw = await pubRes.text();
    expect(pubRaw).not.toContain('casey@3fconstruction.net');
    expect(pubRaw).not.toContain('vendor@external-sub.com');
    const pubInfo = JSON.parse(pubRaw) as PublicFileRequestInfo;
    expect(pubInfo.title).toBe('Subcontractor COI & W-9');
    expect(pubInfo.requesterName).toBe('Casey Builder');
    expect(pubInfo.encryptionMode).toBe('r2_ssec');

    // 3. 3rd-party atomically claims the one-time link with POST /start
    const payloadBytes = new TextEncoder().encode('Certificate of Insurance PDF Content — 3F');
    const startReqBody = JSON.stringify({
      files: [
        {
          fileIndex: 0,
          fileName: 'COI_2026.pdf',
          mimeType: 'application/pdf',
          expectedSize: payloadBytes.byteLength,
          chunkCount: 0,
        },
      ],
    });

    const [start1, start2] = await Promise.all([
      app.request(
        `${ORIGIN}/api/public/requests/${created.request.id}/start`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
          body: startReqBody,
        },
        env,
      ),
      app.request(
        `${ORIGIN}/api/public/requests/${created.request.id}/start`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
          body: startReqBody,
        },
        env,
      ),
    ]);

    const statuses = [start1.status, start2.status].sort((a, b) => a - b);
    expect(statuses).toEqual([201, 409]);
    const winner = start1.status === 201 ? start1 : start2;
    const started = (await winner.json()) as {
      uploadToken: string;
      files: Array<{ fileId: string; fileIndex: number; uploadId: string }>;
    };
    expect(started.uploadToken).toBeTruthy();
    expect(started.files).toHaveLength(1);
    const fileSlot = started.files[0]!;

    // 4. Part upload rejects missing or wrong X-Request-Upload-Token
    const badPartRes = await app.request(
      `${ORIGIN}/api/public/requests/${created.request.id}/files/${fileSlot.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          'Content-Length': String(payloadBytes.byteLength),
          'X-Upload-Id': fileSlot.uploadId,
          'X-Request-Upload-Token': 'wrong-token',
        },
        body: payloadBytes,
      },
      env,
    );
    expect(badPartRes.status).toBe(403);

    const partRes = await app.request(
      `${ORIGIN}/api/public/requests/${created.request.id}/files/${fileSlot.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          'Content-Length': String(payloadBytes.byteLength),
          'X-Upload-Id': fileSlot.uploadId,
          'X-Request-Upload-Token': started.uploadToken,
        },
        body: payloadBytes,
      },
      env,
    );
    expect(partRes.status).toBe(200);
    const partJson = (await partRes.json()) as { partNumber: number; etag: string };

    // 5. Finalize submission with submitter name, description, and rich metadata
    const finRes = await app.request(
      `${ORIGIN}/api/public/requests/${created.request.id}/finalize`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'X-Request-Upload-Token': started.uploadToken,
        },
        body: JSON.stringify({
          submitterName: 'Jordan Vance',
          fileDescription: '2026 General Liability COI and signed W-9',
          metadata: {
            company: 'Vance Electric LLC',
            projectRef: '120 W Illinois',
            notes: 'Policy renewed through Dec 2026',
            custom: [
              { key: 'Policy Number', value: 'GL-994812' },
              { key: 'Trade', value: 'Electrical' },
            ],
          },
          files: [
            {
              fileId: fileSlot.fileId,
              uploadId: fileSlot.uploadId,
              actualSize: payloadBytes.byteLength,
              parts: [{ partNumber: 1, etag: partJson.etag }],
            },
          ],
        }),
      },
      env,
    );
    expect(finRes.status).toBe(200);

    // Owner receives upload notification email
    expect(sentEmails).toHaveLength(2);
    expect(sentEmails[1]!.to).toBe('casey@3fconstruction.net');
    expect(sentEmails[1]!.text).toContain('Jordan Vance');

    // 6. One-time link is permanently closed (410 Gone)
    const reuseGet = await app.request(
      `${ORIGIN}/api/public/requests/${created.request.id}`,
      { method: 'GET' },
      env,
    );
    expect(reuseGet.status).toBe(410);

    const reuseStart = await app.request(
      `${ORIGIN}/api/public/requests/${created.request.id}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: startReqBody,
      },
      env,
    );
    expect(reuseStart.status).toBe(410);

    // 7. Owner inspects detail, downloads full & Range stream, and burns on /complete
    const detailRes = await app.request(
      `${ORIGIN}/api/requests/${created.request.id}`,
      { headers: { Cookie: ownerCookie } },
      env,
    );
    expect(detailRes.status).toBe(200);
    const detail = (await detailRes.json()) as OwnerFileRequestDetail;
    expect(detail.request.status).toBe('fulfilled');
    expect(detail.request.submitterName).toBe('Jordan Vance');
    expect(detail.request.fileDescription).toBe('2026 General Liability COI and signed W-9');
    expect(detail.request.metadata?.company).toBe('Vance Electric LLC');
    expect(detail.request.metadata?.custom).toHaveLength(2);
    expect(detail.files).toHaveLength(1);
    expect(detail.files[0]!.fileName).toBe('COI_2026.pdf');

    const streamRes = await app.request(
      `${ORIGIN}/api/requests/${created.request.id}/files/${fileSlot.fileId}/stream`,
      { headers: { Cookie: ownerCookie } },
      env,
    );
    expect(streamRes.status).toBe(200);
    expect(streamRes.headers.get('Content-Disposition')).toContain('COI_2026.pdf');
    expect(new Uint8Array(await streamRes.arrayBuffer())).toEqual(payloadBytes);

    const rangeRes = await app.request(
      `${ORIGIN}/api/requests/${created.request.id}/files/${fileSlot.fileId}/stream`,
      { headers: { Cookie: ownerCookie, Range: 'bytes=0-10' } },
      env,
    );
    expect(rangeRes.status).toBe(206);
    expect(new TextDecoder().decode(await rangeRes.arrayBuffer())).toBe('Certificate');

    // Complete -> atomic burn because burnAfterDownload = true
    expect(r2.objects.size).toBe(1);
    const completeRes = await app.request(
      `${ORIGIN}/api/requests/${created.request.id}/complete`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, Cookie: ownerCookie },
      },
      env,
    );
    expect(completeRes.status).toBe(200);
    expect(await completeRes.json()).toEqual({ status: 'burned', burned: true });
    expect(r2.objects.size).toBe(0);

    // Stream after burn returns 410
    const afterBurnStream = await app.request(
      `${ORIGIN}/api/requests/${created.request.id}/files/${fileSlot.fileId}/stream`,
      { headers: { Cookie: ownerCookie } },
      env,
    );
    expect(afterBurnStream.status).toBe(410);
  });

  it('completes strict zero-knowledge e2ee_passphrase lifecycle without storing plaintext in D1', async () => {
    const { db, env } = makeTestEnv();
    const app = createApp();
    const ownerCookie = await seedAuthenticatedUser(db, 'u_zk', 'zk@3fconstruction.net');
    const passphrase = 'FIRM-BEAM-KITE-SAND-VOLT';

    // 1. Requester generates ECDH keypair wrapped with PBKDF2 passphrase locally
    const wrappedKeypair = await createPassphraseWrappedKeypair(passphrase);

    const createRes = await app.request(
      `${ORIGIN}/api/requests`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          Cookie: ownerCookie,
        },
        body: JSON.stringify({
          title: 'Confidential Bid Package',
          linkExpiresInSeconds: 7 * 86400,
          retentionDays: 14,
          burnAfterDownload: false,
          encryptionMode: 'e2ee_passphrase',
          ...wrappedKeypair,
        }),
      },
      env,
    );
    expect(createRes.status).toBe(201);
    const { request } = (await createRes.json()) as { request: OwnerFileRequestSummary };

    // Public endpoint exposes publicKeyJwk but NEVER wrappedPrivateKeyB64
    const pubRes = await app.request(`${ORIGIN}/api/public/requests/${request.id}`, {}, env);
    expect(pubRes.status).toBe(200);
    const pubRaw = await pubRes.text();
    expect(pubRaw).not.toContain(wrappedKeypair.wrappedPrivateKeyB64);
    const pubInfo = JSON.parse(pubRaw) as PublicFileRequestInfo;
    expect(pubInfo.encryptionMode).toBe('e2ee_passphrase');
    expect(pubInfo.publicKeyJwk).toBe(wrappedKeypair.publicKeyJwk);

    // 2. 3rd-party encrypts file & manifest in browser using requester's public key
    const secretPlaintext = new TextEncoder().encode('TOP-SECRET STRUCTURAL BID $4,250,000');
    const urlKey = generateShareKey();
    const shareSalt = generateShareSalt();
    const noncePrefix = generateNoncePrefix();
    const keys = await deriveShareKeys({ urlKey, shareSalt });
    const fileKey = await keys.deriveFileKey(0);
    const encryptedFrame = await encryptChunk({
      fileKey,
      shareId: request.id,
      fileIndex: 0,
      chunkIndex: 0,
      isLast: true,
      noncePrefix,
      plaintext: secretPlaintext,
    });

    const wrappedEnvelope = await wrapFileKeyForRequester({
      requesterPublicKeyJwk: pubInfo.publicKeyJwk!,
      urlKey,
      requestId: request.id,
    });

    const startRes = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [
            {
              fileIndex: 0,
              expectedSize: encryptedFrame.byteLength,
              chunkCount: 1,
            },
          ],
        }),
      },
      env,
    );
    expect(startRes.status).toBe(201);
    const started = (await startRes.json()) as {
      uploadToken: string;
      files: Array<{ fileId: string; fileIndex: number; uploadId: string }>;
    };
    const fileSlot = started.files[0]!;

    const partRes = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/files/${fileSlot.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          'Content-Length': String(encryptedFrame.byteLength),
          'X-Upload-Id': fileSlot.uploadId,
          'X-Request-Upload-Token': started.uploadToken,
        },
        body: encryptedFrame,
      },
      env,
    );
    expect(partRes.status).toBe(200);
    const partJson = (await partRes.json()) as { etag: string };

    const manifest: EncryptedRequestManifest = {
      version: 1,
      submitterName: 'Secret Bidder',
      fileDescription: 'Private structural quote',
      metadata: {
        company: 'Apex Steel Corp',
        custom: [{ key: 'Bid Bond', value: '5%' }],
      },
      createdAt: new Date().toISOString(),
      frameSize: CRYPTO_FRAME_PLAINTEXT_BYTES,
      files: [
        {
          index: 0,
          id: fileSlot.fileId,
          name: 'Apex_Bid_2026.pdf',
          mimeType: 'application/pdf',
          plaintextSize: secretPlaintext.byteLength,
          ciphertextSize: encryptedFrame.byteLength,
          chunkCount: 1,
          noncePrefixB64: toBase64Url(noncePrefix),
        },
      ],
    };
    const { manifestIvB64, manifestCiphertextB64 } = await encryptRequestManifest(
      keys.metaKey,
      request.id,
      manifest,
    );

    const finRes = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/finalize`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'X-Request-Upload-Token': started.uploadToken,
        },
        body: JSON.stringify({
          ...wrappedEnvelope,
          shareSaltB64: toBase64Url(shareSalt),
          manifestIvB64,
          manifestCiphertextB64,
          files: [
            {
              fileId: fileSlot.fileId,
              uploadId: fileSlot.uploadId,
              actualSize: encryptedFrame.byteLength,
              parts: [{ partNumber: 1, etag: partJson.etag }],
            },
          ],
        }),
      },
      env,
    );
    expect(finRes.status).toBe(200);

    // Verify D1 holds ZERO plaintext filename, description, or metadata
    const dbRow = await db
      .prepare(
        `SELECT submitter_name, file_description, metadata_json FROM file_requests WHERE id = ?1`,
      )
      .bind(request.id)
      .first<Record<string, unknown>>();
    expect(dbRow?.submitter_name).toBeNull();
    expect(dbRow?.file_description).toBeNull();
    expect(dbRow?.metadata_json).toBeNull();

    const dbFileRow = await db
      .prepare(`SELECT file_name FROM file_request_files WHERE id = ?1`)
      .bind(fileSlot.fileId)
      .first<Record<string, unknown>>();
    expect(dbFileRow?.file_name).toBeNull();

    // 3. Requester fetches detail, fails on wrong passphrase, unlocks & decrypts on right passphrase
    const detailRes = await app.request(
      `${ORIGIN}/api/requests/${request.id}`,
      { headers: { Cookie: ownerCookie } },
      env,
    );
    expect(detailRes.status).toBe(200);
    const detail = (await detailRes.json()) as OwnerFileRequestDetail;
    const e2ee = detail.request.e2ee!;

    await expect(
      unlockRequestSubmission({
        passphrase: 'WRONG-PASSPHRASE-HERE',
        requestId: request.id,
        wrappedPrivateKeyB64: e2ee.wrappedPrivateKeyB64,
        privateKeyIvB64: e2ee.privateKeyIvB64,
        passphraseSaltB64: e2ee.passphraseSaltB64,
        ephemeralPublicKeyJwk: e2ee.ephemeralPublicKeyJwk!,
        wrappedFileKeyB64: e2ee.wrappedFileKeyB64!,
        wrappedFileKeyIvB64: e2ee.wrappedFileKeyIvB64!,
        shareSaltB64: e2ee.shareSaltB64!,
        manifestIvB64: e2ee.manifestIvB64!,
        manifestCiphertextB64: e2ee.manifestCiphertextB64!,
      }),
    ).rejects.toThrow(/Incorrect passphrase/);

    const unlocked = await unlockRequestSubmission({
      passphrase,
      requestId: request.id,
      wrappedPrivateKeyB64: e2ee.wrappedPrivateKeyB64,
      privateKeyIvB64: e2ee.privateKeyIvB64,
      passphraseSaltB64: e2ee.passphraseSaltB64,
      ephemeralPublicKeyJwk: e2ee.ephemeralPublicKeyJwk!,
      wrappedFileKeyB64: e2ee.wrappedFileKeyB64!,
      wrappedFileKeyIvB64: e2ee.wrappedFileKeyIvB64!,
      shareSaltB64: e2ee.shareSaltB64!,
      manifestIvB64: e2ee.manifestIvB64!,
      manifestCiphertextB64: e2ee.manifestCiphertextB64!,
    });

    expect(unlocked.manifest.submitterName).toBe('Secret Bidder');
    expect(unlocked.manifest.metadata?.company).toBe('Apex Steel Corp');
    expect(unlocked.manifest.files[0]!.name).toBe('Apex_Bid_2026.pdf');

    // Download ciphertext stream & decrypt chunk byte-for-byte
    const streamRes = await app.request(
      `${ORIGIN}/api/requests/${request.id}/files/${fileSlot.fileId}/stream`,
      { headers: { Cookie: ownerCookie } },
      env,
    );
    expect(streamRes.status).toBe(200);
    const fetchedCiphertext = new Uint8Array(await streamRes.arrayBuffer());
    const ownerFileKey = await unlocked.keys.deriveFileKey(0);
    const decrypted = await decryptChunk({
      fileKey: ownerFileKey,
      shareId: request.id,
      fileIndex: 0,
      chunkIndex: 0,
      isLast: true,
      noncePrefix,
      ciphertext: fetchedCiphertext,
    });
    expect(decrypted).toEqual(secretPlaintext);
  });

  it('supports follow-up invite email, abort-and-retry, owner revoke, and cron cleanup', async () => {
    const { db, r2, env, sentEmails } = makeTestEnv();
    const app = createApp();
    const ownerCookie = await seedAuthenticatedUser(db, 'u_ops', 'ops@3fconstruction.net');

    // Create pending request without sending email initially
    const createRes = await app.request(
      `${ORIGIN}/api/requests`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          Cookie: ownerCookie,
        },
        body: JSON.stringify({
          title: 'Site Photos',
          linkExpiresInSeconds: 86400,
          retentionDays: 7,
        }),
      },
      env,
    );
    expect(createRes.status).toBe(201);
    const { request } = (await createRes.json()) as { request: OwnerFileRequestSummary };
    expect(sentEmails).toHaveLength(0);

    // Send invite from UI afterward
    const inviteRes = await app.request(
      `${ORIGIN}/api/requests/${request.id}/send-invite`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          Cookie: ownerCookie,
        },
        body: JSON.stringify({ recipientEmail: 'field@partner.com' }),
      },
      env,
    );
    expect(inviteRes.status).toBe(200);
    expect(sentEmails).toHaveLength(1);
    expect(sentEmails[0]!.to).toBe('field@partner.com');

    // 3rd-party starts then aborts -> link reverts to pending for retry
    const startRes = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'photo.jpg', expectedSize: 12, chunkCount: 0 }],
        }),
      },
      env,
    );
    expect(startRes.status).toBe(201);
    const started = (await startRes.json()) as { uploadToken: string };

    // Wrong token cannot abort
    const badAbort = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/abort`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'X-Request-Upload-Token': 'invalid' },
      },
      env,
    );
    expect(badAbort.status).toBe(403);

    const abortRes = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/abort`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'X-Request-Upload-Token': started.uploadToken },
      },
      env,
    );
    expect(abortRes.status).toBe(200);

    // Now 3rd party can retry and complete upload
    const retryStart = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'photo.jpg', expectedSize: 5, chunkCount: 0 }],
        }),
      },
      env,
    );
    expect(retryStart.status).toBe(201);
    const retried = (await retryStart.json()) as {
      uploadToken: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const slot = retried.files[0]!;

    const putRes = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/files/${slot.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          'Content-Length': '5',
          'X-Upload-Id': slot.uploadId,
          'X-Request-Upload-Token': retried.uploadToken,
        },
        body: new Uint8Array([1, 2, 3, 4, 5]),
      },
      env,
    );
    const { etag } = (await putRes.json()) as { etag: string };

    const finRes = await app.request(
      `${ORIGIN}/api/public/requests/${request.id}/finalize`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'X-Request-Upload-Token': retried.uploadToken,
        },
        body: JSON.stringify({
          submitterName: 'Field Tech',
          fileDescription: 'Site inspection photo',
          files: [
            {
              fileId: slot.fileId,
              uploadId: slot.uploadId,
              actualSize: 5,
              parts: [{ partNumber: 1, etag }],
            },
          ],
        }),
      },
      env,
    );
    expect(finRes.status).toBe(200);
    expect(r2.objects.size).toBe(1);

    // Simulate retention expiry and run cron cleanup -> expires and purges R2
    await db
      .prepare(`UPDATE file_requests SET retention_expires_at = ?1 WHERE id = ?2`)
      .bind(Math.floor(Date.now() / 1000) - 60, request.id)
      .run();

    await runScheduledCleanup(env);

    expect(r2.objects.size).toBe(0);
    const afterCron = await db
      .prepare(`SELECT status FROM file_requests WHERE id = ?1`)
      .bind(request.id)
      .first<{ status: string }>();
    expect(afterCron?.status).toBe('expired');

    // Create a second request, simulate stale >2h uploading claim, verify cron reclaims it to pending
    const create2 = await app.request(
      `${ORIGIN}/api/requests`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          Cookie: ownerCookie,
        },
        body: JSON.stringify({
          title: 'Stale Upload Test',
          linkExpiresInSeconds: 86400,
          retentionDays: 7,
        }),
      },
      env,
    );
    const req2 = ((await create2.json()) as { request: OwnerFileRequestSummary }).request;
    await app.request(
      `${ORIGIN}/api/public/requests/${req2.id}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'a.txt', expectedSize: 10, chunkCount: 0 }],
        }),
      },
      env,
    );
    await db
      .prepare(`UPDATE file_requests SET upload_claimed_at = ?1 WHERE id = ?2`)
      .bind(Math.floor(Date.now() / 1000) - 3 * 3600, req2.id)
      .run();

    await runScheduledCleanup(env);

    const reclaimed = await db
      .prepare(`SELECT status, upload_claim_token_hash FROM file_requests WHERE id = ?1`)
      .bind(req2.id)
      .first<{ status: string; upload_claim_token_hash: string | null }>();
    expect(reclaimed?.status).toBe('pending');
    expect(reclaimed?.upload_claim_token_hash).toBeNull();

    // Owner revokes req2
    const delRes = await app.request(
      `${ORIGIN}/api/requests/${req2.id}`,
      {
        method: 'DELETE',
        headers: { Origin: ORIGIN, Cookie: ownerCookie },
      },
      env,
    );
    expect(delRes.status).toBe(200);
    const revokedRow = await db
      .prepare(`SELECT status FROM file_requests WHERE id = ?1`)
      .bind(req2.id)
      .first<{ status: string }>();
    expect(revokedRow?.status).toBe('revoked');
  });

  it('enforces security audit fixes: manifest validation, combined byte/count quotas, link expiry, atomic finalize claim, pre-auth body cap, invite caps, and safe Content-Disposition', async () => {
    const { db, env, sentEmails } = makeTestEnv();
    env.MAX_USER_ACTIVE_SHARES = '3';
    env.MAX_USER_ACTIVE_BYTES = '100';
    const app = createApp();
    // User with null firstName/lastName must NOT leak email on GET /api/public/requests/:id
    const ownerCookie = await seedAuthenticatedUser(
      db,
      'u_sec',
      'private-owner@3fconstruction.net',
      null as unknown as string,
      null as unknown as string,
    );

    // 1. Concurrent POST /api/requests respects MAX_USER_ACTIVE_SHARES=3 via post-insert rollback
    const createBurst = await Promise.all(
      Array.from({ length: 6 }, (_, i) =>
        app.request(
          `${ORIGIN}/api/requests`,
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Origin: ORIGIN,
              Cookie: ownerCookie,
            },
            body: JSON.stringify({
              title: `Burst Req ${i}`,
              linkExpiresInSeconds: 7200,
              retentionDays: 7,
            }),
          },
          env,
        ),
      ),
    );
    const createdIds: string[] = [];
    for (const r of createBurst) {
      if (r.status === 201) {
        createdIds.push(((await r.json()) as { request: OwnerFileRequestSummary }).request.id);
      }
    }
    expect(createdIds.length).toBeLessThanOrEqual(3);
    expect(createdIds.length).toBeGreaterThanOrEqual(1);
    const reqId = createdIds[0]!;

    // Verify public GET does not leak private-owner@3fconstruction.net when names are absent
    const pubInfoRes = await app.request(`${ORIGIN}/api/public/requests/${reqId}`, {}, env);
    expect(pubInfoRes.status).toBe(200);
    const pubInfoText = await pubInfoRes.text();
    expect(pubInfoText).not.toContain('private-owner@3fconstruction.net');

    // 2. Per-request invite cap (max 5 invites per request)
    for (let i = 0; i < 5; i++) {
      const inv = await app.request(
        `${ORIGIN}/api/requests/${reqId}/send-invite`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: ORIGIN, Cookie: ownerCookie },
          body: JSON.stringify({ recipientEmail: `ext${i}@partner.com` }),
        },
        env,
      );
      expect(inv.status).toBe(200);
    }
    const sixthInvite = await app.request(
      `${ORIGIN}/api/requests/${reqId}/send-invite`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN, Cookie: ownerCookie },
        body: JSON.stringify({ recipientEmail: 'ext6@partner.com' }),
      },
      env,
    );
    expect(sixthInvite.status).toBe(429);

    // 3. MAX_USER_ACTIVE_BYTES (100 B) enforced on POST /api/public/requests/:id/start
    const overQuotaStart = await app.request(
      `${ORIGIN}/api/public/requests/${reqId}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'too-big.bin', expectedSize: 150, chunkCount: 0 }],
        }),
      },
      env,
    );
    expect(overQuotaStart.status).toBe(413);

    // 4. Start a valid upload with emoji + BiDi override filename > 180 code units
    const longEmojiName = `${'a'.repeat(179)}😀\u202Eevil.pdf`;
    const validStart = await app.request(
      `${ORIGIN}/api/public/requests/${reqId}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: longEmojiName, expectedSize: 10, chunkCount: 0 }],
        }),
      },
      env,
    );
    expect(validStart.status).toBe(201);
    const started = (await validStart.json()) as {
      uploadToken: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const slot = started.files[0]!;

    // 5. Pre-auth check on /finalize rejects invalid token BEFORE buffering oversized body (403, not 413)
    const preAuthFinalize = await app.request(
      `${ORIGIN}/api/public/requests/${reqId}/finalize`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'X-Request-Upload-Token': 'wrong-token-000000000000',
        },
        body: 'x'.repeat(2 * 1024 * 1024),
      },
      env,
    );
    expect(preAuthFinalize.status).toBe(403);

    // 6. Expired link_expires_at blocks both PUT /parts and POST /finalize with 410
    await db
      .prepare(`UPDATE file_requests SET link_expires_at = ?1 WHERE id = ?2`)
      .bind(Math.floor(Date.now() / 1000) - 10, reqId)
      .run();
    const expiredPart = await app.request(
      `${ORIGIN}/api/public/requests/${reqId}/files/${slot.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          'Content-Length': '10',
          'X-Upload-Id': slot.uploadId,
          'X-Request-Upload-Token': started.uploadToken,
        },
        body: new Uint8Array(10),
      },
      env,
    );
    expect(expiredPart.status).toBe(410);

    const expiredFin = await app.request(
      `${ORIGIN}/api/public/requests/${reqId}/finalize`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'X-Request-Upload-Token': started.uploadToken,
        },
        body: JSON.stringify({
          submitterName: 'Late',
          fileDescription: 'Late upload',
          files: [{ fileId: slot.fileId, uploadId: slot.uploadId, actualSize: 10, parts: [{ partNumber: 1, etag: 'e' }] }],
        }),
      },
      env,
    );
    expect(expiredFin.status).toBe(410);

    // Restore valid expiry, upload part, and race two concurrent /finalize calls -> exactly 1x200 and 1x409
    await db
      .prepare(`UPDATE file_requests SET link_expires_at = ?1 WHERE id = ?2`)
      .bind(Math.floor(Date.now() / 1000) + 3600, reqId)
      .run();
    const putOk = await app.request(
      `${ORIGIN}/api/public/requests/${reqId}/files/${slot.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          'Content-Length': '10',
          'X-Upload-Id': slot.uploadId,
          'X-Request-Upload-Token': started.uploadToken,
        },
        body: new Uint8Array(10).fill(42),
      },
      env,
    );
    expect(putOk.status).toBe(200);
    const { etag } = (await putOk.json()) as { etag: string };

    const emailsBeforeFin = sentEmails.length;
    const [finA, finB] = await Promise.all([
      app.request(
        `${ORIGIN}/api/public/requests/${reqId}/finalize`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: ORIGIN,
            'X-Request-Upload-Token': started.uploadToken,
          },
          body: JSON.stringify({
            submitterName: 'Winner A',
            fileDescription: 'Real description',
            files: [{ fileId: slot.fileId, uploadId: slot.uploadId, actualSize: 10, parts: [{ partNumber: 1, etag }] }],
          }),
        },
        env,
      ),
      app.request(
        `${ORIGIN}/api/public/requests/${reqId}/finalize`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: ORIGIN,
            'X-Request-Upload-Token': started.uploadToken,
          },
          body: JSON.stringify({
            submitterName: 'Spoofed B',
            fileDescription: 'Spoofed description',
            files: [{ fileId: slot.fileId, uploadId: slot.uploadId, actualSize: 10, parts: [{ partNumber: 1, etag }] }],
          }),
        },
        env,
      ),
    ]);
    expect([finA.status, finB.status].sort((a, b) => a - b)).toEqual([200, 409]);
    // Exactly one fulfillment email & one audit entry
    expect(sentEmails.length - emailsBeforeFin).toBe(1);
    const auditCnt = await db
      .prepare(`SELECT COUNT(*) AS cnt FROM audit_logs WHERE share_id = ?1 AND event = 'request_fulfilled'`)
      .bind(reqId)
      .first<{ cnt: number }>();
    expect(auditCnt?.cnt).toBe(1);

    // 7. Stream with surrogate-pair + BiDi filename succeeds (200) and strips BiDi control char
    const streamRes = await app.request(
      `${ORIGIN}/api/requests/${reqId}/files/${slot.fileId}/stream`,
      { headers: { Cookie: ownerCookie } },
      env,
    );
    expect(streamRes.status).toBe(200);
    const cd = streamRes.headers.get('Content-Disposition') ?? '';
    expect(cd).toContain('attachment;');
    expect(cd).not.toContain('%E2%80%AE');

    // 8. validateRequestManifestShape / decryptRequestManifest reject malformed & size-mismatched manifests
    expect(() =>
      validateRequestManifestShape({
        version: 1,
        submitterName: { crash: true },
        fileDescription: 'x',
        createdAt: '2026-01-01T00:00:00Z',
        frameSize: 4194304,
        files: null,
      }),
    ).toThrow(/Invalid encrypted request manifest/);

    expect(() =>
      validateRequestManifestShape({
        version: 1,
        submitterName: 'Vendor',
        fileDescription: 'Docs',
        createdAt: '2026-01-01T00:00:00Z',
        frameSize: 4194304,
        files: [
          {
            index: 0,
            id: 'rf_test00000001',
            name: 'big.bin',
            mimeType: 'application/octet-stream',
            plaintextSize: 100, // forged small size vs chunkCount 256
            ciphertextSize: 1073745920,
            chunkCount: 256,
            noncePrefixB64: toBase64Url(new Uint8Array(7)),
          },
        ],
      }),
    ).toThrow(/chunkCount does not match plaintextSize/);

    // Also verify decryptRequestManifest rejects forged encrypted manifest end-to-end
    const k = await deriveShareKeys({ urlKey: generateShareKey(), shareSalt: generateShareSalt() });
    const badIv = new Uint8Array(12);
    const badCt = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: badIv,
          additionalData: new TextEncoder().encode(`3FSHARE-V1-REQ-MANIFEST:${reqId}`),
        },
        k.metaKey,
        new TextEncoder().encode(JSON.stringify({ version: 1, submitterName: 'ok', files: [] })),
      ),
    );
    await expect(
      decryptRequestManifest(k.metaKey, reqId, toBase64Url(badIv), toBase64Url(badCt)),
    ).rejects.toThrow(/Invalid encrypted request manifest/);
  });

  it('releases finalize claim on D1 batch failure, prevents /abort vs /finalize R2 deletion, enforces claim staleness, and masks legacy owner emails', async () => {
    const { db, r2, env } = makeTestEnv();
    const app = createApp();
    const ownerCookie = await seedAuthenticatedUser(db, 'u_m1m2', 'm1m2@3fconstruction.net');

    const createReq = async (title: string) => {
      const res = await app.request(
        `${ORIGIN}/api/requests`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: ORIGIN, Cookie: ownerCookie },
          body: JSON.stringify({
            title,
            encryptionMode: 'r2_ssec',
            linkExpiresInSeconds: 3600,
            retentionDays: 7,
          }),
        },
        env,
      );
      expect(res.status).toBe(201);
      return ((await res.json()) as { request: { id: string } }).request.id;
    };

    // 1. Legacy owner_name containing '@' is masked on public info endpoint (L6)
    const reqM1 = await createReq('M1 Batch Failure Recovery');
    await db
      .prepare(`UPDATE file_requests SET owner_name = 'legacy@3fconstruction.net' WHERE id = ?1`)
      .bind(reqM1)
      .run();
    const infoRes = await app.request(`${ORIGIN}/api/public/requests/${reqM1}`, {}, env);
    expect(infoRes.status).toBe(200);
    const info = (await infoRes.json()) as { requesterName: string };
    expect(info.requesterName).toBe('3F Construction Team');

    // 2. M1: D1 activation batch failure rolls back finalize claim, cleans R2, and allows immediate re-upload
    const payload = new TextEncoder().encode('M1 recovery test payload');
    const start1 = await app.request(
      `${ORIGIN}/api/public/requests/${reqM1}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'm1.txt', expectedSize: payload.byteLength, chunkCount: 0 }],
        }),
      },
      env,
    );
    expect(start1.status).toBe(201);
    const s1 = (await start1.json()) as {
      uploadToken: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const p1 = await app.request(
      `${ORIGIN}/api/public/requests/${reqM1}/files/${s1.files[0]!.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          'X-Request-Upload-Token': s1.uploadToken,
          'X-Upload-Id': s1.files[0]!.uploadId,
          'Content-Length': String(payload.byteLength),
        },
        body: payload,
      },
      env,
    );
    const part1 = (await p1.json()) as { partNumber: number; etag: string };

    const origBatch = db.batch.bind(db);
    let failBatchOnce = true;
    db.batch = (async (...args: Parameters<D1Database['batch']>) => {
      if (failBatchOnce) {
        failBatchOnce = false;
        throw new Error('Simulated D1 activation batch failure');
      }
      return origBatch(...args);
    }) as D1Database['batch'];

    const failedFin = await app.request(
      `${ORIGIN}/api/public/requests/${reqM1}/finalize`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'X-Request-Upload-Token': s1.uploadToken,
        },
        body: JSON.stringify({
          submitterName: 'Subcontractor',
          fileDescription: 'M1 test',
          files: [
            {
              fileId: s1.files[0]!.fileId,
              uploadId: s1.files[0]!.uploadId,
              actualSize: payload.byteLength,
              parts: [part1],
            },
          ],
        }),
      },
      env,
    );
    expect(failedFin.status).toBe(500);
    expect([...r2.objects.keys()].filter((k) => k.includes(reqM1))).toHaveLength(0);

    // Link is immediately usable again (not wedged for 2 hours)
    const infoAfterFail = await app.request(`${ORIGIN}/api/public/requests/${reqM1}`, {}, env);
    expect(infoAfterFail.status).toBe(200);
    const startRetry = await app.request(
      `${ORIGIN}/api/public/requests/${reqM1}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'm1-retry.txt', expectedSize: payload.byteLength, chunkCount: 0 }],
        }),
      },
      env,
    );
    expect(startRetry.status).toBe(201);
    const sRetry = (await startRetry.json()) as { uploadToken: string };

    // Abandoned finalize claim (> 2 min old) can be recovered via /abort
    const oldFinTs = Math.floor(Date.now() / 1000) - 180;
    await db
      .prepare(`UPDATE file_requests SET fulfilled_at = ?2 WHERE id = ?1`)
      .bind(reqM1, oldFinTs)
      .run();
    const abortStaleFin = await app.request(
      `${ORIGIN}/api/public/requests/${reqM1}/abort`,
      {
        method: 'POST',
        headers: { Origin: ORIGIN, 'X-Request-Upload-Token': sRetry.uploadToken },
      },
      env,
    );
    expect(abortStaleFin.status).toBe(200);
    expect((await abortStaleFin.json()) as { status: string; aborted: boolean }).toEqual({
      status: 'pending',
      aborted: true,
    });

    // 3. M2: /abort racing /finalize during R2 completion cannot delete fulfilled R2 objects
    const reqM2 = await createReq('M2 Abort vs Finalize Race');
    const racePayload = new TextEncoder().encode('Critical fulfilled file content');
    const start2 = await app.request(
      `${ORIGIN}/api/public/requests/${reqM2}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'race.pdf', expectedSize: racePayload.byteLength, chunkCount: 0 }],
        }),
      },
      env,
    );
    const s2 = (await start2.json()) as {
      uploadToken: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const p2 = await app.request(
      `${ORIGIN}/api/public/requests/${reqM2}/files/${s2.files[0]!.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          'X-Request-Upload-Token': s2.uploadToken,
          'X-Upload-Id': s2.files[0]!.uploadId,
          'Content-Length': String(racePayload.byteLength),
        },
        body: racePayload,
      },
      env,
    );
    const part2 = (await p2.json()) as { partNumber: number; etag: string };

    // Pause inside R2 complete() to fire /abort right in the middle of active finalization
    let abortDuringCompleteRes: Response | null = null;
    const origResume = r2.bucket.resumeMultipartUpload.bind(r2.bucket);
    r2.bucket.resumeMultipartUpload = ((key: string, uploadId: string) => {
      const mp = origResume(key, uploadId);
      if (!key.includes(reqM2)) return mp;
      const origComplete = mp.complete.bind(mp);
      mp.complete = async (parts) => {
        // Trigger /abort concurrently while finalize holds fulfilled_at
        abortDuringCompleteRes = await app.request(
          `${ORIGIN}/api/public/requests/${reqM2}/abort`,
          {
            method: 'POST',
            headers: { Origin: ORIGIN, 'X-Request-Upload-Token': s2.uploadToken },
          },
          env,
        );
        return origComplete(parts);
      };
      return mp;
    }) as typeof r2.bucket.resumeMultipartUpload;

    const fin2 = await app.request(
      `${ORIGIN}/api/public/requests/${reqM2}/finalize`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'X-Request-Upload-Token': s2.uploadToken,
        },
        body: JSON.stringify({
          submitterName: 'Race Vendor',
          fileDescription: 'Race test',
          files: [
            {
              fileId: s2.files[0]!.fileId,
              uploadId: s2.files[0]!.uploadId,
              actualSize: racePayload.byteLength,
              parts: [part2],
            },
          ],
        }),
      },
      env,
    );
    expect(fin2.status).toBe(200);
    expect(abortDuringCompleteRes).not.toBeNull();
    expect(abortDuringCompleteRes!.status).toBe(409);

    // Owner stream download must succeed with intact bytes (R2 object was NOT deleted by racing /abort)
    const dlRes = await app.request(
      `${ORIGIN}/api/requests/${reqM2}/files/${s2.files[0]!.fileId}/stream`,
      { headers: { Cookie: ownerCookie } },
      env,
    );
    expect(dlRes.status).toBe(200);
    expect(new TextDecoder().decode(await dlRes.arrayBuffer())).toBe(
      'Critical fulfilled file content',
    );

    // 4. Stale upload_claimed_at (>2h) rejected with 410 on parts and finalize; cron expires past-expiry uploading
    const reqStale = await createReq('Stale Claim & Cron Expiry');
    const start3 = await app.request(
      `${ORIGIN}/api/public/requests/${reqStale}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'stale.txt', expectedSize: 10, chunkCount: 0 }],
        }),
      },
      env,
    );
    const s3 = (await start3.json()) as {
      uploadToken: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const threeHoursAgo = Math.floor(Date.now() / 1000) - 3 * 3600;
    await db
      .prepare(`UPDATE file_requests SET upload_claimed_at = ?2 WHERE id = ?1`)
      .bind(reqStale, threeHoursAgo)
      .run();

    const stalePart = await app.request(
      `${ORIGIN}/api/public/requests/${reqStale}/files/${s3.files[0]!.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          'X-Request-Upload-Token': s3.uploadToken,
          'X-Upload-Id': s3.files[0]!.uploadId,
          'Content-Length': '10',
        },
        body: new Uint8Array(10),
      },
      env,
    );
    expect(stalePart.status).toBe(410);

    const staleFin = await app.request(
      `${ORIGIN}/api/public/requests/${reqStale}/finalize`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'X-Request-Upload-Token': s3.uploadToken,
        },
        body: JSON.stringify({
          submitterName: 'Late',
          fileDescription: 'Late',
          files: [
            {
              fileId: s3.files[0]!.fileId,
              uploadId: s3.files[0]!.uploadId,
              actualSize: 10,
              parts: [{ partNumber: 1, etag: 'x' }],
            },
          ],
        }),
      },
      env,
    );
    expect(staleFin.status).toBe(410);

    // Expire link and run cron: must transition uploading -> expired and clean R2
    await db
      .prepare(`UPDATE file_requests SET link_expires_at = ?2 WHERE id = ?1`)
      .bind(reqStale, threeHoursAgo)
      .run();
    await runScheduledCleanup(env);
    const expiredRow = await db
      .prepare(`SELECT status, r2_deleted_at FROM file_requests WHERE id = ?1`)
      .bind(reqStale)
      .first<{ status: string; r2_deleted_at: number | null }>();
    expect(expiredRow?.status).toBe('expired');
    expect(expiredRow?.r2_deleted_at).not.toBeNull();
  });

  it('fences stale-finalize takeover against slow first finalize (no data loss, no orphan ready rows) and recovers stale finalize in 2 minutes', async () => {
    const { db, r2, env } = makeTestEnv();
    const app = createApp();
    const ownerCookie = await seedAuthenticatedUser(db, 'u_fence', 'fence@3fconstruction.net');

    const createReq = async (title: string) => {
      const res = await app.request(
        `${ORIGIN}/api/requests`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: ORIGIN, Cookie: ownerCookie },
          body: JSON.stringify({
            title,
            encryptionMode: 'r2_ssec',
            linkExpiresInSeconds: 3600,
            retentionDays: 7,
          }),
        },
        env,
      );
      expect(res.status).toBe(201);
      return ((await res.json()) as { request: { id: string } }).request.id;
    };

    const origResume = r2.bucket.resumeMultipartUpload.bind(r2.bucket);

    // P1: Slow finalize #1 is superseded after 120s by finalize #2 -> #2 fulfills with intact R2 object, #1 returns 409 without deleting R2
    const reqP1 = await createReq('P1 Stale Finalize Takeover');
    const p1Bytes = new TextEncoder().encode('P1 fenced payload must survive');
    const startP1 = await app.request(
      `${ORIGIN}/api/public/requests/${reqP1}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'p1.pdf', expectedSize: p1Bytes.byteLength, chunkCount: 0 }],
        }),
      },
      env,
    );
    const sP1 = (await startP1.json()) as {
      uploadToken: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const partP1Res = await app.request(
      `${ORIGIN}/api/public/requests/${reqP1}/files/${sP1.files[0]!.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          'X-Request-Upload-Token': sP1.uploadToken,
          'X-Upload-Id': sP1.files[0]!.uploadId,
          'Content-Length': String(p1Bytes.byteLength),
        },
        body: p1Bytes,
      },
      env,
    );
    const partP1 = (await partP1Res.json()) as { partNumber: number; etag: string };

    let fin2Res: Response | null = null;
    let interceptP1 = true;
    r2.bucket.resumeMultipartUpload = ((key: string, uploadId: string) => {
      const mp = origResume(key, uploadId);
      if (!key.includes(reqP1)) return mp;
      const origComplete = mp.complete.bind(mp);
      mp.complete = async (parts) => {
        if (interceptP1) {
          interceptP1 = false;
          // Backdate finalize #1's claim to >120s ago and fire finalize #2 while #1 is still in flight
          const staleTs = Math.floor(Date.now() / 1000) - 180;
          await db
            .prepare(`UPDATE file_requests SET fulfilled_at = ?2 WHERE id = ?1`)
            .bind(reqP1, staleTs)
            .run();
          // Run finalize #2 to completion (completes multipart and activates request)
          fin2Res = await app.request(
            `${ORIGIN}/api/public/requests/${reqP1}/finalize`,
            {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                Origin: ORIGIN,
                'X-Request-Upload-Token': sP1.uploadToken,
              },
              body: JSON.stringify({
                submitterName: 'Winner',
                fileDescription: 'Second finalize',
                files: [
                  {
                    fileId: sP1.files[0]!.fileId,
                    uploadId: sP1.files[0]!.uploadId,
                    actualSize: p1Bytes.byteLength,
                    parts: [partP1],
                  },
                ],
              }),
            },
            env,
          );
          // Return fake completed metadata for slow finalize #1 (simulating already-completed R2 call)
          return { key, size: p1Bytes.byteLength, etag: 'stale-complete' } as unknown as R2Object;
        }
        return origComplete(parts);
      };
      return mp;
    }) as typeof r2.bucket.resumeMultipartUpload;

    const fin1Res = await app.request(
      `${ORIGIN}/api/public/requests/${reqP1}/finalize`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'X-Request-Upload-Token': sP1.uploadToken,
        },
        body: JSON.stringify({
          submitterName: 'Stale First',
          fileDescription: 'First finalize',
          files: [
            {
              fileId: sP1.files[0]!.fileId,
              uploadId: sP1.files[0]!.uploadId,
              actualSize: p1Bytes.byteLength,
              parts: [partP1],
            },
          ],
        }),
      },
      env,
    );
    expect(fin2Res).not.toBeNull();
    expect(fin2Res!.status).toBe(200);
    expect(fin1Res.status).toBe(409);

    // Owner download MUST succeed with intact bytes (slow finalize #1 did NOT delete R2 object!)
    const dlP1 = await app.request(
      `${ORIGIN}/api/requests/${reqP1}/files/${sP1.files[0]!.fileId}/stream`,
      { headers: { Cookie: ownerCookie } },
      env,
    );
    expect(dlP1.status).toBe(200);
    expect(new TextDecoder().decode(await dlP1.arrayBuffer())).toBe(
      'P1 fenced payload must survive',
    );

    // P2: Slow finalize #1 superseded by stale /abort -> leaves ZERO orphan 'ready' rows, subsequent /start returns 201
    const reqP2 = await createReq('P2 Stale Finalize vs Abort');
    const p2Bytes = new TextEncoder().encode('P2 abort fencing payload');
    const startP2 = await app.request(
      `${ORIGIN}/api/public/requests/${reqP2}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'p2.pdf', expectedSize: p2Bytes.byteLength, chunkCount: 0 }],
        }),
      },
      env,
    );
    const sP2 = (await startP2.json()) as {
      uploadToken: string;
      files: Array<{ fileId: string; uploadId: string }>;
    };
    const partP2Res = await app.request(
      `${ORIGIN}/api/public/requests/${reqP2}/files/${sP2.files[0]!.fileId}/parts/1`,
      {
        method: 'PUT',
        headers: {
          Origin: ORIGIN,
          'X-Request-Upload-Token': sP2.uploadToken,
          'X-Upload-Id': sP2.files[0]!.uploadId,
          'Content-Length': String(p2Bytes.byteLength),
        },
        body: p2Bytes,
      },
      env,
    );
    const partP2 = (await partP2Res.json()) as { partNumber: number; etag: string };

    let abortP2Res: Response | null = null;
    r2.bucket.resumeMultipartUpload = ((key: string, uploadId: string) => {
      const mp = origResume(key, uploadId);
      if (!key.includes(reqP2)) return mp;
      const origComplete = mp.complete.bind(mp);
      mp.complete = async (parts) => {
        const res = await origComplete(parts);
        // Backdate finalize claim >120s and fire /abort before finalize #1 runs its D1 batch
        const staleTs = Math.floor(Date.now() / 1000) - 180;
        await db
          .prepare(`UPDATE file_requests SET fulfilled_at = ?2 WHERE id = ?1`)
          .bind(reqP2, staleTs)
          .run();
        abortP2Res = await app.request(
          `${ORIGIN}/api/public/requests/${reqP2}/abort`,
          {
            method: 'POST',
            headers: { Origin: ORIGIN, 'X-Request-Upload-Token': sP2.uploadToken },
          },
          env,
        );
        return res;
      };
      return mp;
    }) as typeof r2.bucket.resumeMultipartUpload;

    const finP2 = await app.request(
      `${ORIGIN}/api/public/requests/${reqP2}/finalize`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'X-Request-Upload-Token': sP2.uploadToken,
        },
        body: JSON.stringify({
          submitterName: 'Stale Abortee',
          fileDescription: 'P2 test',
          files: [
            {
              fileId: sP2.files[0]!.fileId,
              uploadId: sP2.files[0]!.uploadId,
              actualSize: p2Bytes.byteLength,
              parts: [partP2],
            },
          ],
        }),
      },
      env,
    );
    r2.bucket.resumeMultipartUpload = origResume;

    expect(abortP2Res).not.toBeNull();
    expect(abortP2Res!.status).toBe(200);
    expect(finP2.status).toBe(409);

    // Zero orphan rows left in file_request_files and fresh /start succeeds (201, not 500 UNIQUE error)
    const orphanCount = await db
      .prepare(`SELECT COUNT(*) AS cnt FROM file_request_files WHERE request_id = ?1`)
      .bind(reqP2)
      .first<{ cnt: number }>();
    expect(orphanCount?.cnt).toBe(0);

    const freshStartP2 = await app.request(
      `${ORIGIN}/api/public/requests/${reqP2}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'p2-fresh.pdf', expectedSize: p2Bytes.byteLength, chunkCount: 0 }],
        }),
      },
      env,
    );
    expect(freshStartP2.status).toBe(201);

    // P3: Stale finalize claim (>2 min old, fresh upload_claimed_at) recovers via GET info, /start, AND cron without old token
    const reqP3a = await createReq('P3a Start Reclaim');
    const reqP3b = await createReq('P3b Cron Reclaim');
    for (const rid of [reqP3a, reqP3b]) {
      const st = await app.request(
        `${ORIGIN}/api/public/requests/${rid}/start`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
          body: JSON.stringify({
            files: [{ fileIndex: 0, fileName: 'stuck.txt', expectedSize: 12, chunkCount: 0 }],
          }),
        },
        env,
      );
      expect(st.status).toBe(201);
      // upload_claimed_at is fresh (now), but fulfilled_at is >120s old (simulating dead finalize)
      const staleFinTs = Math.floor(Date.now() / 1000) - 180;
      await db
        .prepare(`UPDATE file_requests SET fulfilled_at = ?2 WHERE id = ?1`)
        .bind(rid, staleFinTs)
        .run();
    }

    // Without the old token, GET info shows pending and /start reclaims immediately
    const p3Info = await app.request(`${ORIGIN}/api/public/requests/${reqP3a}`, {}, env);
    expect(p3Info.status).toBe(200);
    const p3Reclaim = await app.request(
      `${ORIGIN}/api/public/requests/${reqP3a}/start`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({
          files: [{ fileIndex: 0, fileName: 'recovered.txt', expectedSize: 12, chunkCount: 0 }],
        }),
      },
      env,
    );
    expect(p3Reclaim.status).toBe(201);

    // Cron also reclaims reqP3b back to pending after 2 minutes
    await runScheduledCleanup(env);
    const p3bRow = await db
      .prepare(`SELECT status, fulfilled_at, upload_claim_token_hash FROM file_requests WHERE id = ?1`)
      .bind(reqP3b)
      .first<{ status: string; fulfilled_at: number | null; upload_claim_token_hash: string | null }>();
    expect(p3bRow).toEqual({ status: 'pending', fulfilled_at: null, upload_claim_token_hash: null });
  });
});
