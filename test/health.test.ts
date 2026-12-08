import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { Hono } from 'hono';
import { HTTPException } from 'hono/http-exception';
import { app } from '../src/worker/index';
import { parseAllowedDomains, requireHexSecret, type Env } from '../src/worker/env';
import { normalizeIpForRateLimit, SECURITY_HEADERS } from '../src/worker/middleware/security';
import {
  buildChunkAad,
  buildChunkNonce,
  computeExpectedChunkCount,
  computeExpectedCiphertextSize,
  fromBase64Url,
  toBase64Url,
} from '../src/shared/crypto-format';
import {
  CreateShareRequestSchema,
  FinalizeShareRequestSchema,
  PatchShareRequestSchema,
  RecipientInputSchema,
} from '../src/shared/types';

function makeMockEnv(overrides: Partial<Env> = {}): Env {
  return {
    DB: {
      prepare: () => ({
        first: async () => ({ '1': 1 }),
      }),
    } as unknown as D1Database,
    FILES_BUCKET: {
      head: async () => null,
    } as unknown as R2Bucket,
    APP_URL: 'https://share.3fconstruction.net',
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
    SESSION_SECRET: '0'.repeat(64),
    EMAIL_HMAC_SECRET: '1'.repeat(64),
    ...overrides,
  };
}

describe('Commit 1 scaffold, security headers & static _headers parity', () => {
  it('returns healthy status and strict security headers on /api/health', async () => {
    const res = await app.request('https://share.3fconstruction.net/api/health', {}, makeMockEnv());
    expect(res.status).toBe(200);
    const body = (await res.json()) as { status: string; checks: { d1: string; r2: string } };
    expect(body.status).toBe('ok');
    expect(body.checks).toEqual({ d1: 'ok', r2: 'ok' });
    for (const [header, expected] of Object.entries(SECURITY_HEADERS)) {
      expect(res.headers.get(header)).toBe(expected);
    }
    expect(res.headers.get('Cache-Control')).toContain('no-store');
  });

  it('keeps public/_headers in exact parity with worker SECURITY_HEADERS and noindex on /s/*', () => {
    const raw = readFileSync(resolve(process.cwd(), 'public/_headers'), 'utf8');
    const blocks = raw.split(/\n\s*\n/).map((b) =>
      b
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean),
    );

    const globalBlock = blocks.find((b) => b[0] === '/*');
    expect(globalBlock).toBeTruthy();
    const parsedGlobal: Record<string, string> = {};
    for (const line of globalBlock!.slice(1)) {
      const idx = line.indexOf(':');
      expect(idx).toBeGreaterThan(0);
      parsedGlobal[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
    expect(parsedGlobal).toEqual(SECURITY_HEADERS);

    // Private share links must remain strictly noindex
    const shareBlock = blocks.find((b) => b[0] === '/s/*');
    expect(shareBlock).toBeTruthy();
    expect(shareBlock!.some((l) => l.includes('X-Robots-Tag: noindex, nofollow, noarchive'))).toBe(
      true,
    );
  });

  it('returns 503 degraded if D1 fails and 429 with Retry-After when rate-limited', async () => {
    const degradedEnv = makeMockEnv({
      DB: {
        prepare: () => ({
          first: async () => {
            throw new Error('db down');
          },
        }),
      } as unknown as D1Database,
    });
    const res = await app.request('https://share.3fconstruction.net/api/health', {}, degradedEnv);
    expect(res.status).toBe(503);

    const limitedEnv = makeMockEnv({
      RL_AUTH: {
        limit: async () => ({ success: false }),
      } as unknown as RateLimit,
    });
    const res429 = await app.request('https://share.3fconstruction.net/api/health', {}, limitedEnv);
    expect(res429.status).toBe(429);
    expect(res429.headers.get('Retry-After')).toBe('60');
  });

  it('normalizes IPv6 addresses to /64 prefixes for rate limiting', () => {
    expect(normalizeIpForRateLimit('2001:db8:85a3:1::1234')).toBe('2001:0db8:85a3:0001::/64');
    expect(normalizeIpForRateLimit('2001:db8:85a3:1::9999')).toBe('2001:0db8:85a3:0001::/64');
    expect(normalizeIpForRateLimit('203.0.113.10')).toBe('203.0.113.10');
  });

  it('fails closed on empty ALLOWED_SENDER_DOMAINS and validates 64-char hex secrets', () => {
    expect(parseAllowedDomains({ ALLOWED_SENDER_DOMAINS: '' })).toEqual([]);
    expect(parseAllowedDomains({ ALLOWED_SENDER_DOMAINS: ' 3fconstruction.net , MonroeResidential.com ' })).toEqual([
      '3fconstruction.net',
      'monroeresidential.com',
    ]);
    expect(() => requireHexSecret('replace_me', 'SESSION_SECRET')).toThrow();
    expect(() => requireHexSecret('a'.repeat(63), 'SESSION_SECRET')).toThrow();
    expect(requireHexSecret('a'.repeat(64), 'SESSION_SECRET')).toBe('a'.repeat(64));
  });

  it('handles /assets/* correctly: 404 on SPA HTML fallback, 304 passthrough, and 200 immutable', async () => {
    const htmlEnv = makeMockEnv({
      ASSETS: {
        fetch: async () =>
          new Response('<!doctype html><html></html>', {
            status: 200,
            headers: { 'Content-Type': 'text/html; charset=utf-8' },
          }),
      } as unknown as Fetcher,
    });
    const res404 = await app.request(
      'https://share.3fconstruction.net/assets/stale-chunk-999.js',
      {},
      htmlEnv,
    );
    expect(res404.status).toBe(404);
    expect(res404.headers.get('Cache-Control')).toBe('no-store');

    const res304Env = makeMockEnv({
      ASSETS: {
        fetch: async () =>
          new Response(null, {
            status: 304,
            headers: { ETag: '"abc123"' },
          }),
      } as unknown as Fetcher,
    });
    const res304 = await app.request(
      'https://share.3fconstruction.net/assets/index-123.js',
      { headers: { 'If-None-Match': '"abc123"' } },
      res304Env,
    );
    expect(res304.status).toBe(304);

    const res200Env = makeMockEnv({
      ASSETS: {
        fetch: async () =>
          new Response('console.log(1)', {
            status: 200,
            headers: { 'Content-Type': 'application/javascript; charset=utf-8' },
          }),
      } as unknown as Fetcher,
    });
    const res200 = await app.request(
      'https://share.3fconstruction.net/assets/index-123.js',
      {},
      res200Env,
    );
    expect(res200.status).toBe(200);
    expect(res200.headers.get('Cache-Control')).toBe('public, max-age=31536000, immutable');
  });

  it('preserves HTTPException status codes in error handler', async () => {
    const testApp = new Hono<{ Bindings: Env }>();
    testApp.get('/boom', () => {
      throw new HTTPException(401, { message: 'Unauthorized' });
    });
    testApp.onError((err, c) => {
      if (err instanceof HTTPException) return err.getResponse();
      return c.json({ error: 'Internal server error' }, 500);
    });
    const res = await testApp.request('https://share.3fconstruction.net/boom', {}, makeMockEnv());
    expect(res.status).toBe(401);
  });
});

describe('Crypto format & Zod schema validation', () => {
  it('enforces canonical base64url and strict STREAM AAD/nonce bounds', () => {
    const raw = new Uint8Array([0, 255, 128, 42, 13]);
    expect(fromBase64Url(toBase64Url(raw))).toEqual(raw);

    // Reject non-canonical trailing bits and standard base64 chars
    expect(() => fromBase64Url('AR')).toThrow();
    expect(() => fromBase64Url('ab+c')).toThrow();
    expect(() => fromBase64Url('ab==')).toThrow();

    const prefix = new Uint8Array([1, 2, 3, 4, 5, 6, 7]);
    const n1 = buildChunkNonce(prefix, 1, true);
    expect(n1.byteLength).toBe(12);
    expect(n1[11]).toBe(1);

    expect(() => buildChunkAad('abc123', -1, 0, false)).toThrow();
    expect(() => buildChunkAad('abc123', 65536, 0, false)).toThrow();
    expect(() => buildChunkAad('abc123', 0, 2 ** 32, false)).toThrow();
    expect(() => buildChunkAad('bad:id', 0, 0, false)).toThrow();
    expect(() => computeExpectedChunkCount(Number.NaN)).toThrow();
    expect(() => computeExpectedCiphertextSize(10, 0)).toThrow();
  });

  it('enforces strict cross-field validation on CreateShare, FinalizeShare, and Recipient schemas', () => {
    const validSalt = toBase64Url(new Uint8Array(16).fill(7));
    const validVerifier = toBase64Url(new Uint8Array(32).fill(9));

    // Reject password mode missing verifier
    expect(
      CreateShareRequestSchema.safeParse({
        accessMode: 'password',
        expiresInSeconds: 3600,
        maxDownloads: 1,
        shareSaltB64: validSalt,
        files: [{ fileIndex: 0, expectedCiphertextSize: 100, chunkCount: 1 }],
      }).success,
    ).toBe(false);

    // Reject non-base64url salt
    expect(
      CreateShareRequestSchema.safeParse({
        accessMode: 'unprotected',
        expiresInSeconds: 3600,
        maxDownloads: 1,
        shareSaltB64: '!!!! not base64 !!!!',
        files: [{ fileIndex: 0, expectedCiphertextSize: 100, chunkCount: 1 }],
      }).success,
    ).toBe(false);

    // Reject duplicate / non-contiguous fileIndex
    expect(
      CreateShareRequestSchema.safeParse({
        accessMode: 'password',
        expiresInSeconds: 3600,
        maxDownloads: 1,
        shareSaltB64: validSalt,
        passwordVerifierB64: validVerifier,
        files: [
          { fileIndex: 0, expectedCiphertextSize: 100, chunkCount: 1 },
          { fileIndex: 2, expectedCiphertextSize: 100, chunkCount: 1 },
        ],
      }).success,
    ).toBe(false);

    // Reject malformed recipient emails
    expect(RecipientInputSchema.safeParse('a,b@x.com').success).toBe(false);
    expect(RecipientInputSchema.safeParse('<x>@y.co').success).toBe(false);
    expect(RecipientInputSchema.safeParse('client@partner.com').success).toBe(true);
    expect(RecipientInputSchema.safeParse('@3fconstruction.net').success).toBe(true);

    // Reject traversal fileId and javascript: shareUrl
    const validIv = toBase64Url(new Uint8Array(12).fill(3));
    const validCt = toBase64Url(new Uint8Array(32).fill(4));
    expect(
      FinalizeShareRequestSchema.safeParse({
        manifestIvB64: validIv,
        manifestCiphertextB64: validCt,
        files: [
          {
            fileId: '../../../etc/passwd',
            uploadId: 'u1',
            ciphertextSize: 100,
            chunkCount: 1,
            parts: [{ partNumber: 1, etag: 'e1' }],
          },
        ],
      }).success,
    ).toBe(false);

    expect(
      FinalizeShareRequestSchema.safeParse({
        manifestIvB64: validIv,
        manifestCiphertextB64: validCt,
        files: [
          {
            fileId: 'file_12345678',
            uploadId: 'u1',
            ciphertextSize: 100,
            chunkCount: 1,
            parts: [{ partNumber: 1, etag: 'e1' }],
          },
        ],
        notifyRecipients: {
          enabled: true,
          shareUrl: 'javascript:alert(1)',
        },
      }).success,
    ).toBe(false);

    expect(PatchShareRequestSchema.safeParse({ expiresAt: -5 }).success).toBe(false);
  });
});
