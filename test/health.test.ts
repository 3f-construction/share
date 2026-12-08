import { describe, expect, it } from 'vitest';
import { app } from '../src/worker/index';
import type { Env } from '../src/worker/env';
import {
  buildChunkAad,
  buildChunkNonce,
  computeExpectedChunkCount,
  computeExpectedCiphertextSize,
  fromBase64Url,
  toBase64Url,
} from '../src/shared/crypto-format';

function makeMockEnv(overrides: Partial<Env> = {}): Env {
  return {
    DB: {
      prepare: () => ({
        first: async () => ({ '1': 1 }),
      }),
    } as unknown as D1Database,
    FILES_BUCKET: {
      list: async () => ({ objects: [], truncated: false }),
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

describe('Commit 1 scaffold & security headers', () => {
  it('returns healthy status and strict security headers on /api/health', async () => {
    const res = await app.request('https://share.3fconstruction.net/api/health', {}, makeMockEnv());
    expect(res.status).toBe(200);
    const body = (await res.json()) as { status: string; checks: { d1: string; r2: string } };
    expect(body.status).toBe('ok');
    expect(body.checks).toEqual({ d1: 'ok', r2: 'ok' });
    expect(res.headers.get('Referrer-Policy')).toBe('no-referrer');
    expect(res.headers.get('X-Frame-Options')).toBe('DENY');
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(res.headers.get('Cache-Control')).toContain('no-store');
    expect(res.headers.get('Content-Security-Policy')).toContain("frame-ancestors 'none'");
  });

  it('returns 503 degraded if D1 fails', async () => {
    const env = makeMockEnv({
      DB: {
        prepare: () => ({
          first: async () => {
            throw new Error('db down');
          },
        }),
      } as unknown as D1Database,
    });
    const res = await app.request('https://share.3fconstruction.net/api/health', {}, env);
    expect(res.status).toBe(503);
    const body = (await res.json()) as { status: string; checks: { d1: string; r2: string } };
    expect(body.status).toBe('degraded');
    expect(body.checks.d1).toBe('error');
  });

  it('computes STREAM AEAD nonces, AADs, and base64url round-trips deterministically', () => {
    const prefix = new Uint8Array([1, 2, 3, 4, 5, 6, 7]);
    const n0 = buildChunkNonce(prefix, 0, false);
    const n1 = buildChunkNonce(prefix, 1, true);
    expect(n0.byteLength).toBe(12);
    expect(n0[11]).toBe(0);
    expect(n1[10]).toBe(1);
    expect(n1[11]).toBe(1);

    const aad = buildChunkAad('abc123', 2, 7, true);
    expect(aad[aad.length - 1]).toBe(1);

    const raw = new Uint8Array([0, 255, 128, 42, 13]);
    expect(fromBase64Url(toBase64Url(raw))).toEqual(raw);

    expect(computeExpectedChunkCount(0)).toBe(1);
    expect(computeExpectedCiphertextSize(0)).toBe(16);
    expect(computeExpectedChunkCount(4 * 1024 * 1024)).toBe(1);
    expect(computeExpectedChunkCount(4 * 1024 * 1024 + 1)).toBe(2);
  });
});
