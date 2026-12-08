import {
  AES_GCM_IV_BYTES,
  HKDF_INFO_R2_SSEC,
} from '../../shared/constants';
import {
  fromBase64Url,
  fromHex,
  toBase64Url,
  toHex,
} from '../../shared/crypto-format';
import { requireHexSecret, type Env } from '../env';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const buf = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(buf);
  return buf;
}

export function randomBase64Url(numBytes: number): string {
  return toBase64Url(randomBytes(numBytes));
}

/**
 * Generates a uniform numeric OTP using rejection sampling to avoid modulo bias.
 */
export function randomNumericOtp(digits = 6): string {
  let out = '';
  const buf = new Uint8Array(16);
  while (out.length < digits) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < digits; i++) {
      const b = buf[i]!;
      // 250 is the largest multiple of 10 <= 256
      if (b < 250) {
        out += String(b % 10);
      }
    }
  }
  return out;
}

export async function sha256Bytes(data: string | Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  let input: Uint8Array<ArrayBuffer>;
  if (typeof data === 'string') {
    const encoded = textEncoder.encode(data);
    input = new Uint8Array(new ArrayBuffer(encoded.byteLength));
    input.set(encoded);
  } else {
    input = new Uint8Array(new ArrayBuffer(data.byteLength));
    input.set(data);
  }
  const digest = await crypto.subtle.digest('SHA-256', input);
  return new Uint8Array(digest);
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  return toHex(await sha256Bytes(data));
}

export async function pkceChallengeS256(verifier: string): Promise<string> {
  return toBase64Url(await sha256Bytes(verifier));
}

export async function hmacSha256Hex(secretHex: string, message: string): Promise<string> {
  const validated = requireHexSecret(secretHex, 'HMAC secret');
  const key = await crypto.subtle.importKey(
    'raw',
    fromHex(validated),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, textEncoder.encode(message));
  return toHex(new Uint8Array(sig));
}

/**
 * Constant-time string equality by hashing both inputs to fixed-length 32-byte digests
 * and comparing via timingSafeEqual (works identically in Workers and Node 20+).
 */
export async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const [da, db] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  if (typeof (crypto.subtle as unknown as { timingSafeEqual?: unknown }).timingSafeEqual === 'function') {
    const tse = (
      crypto.subtle as unknown as {
        timingSafeEqual(a: ArrayBufferView, b: ArrayBufferView): boolean;
      }
    ).timingSafeEqual;
    return tse.call(crypto.subtle, da, db) && a.length === b.length;
  }
  let diff = a.length ^ b.length;
  for (let i = 0; i < da.length; i++) {
    diff |= da[i]! ^ db[i]!;
  }
  return diff === 0;
}

/**
 * Derives a deterministic 32-byte R2 SSE-C key for a given shareId using HKDF-SHA256.
 */
export async function deriveR2SsecKey(
  masterKeyHex: string,
  shareId: string,
): Promise<ArrayBuffer> {
  if (!shareId) {
    throw new Error('shareId is required for SSE-C key derivation');
  }
  const validated = requireHexSecret(masterKeyHex, 'R2_SSEC_MASTER_KEY');
  const baseKey = await crypto.subtle.importKey('raw', fromHex(validated), 'HKDF', false, [
    'deriveBits',
  ]);
  return crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: textEncoder.encode(shareId),
      info: textEncoder.encode(HKDF_INFO_R2_SSEC),
    },
    baseKey,
    256,
  );
}

export async function computeEmailHmac(
  env: Pick<Env, 'EMAIL_HMAC_SECRET'>,
  shareId: string,
  normalizedEmailOrDomain: string,
): Promise<string> {
  const secret = requireHexSecret(env.EMAIL_HMAC_SECRET, 'EMAIL_HMAC_SECRET');
  return hmacSha256Hex(secret, `recipient:${shareId}:${normalizedEmailOrDomain.trim().toLowerCase()}`);
}

export async function computeOtpHmac(
  env: Pick<Env, 'EMAIL_HMAC_SECRET'>,
  challengeId: string,
  codeSalt: string,
  otp: string,
): Promise<string> {
  const secret = requireHexSecret(env.EMAIL_HMAC_SECRET, 'EMAIL_HMAC_SECRET');
  return hmacSha256Hex(secret, `otp:${challengeId}:${codeSalt}:${otp}`);
}

export async function computeIpHash(
  env: Pick<Env, 'EMAIL_HMAC_SECRET'>,
  normalizedIp: string,
): Promise<string> {
  const secret = requireHexSecret(env.EMAIL_HMAC_SECRET, 'EMAIL_HMAC_SECRET');
  const full = await hmacSha256Hex(secret, `ip:${normalizedIp}`);
  return full.slice(0, 32);
}

async function importCookieAesKey(secretHex: string, purpose: string): Promise<CryptoKey> {
  const validated = requireHexSecret(secretHex, 'SESSION_SECRET');
  const baseKey = await crypto.subtle.importKey('raw', fromHex(validated), 'HKDF', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: textEncoder.encode('3f-share-cookie-v1'),
      info: textEncoder.encode(purpose),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * Encrypts and authenticates a JSON payload for storage in an HTTP-only cookie.
 */
export async function sealCookiePayload(
  secretHex: string,
  purpose: string,
  payload: unknown,
): Promise<string> {
  const key = await importCookieAesKey(secretHex, purpose);
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const plaintext = textEncoder.encode(JSON.stringify(payload));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: textEncoder.encode(purpose) },
      key,
      plaintext,
    ),
  );
  return `${toBase64Url(iv)}.${toBase64Url(ciphertext)}`;
}

export async function openCookiePayload<T>(
  secretHex: string,
  purpose: string,
  token: string,
): Promise<T | null> {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  try {
    const iv = fromBase64Url(parts[0]!);
    const ciphertext = fromBase64Url(parts[1]!);
    if (iv.byteLength !== AES_GCM_IV_BYTES || ciphertext.byteLength < 16) {
      return null;
    }
    const key = await importCookieAesKey(secretHex, purpose);
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: textEncoder.encode(purpose) },
      key,
      ciphertext,
    );
    return JSON.parse(textDecoder.decode(plaintext)) as T;
  } catch {
    return null;
  }
}

export function maskRecipientHint(normalizedEmailOrDomain: string): string {
  const clean = normalizedEmailOrDomain.trim().toLowerCase();
  if (clean.startsWith('@')) {
    return `*${clean}`;
  }
  const [local, domain] = clean.split('@');
  if (!local || !domain) return '***';
  const visible = local.length <= 2 ? local[0] ?? '*' : `${local[0]}***${local[local.length - 1]}`;
  return `${visible}@${domain}`;
}
