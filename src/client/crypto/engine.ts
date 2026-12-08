import {
  AES_GCM_IV_BYTES,
  AES_GCM_TAG_BYTES,
  CRYPTO_FRAME_PLAINTEXT_BYTES,
  HKDF_INFO_AUTH,
  HKDF_INFO_FILE_PREFIX,
  HKDF_INFO_META,
  PBKDF2_ITERATIONS,
  SHARE_KEY_BYTES,
  SHARE_SALT_BYTES,
  STREAM_NONCE_PREFIX_BYTES,
} from '../../shared/constants';
import {
  buildChunkAad,
  buildChunkNonce,
  buildManifestAad,
  fromBase64Url,
  toBase64Url,
} from '../../shared/crypto-format';
import type { EncryptedManifest } from '../../shared/types';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function toOwnedBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  out.set(bytes);
  return out;
}

export function generateShareKey(): Uint8Array<ArrayBuffer> {
  const buf = new Uint8Array(new ArrayBuffer(SHARE_KEY_BYTES));
  crypto.getRandomValues(buf);
  return buf;
}

export function generateShareSalt(): Uint8Array<ArrayBuffer> {
  const buf = new Uint8Array(new ArrayBuffer(SHARE_SALT_BYTES));
  crypto.getRandomValues(buf);
  return buf;
}

export function generateNoncePrefix(): Uint8Array<ArrayBuffer> {
  const buf = new Uint8Array(new ArrayBuffer(STREAM_NONCE_PREFIX_BYTES));
  crypto.getRandomValues(buf);
  return buf;
}

const PASSPHRASE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'; // 32 unambiguous chars (5 bits/char)

/**
 * Generates a 20-character grouped passphrase (XXXX-XXXX-XXXX-XXXX-XXXX) = 100 bits of entropy.
 */
export function generateStrongPassphrase(): string {
  const groups = 5;
  const groupLen = 4;
  const total = groups * groupLen;
  const chars: string[] = [];
  const rand = new Uint8Array(total);
  crypto.getRandomValues(rand);
  for (let i = 0; i < total; i++) {
    // Alphabet length 32 divides 256 evenly (256 / 32 = 8), so & 31 is perfectly uniform
    chars.push(PASSPHRASE_ALPHABET[rand[i]! & 31]!);
  }
  const parts: string[] = [];
  for (let g = 0; g < groups; g++) {
    parts.push(chars.slice(g * groupLen, (g + 1) * groupLen).join(''));
  }
  return parts.join('-');
}

export interface DerivedShareKeys {
  metaKey: CryptoKey;
  authKeyBytes: Uint8Array<ArrayBuffer>;
  authKeyB64: string;
  deriveFileKey(fileIndex: number): Promise<CryptoKey>;
}

/**
 * Derives the per-share key hierarchy using Web Crypto PBKDF2-SHA256 (optional password) + HKDF-SHA256.
 */
export async function deriveShareKeys(params: {
  urlKey: Uint8Array;
  shareSalt: Uint8Array;
  password?: string;
  pbkdf2Iterations?: number;
}): Promise<DerivedShareKeys> {
  if (params.urlKey.byteLength !== SHARE_KEY_BYTES) {
    throw new Error(`urlKey must be ${SHARE_KEY_BYTES} bytes`);
  }
  if (params.shareSalt.byteLength !== SHARE_SALT_BYTES) {
    throw new Error(`shareSalt must be ${SHARE_SALT_BYTES} bytes`);
  }

  const saltOwned = toOwnedBytes(params.shareSalt);
  let ikm: Uint8Array<ArrayBuffer>;

  if (params.password !== undefined && params.password.length > 0) {
    const iterations = params.pbkdf2Iterations ?? PBKDF2_ITERATIONS;
    const pwdKeyMaterial = await crypto.subtle.importKey(
      'raw',
      toOwnedBytes(textEncoder.encode(params.password)),
      'PBKDF2',
      false,
      ['deriveBits'],
    );
    const pwdBits = new Uint8Array(
      await crypto.subtle.deriveBits(
        {
          name: 'PBKDF2',
          hash: 'SHA-256',
          salt: saltOwned,
          iterations,
        },
        pwdKeyMaterial,
        256,
      ),
    );
    ikm = new Uint8Array(new ArrayBuffer(params.urlKey.byteLength + pwdBits.byteLength));
    ikm.set(params.urlKey, 0);
    ikm.set(pwdBits, params.urlKey.byteLength);
  } else {
    ikm = toOwnedBytes(params.urlKey);
  }

  const hkdfBase = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, [
    'deriveKey',
    'deriveBits',
  ]);

  const metaKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: saltOwned,
      info: toOwnedBytes(textEncoder.encode(HKDF_INFO_META)),
    },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );

  const authBits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: saltOwned,
      info: toOwnedBytes(textEncoder.encode(HKDF_INFO_AUTH)),
    },
    hkdfBase,
    256,
  );
  const authKeyBytes = new Uint8Array(authBits);

  return {
    metaKey,
    authKeyBytes,
    authKeyB64: toBase64Url(authKeyBytes),
    async deriveFileKey(fileIndex: number): Promise<CryptoKey> {
      if (!Number.isInteger(fileIndex) || fileIndex < 0 || fileIndex > 0xffff) {
        throw new Error('fileIndex out of uint16 bounds');
      }
      return crypto.subtle.deriveKey(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: saltOwned,
          info: toOwnedBytes(textEncoder.encode(`${HKDF_INFO_FILE_PREFIX}${fileIndex}`)),
        },
        hkdfBase,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      );
    },
  };
}

export async function encryptManifest(
  metaKey: CryptoKey,
  shareId: string,
  manifest: EncryptedManifest,
  fixedIv?: Uint8Array,
): Promise<{ manifestIvB64: string; manifestCiphertextB64: string }> {
  const iv = fixedIv
    ? toOwnedBytes(fixedIv)
    : (() => {
        const b = new Uint8Array(new ArrayBuffer(AES_GCM_IV_BYTES));
        crypto.getRandomValues(b);
        return b;
      })();
  if (iv.byteLength !== AES_GCM_IV_BYTES) {
    throw new Error(`Manifest IV must be ${AES_GCM_IV_BYTES} bytes`);
  }
  const plaintext = toOwnedBytes(textEncoder.encode(JSON.stringify(manifest)));
  const aad = buildManifestAad(shareId);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, metaKey, plaintext),
  );
  return {
    manifestIvB64: toBase64Url(iv),
    manifestCiphertextB64: toBase64Url(ciphertext),
  };
}

export async function decryptManifest(
  metaKey: CryptoKey,
  shareId: string,
  manifestIvB64: string,
  manifestCiphertextB64: string,
): Promise<EncryptedManifest> {
  const iv = fromBase64Url(manifestIvB64);
  const ciphertext = fromBase64Url(manifestCiphertextB64);
  if (iv.byteLength !== AES_GCM_IV_BYTES) {
    throw new Error('Invalid manifest IV length');
  }
  const aad = buildManifestAad(shareId);
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    metaKey,
    ciphertext,
  );
  const parsed = JSON.parse(textDecoder.decode(plaintext)) as EncryptedManifest;
  if (!parsed || parsed.version !== 1 || !Array.isArray(parsed.files)) {
    throw new Error('Invalid manifest payload');
  }
  return parsed;
}

export async function encryptChunk(params: {
  fileKey: CryptoKey;
  shareId: string;
  fileIndex: number;
  chunkIndex: number;
  isLast: boolean;
  noncePrefix: Uint8Array;
  plaintext: Uint8Array;
}): Promise<Uint8Array<ArrayBuffer>> {
  const iv = buildChunkNonce(params.noncePrefix, params.chunkIndex, params.isLast);
  const aad = buildChunkAad(params.shareId, params.fileIndex, params.chunkIndex, params.isLast);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    params.fileKey,
    toOwnedBytes(params.plaintext),
  );
  return new Uint8Array(encrypted);
}

export async function decryptChunk(params: {
  fileKey: CryptoKey;
  shareId: string;
  fileIndex: number;
  chunkIndex: number;
  isLast: boolean;
  noncePrefix: Uint8Array;
  ciphertext: Uint8Array;
}): Promise<Uint8Array<ArrayBuffer>> {
  if (params.ciphertext.byteLength < AES_GCM_TAG_BYTES) {
    throw new Error('Ciphertext chunk too short');
  }
  const iv = buildChunkNonce(params.noncePrefix, params.chunkIndex, params.isLast);
  const aad = buildChunkAad(params.shareId, params.fileIndex, params.chunkIndex, params.isLast);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    params.fileKey,
    toOwnedBytes(params.ciphertext),
  );
  return new Uint8Array(decrypted);
}

/**
 * Streaming STREAM-AEAD decryptor that buffers at most one encrypted frame (4 MiB + 16 B)
 * in memory at a time, authenticates every frame before emitting plaintext, and rejects
 * truncation, reordering, or trailing unauthenticated bytes.
 */
export function createDecryptTransformStream(params: {
  fileKey: CryptoKey;
  shareId: string;
  fileIndex: number;
  noncePrefix: Uint8Array;
  chunkCount: number;
  frameSize?: number;
  onProgress?: (decryptedBytes: number) => void;
}): TransformStream<Uint8Array, Uint8Array> {
  const frameSize = params.frameSize ?? CRYPTO_FRAME_PLAINTEXT_BYTES;
  const fullCipherFrameBytes = frameSize + AES_GCM_TAG_BYTES;
  let pending: Uint8Array = new Uint8Array(0);
  let chunkIndex = 0;
  let totalDecrypted = 0;

  function appendPending(chunk: Uint8Array): void {
    if (pending.byteLength === 0) {
      pending = chunk;
      return;
    }
    const merged = new Uint8Array(pending.byteLength + chunk.byteLength);
    merged.set(pending, 0);
    merged.set(chunk, pending.byteLength);
    pending = merged;
  }

  return new TransformStream<Uint8Array, Uint8Array>({
    async transform(incoming, controller) {
      appendPending(incoming);

      // Process all guaranteed non-final frames while we have fullCipherFrameBytes available.
      while (chunkIndex < params.chunkCount - 1 && pending.byteLength >= fullCipherFrameBytes) {
        const frame = pending.subarray(0, fullCipherFrameBytes);
        pending = pending.subarray(fullCipherFrameBytes);

        const plaintext = await decryptChunk({
          fileKey: params.fileKey,
          shareId: params.shareId,
          fileIndex: params.fileIndex,
          chunkIndex,
          isLast: false,
          noncePrefix: params.noncePrefix,
          ciphertext: frame,
        });
        chunkIndex++;
        totalDecrypted += plaintext.byteLength;
        params.onProgress?.(totalDecrypted);
        if (plaintext.byteLength > 0) {
          controller.enqueue(plaintext);
        }
      }

      // Guard against oversized trailing stream beyond the expected final frame
      if (chunkIndex === params.chunkCount - 1 && pending.byteLength > fullCipherFrameBytes) {
        throw new Error('Ciphertext stream exceeded expected frame size');
      }
    },

    async flush(controller) {
      if (chunkIndex !== params.chunkCount - 1) {
        throw new Error(
          `Ciphertext stream truncated: expected ${params.chunkCount} chunks, got ${chunkIndex}`,
        );
      }
      if (pending.byteLength < AES_GCM_TAG_BYTES || pending.byteLength > fullCipherFrameBytes) {
        throw new Error('Invalid final ciphertext frame length');
      }
      const plaintext = await decryptChunk({
        fileKey: params.fileKey,
        shareId: params.shareId,
        fileIndex: params.fileIndex,
        chunkIndex,
        isLast: true,
        noncePrefix: params.noncePrefix,
        ciphertext: pending,
      });
      chunkIndex++;
      pending = new Uint8Array(0);
      totalDecrypted += plaintext.byteLength;
      params.onProgress?.(totalDecrypted);
      if (plaintext.byteLength > 0) {
        controller.enqueue(plaintext);
      }
    },
  });
}

export function extractShareKeyFromHash(hash: string): Uint8Array<ArrayBuffer> | null {
  const cleaned = hash.startsWith('#') ? hash.slice(1).trim() : hash.trim();
  if (!cleaned) return null;
  try {
    const bytes = fromBase64Url(cleaned);
    return bytes.byteLength === SHARE_KEY_BYTES ? bytes : null;
  } catch {
    return null;
  }
}
