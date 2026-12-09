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
 * Derives the per-share key hierarchy using Web Crypto PBKDF2-SHA256 (optional password, raw UTF-8)
 * followed by HKDF-SHA256. Pass `password: undefined` for unprotected / email-only shares;
 * passing an empty string throws to avoid silently deriving unprotected keys.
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
  if (params.password !== undefined && params.password.length === 0) {
    throw new Error('Password cannot be empty when password mode is enabled');
  }

  const saltOwned = toOwnedBytes(params.shareSalt);
  let ikm: Uint8Array<ArrayBuffer>;

  if (params.password !== undefined) {
    const iterations = params.pbkdf2Iterations ?? PBKDF2_ITERATIONS;
    if (!Number.isInteger(iterations) || iterations < 1000) {
      throw new Error('Invalid PBKDF2 iteration count');
    }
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

function validateManifestShape(parsed: unknown): EncryptedManifest {
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Invalid manifest payload');
  }
  const m = parsed as EncryptedManifest;
  if (
    m.version !== 1 ||
    !Number.isSafeInteger(m.frameSize) ||
    m.frameSize <= 0 ||
    m.frameSize > CRYPTO_FRAME_PLAINTEXT_BYTES ||
    !Array.isArray(m.files) ||
    m.files.length === 0
  ) {
    throw new Error('Invalid manifest fields');
  }
  for (const f of m.files) {
    if (
      !f ||
      typeof f !== 'object' ||
      !Number.isInteger(f.index) ||
      f.index < 0 ||
      f.index > 0xffff ||
      typeof f.id !== 'string' ||
      typeof f.name !== 'string' ||
      !Number.isSafeInteger(f.plaintextSize) ||
      f.plaintextSize < 0 ||
      !Number.isSafeInteger(f.ciphertextSize) ||
      f.ciphertextSize < AES_GCM_TAG_BYTES ||
      !Number.isInteger(f.chunkCount) ||
      f.chunkCount < 1 ||
      typeof f.noncePrefixB64 !== 'string' ||
      fromBase64Url(f.noncePrefixB64).byteLength !== STREAM_NONCE_PREFIX_BYTES
    ) {
      throw new Error('Invalid manifest file entry');
    }
    const expectedChunks = f.plaintextSize === 0 ? 1 : Math.ceil(f.plaintextSize / m.frameSize);
    if (f.chunkCount !== expectedChunks) {
      throw new Error('Manifest file chunkCount does not match plaintextSize');
    }
    if (f.ciphertextSize !== f.plaintextSize + f.chunkCount * AES_GCM_TAG_BYTES) {
      throw new Error('Manifest file ciphertextSize does not match plaintextSize');
    }
  }
  return m;
}

export async function encryptManifest(
  metaKey: CryptoKey,
  shareId: string,
  manifest: EncryptedManifest,
  fixedIv?: Uint8Array,
): Promise<{ manifestIvB64: string; manifestCiphertextB64: string }> {
  validateManifestShape(manifest);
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
  return validateManifestShape(JSON.parse(textDecoder.decode(plaintext)));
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
  const input =
    params.plaintext.buffer instanceof ArrayBuffer
      ? (params.plaintext as Uint8Array<ArrayBuffer>)
      : toOwnedBytes(params.plaintext);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    params.fileKey,
    input,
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
  const input =
    params.ciphertext.buffer instanceof ArrayBuffer
      ? (params.ciphertext as Uint8Array<ArrayBuffer>)
      : toOwnedBytes(params.ciphertext);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    params.fileKey,
    input,
  );
  return new Uint8Array(decrypted);
}

/**
 * O(n) streaming STREAM-AEAD decryptor using a single preallocated frame buffer
 * (max 4 MiB + 16 B in memory). Authenticates every frame before emitting plaintext
 * and rejects truncation, reordering, oversized frames, trailing bytes, or size mismatch.
 */
export function createDecryptTransformStream(params: {
  fileKey: CryptoKey;
  shareId: string;
  fileIndex: number;
  noncePrefix: Uint8Array;
  chunkCount: number;
  expectedPlaintextSize?: number;
  frameSize?: number;
  onProgress?: (decryptedBytes: number) => void;
}): TransformStream<Uint8Array, Uint8Array> {
  if (!Number.isInteger(params.chunkCount) || params.chunkCount < 1) {
    throw new Error('chunkCount must be a positive integer');
  }
  const frameSize = params.frameSize ?? CRYPTO_FRAME_PLAINTEXT_BYTES;
  if (!Number.isSafeInteger(frameSize) || frameSize <= 0 || frameSize > CRYPTO_FRAME_PLAINTEXT_BYTES) {
    throw new Error('frameSize out of valid bounds');
  }

  const fullCipherFrameBytes = frameSize + AES_GCM_TAG_BYTES;
  const frameBuf = new Uint8Array(new ArrayBuffer(fullCipherFrameBytes));
  let frameFill = 0;
  let chunkIndex = 0;
  let totalDecrypted = 0;

  return new TransformStream<Uint8Array, Uint8Array>({
    async transform(incoming, controller) {
      let srcOffset = 0;

      while (srcOffset < incoming.byteLength) {
        const isFinalChunk = chunkIndex === params.chunkCount - 1;
        const spaceLeft = fullCipherFrameBytes - frameFill;

        if (isFinalChunk && incoming.byteLength - srcOffset > spaceLeft) {
          throw new Error('Ciphertext stream exceeded expected frame size');
        }

        const toCopy = Math.min(spaceLeft, incoming.byteLength - srcOffset);
        frameBuf.set(incoming.subarray(srcOffset, srcOffset + toCopy), frameFill);
        frameFill += toCopy;
        srcOffset += toCopy;

        // Decrypt guaranteed non-final frames as soon as frameBuf is full
        if (!isFinalChunk && frameFill === fullCipherFrameBytes) {
          const plaintext = await decryptChunk({
            fileKey: params.fileKey,
            shareId: params.shareId,
            fileIndex: params.fileIndex,
            chunkIndex,
            isLast: false,
            noncePrefix: params.noncePrefix,
            ciphertext: frameBuf,
          });
          frameFill = 0;
          chunkIndex++;
          totalDecrypted += plaintext.byteLength;
          if (
            params.expectedPlaintextSize !== undefined &&
            totalDecrypted > params.expectedPlaintextSize
          ) {
            throw new Error(
              `Decrypted stream exceeded expected size (${params.expectedPlaintextSize} bytes)`,
            );
          }
          params.onProgress?.(totalDecrypted);
          if (plaintext.byteLength > 0) {
            controller.enqueue(plaintext);
          }
        }
      }
    },

    async flush(controller) {
      if (chunkIndex !== params.chunkCount - 1) {
        throw new Error(
          `Ciphertext stream truncated: expected ${params.chunkCount} chunks, got ${chunkIndex}`,
        );
      }
      if (frameFill < AES_GCM_TAG_BYTES || frameFill > fullCipherFrameBytes) {
        throw new Error('Invalid final ciphertext frame length');
      }
      const plaintext = await decryptChunk({
        fileKey: params.fileKey,
        shareId: params.shareId,
        fileIndex: params.fileIndex,
        chunkIndex,
        isLast: true,
        noncePrefix: params.noncePrefix,
        ciphertext: frameBuf.subarray(0, frameFill),
      });
      frameFill = 0;
      chunkIndex++;
      totalDecrypted += plaintext.byteLength;
      if (
        params.expectedPlaintextSize !== undefined &&
        totalDecrypted !== params.expectedPlaintextSize
      ) {
        throw new Error(
          `Decrypted size mismatch: expected ${params.expectedPlaintextSize}, got ${totalDecrypted}`,
        );
      }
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
