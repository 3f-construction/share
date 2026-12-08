import {
  AAD_PREFIX_CHUNK,
  AAD_PREFIX_MANIFEST,
  AES_GCM_IV_BYTES,
  AES_GCM_TAG_BYTES,
  CRYPTO_FRAME_PLAINTEXT_BYTES,
  STREAM_NONCE_PREFIX_BYTES,
} from './constants';

const textEncoder = new TextEncoder();
const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * Strictly decodes canonical unpadded base64url (RFC 4648 Section 5).
 * Rejects standard base64 characters ('+', '/', '='), invalid lengths, and non-canonical trailing bits.
 */
export function fromBase64Url(input: string): Uint8Array<ArrayBuffer> {
  if (!BASE64URL_RE.test(input) || input.length % 4 === 1) {
    throw new Error('Invalid base64url string');
  }
  if (input.length === 0) {
    return new Uint8Array(new ArrayBuffer(0));
  }
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  let binary: string;
  try {
    binary = atob(normalized + pad);
  } catch {
    throw new Error('Invalid base64url string');
  }
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  // Enforce canonical encoding (reject non-zero unused trailing bits such as "AR" for 0x00)
  if (toBase64Url(out) !== input) {
    throw new Error('Non-canonical base64url string');
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

export function fromHex(hex: string): Uint8Array<ArrayBuffer> {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Constructs a deterministic 96-bit STREAM AEAD nonce:
 *   bytes 0..6  : 7-byte random per-file prefix
 *   bytes 7..10 : uint32 big-endian chunkIndex
 *   byte  11    : 0x01 if final chunk else 0x00
 */
export function buildChunkNonce(
  noncePrefix: Uint8Array,
  chunkIndex: number,
  isLast: boolean,
): Uint8Array<ArrayBuffer> {
  if (noncePrefix.byteLength !== STREAM_NONCE_PREFIX_BYTES) {
    throw new Error(`Expected ${STREAM_NONCE_PREFIX_BYTES}-byte nonce prefix`);
  }
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 0xffffffff) {
    throw new Error('chunkIndex out of uint32 bounds');
  }
  const nonce = new Uint8Array(new ArrayBuffer(AES_GCM_IV_BYTES));
  nonce.set(noncePrefix, 0);
  const view = new DataView(nonce.buffer);
  view.setUint32(7, chunkIndex, false);
  nonce[11] = isLast ? 1 : 0;
  return nonce;
}

/**
 * Constructs Associated Data binding protocol version, shareId, fileIndex, chunkIndex, and isLast:
 *   UTF8("3FSHARE-V1:" + shareId + ":") || uint16_be(fileIndex) || uint32_be(chunkIndex) || uint8(isLast)
 */
export function buildChunkAad(
  shareId: string,
  fileIndex: number,
  chunkIndex: number,
  isLast: boolean,
): Uint8Array<ArrayBuffer> {
  if (!shareId || shareId.includes(':')) {
    throw new Error('Invalid shareId for AAD');
  }
  if (!Number.isInteger(fileIndex) || fileIndex < 0 || fileIndex > 0xffff) {
    throw new Error('fileIndex out of uint16 bounds');
  }
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 0xffffffff) {
    throw new Error('chunkIndex out of uint32 bounds');
  }
  const prefixBytes = textEncoder.encode(`${AAD_PREFIX_CHUNK}:${shareId}:`);
  const aad = new Uint8Array(new ArrayBuffer(prefixBytes.length + 2 + 4 + 1));
  aad.set(prefixBytes, 0);
  const view = new DataView(aad.buffer);
  view.setUint16(prefixBytes.length, fileIndex, false);
  view.setUint32(prefixBytes.length + 2, chunkIndex, false);
  aad[prefixBytes.length + 6] = isLast ? 1 : 0;
  return aad;
}

export function buildManifestAad(shareId: string): Uint8Array<ArrayBuffer> {
  if (!shareId || shareId.includes(':')) {
    throw new Error('Invalid shareId for manifest AAD');
  }
  const encoded = textEncoder.encode(`${AAD_PREFIX_MANIFEST}:${shareId}`);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

export function computeExpectedChunkCount(
  plaintextBytes: number,
  frameSize = CRYPTO_FRAME_PLAINTEXT_BYTES,
): number {
  if (!Number.isSafeInteger(plaintextBytes) || plaintextBytes < 0) {
    throw new Error('plaintextBytes must be a non-negative safe integer');
  }
  if (!Number.isSafeInteger(frameSize) || frameSize <= 0) {
    throw new Error('frameSize must be a positive safe integer');
  }
  // Empty files still produce 1 final authenticated chunk (0 plaintext + 16 B tag)
  return plaintextBytes === 0 ? 1 : Math.ceil(plaintextBytes / frameSize);
}

export function computeExpectedCiphertextSize(
  plaintextBytes: number,
  frameSize = CRYPTO_FRAME_PLAINTEXT_BYTES,
): number {
  const chunkCount = computeExpectedChunkCount(plaintextBytes, frameSize);
  const total = plaintextBytes + chunkCount * AES_GCM_TAG_BYTES;
  if (!Number.isSafeInteger(total)) {
    throw new Error('Ciphertext size exceeds safe integer range');
  }
  return total;
}
