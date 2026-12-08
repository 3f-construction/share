import {
  AAD_PREFIX_CHUNK,
  AAD_PREFIX_MANIFEST,
  AES_GCM_IV_BYTES,
  AES_GCM_TAG_BYTES,
  CRYPTO_FRAME_PLAINTEXT_BYTES,
  STREAM_NONCE_PREFIX_BYTES,
} from './constants';

const textEncoder = new TextEncoder();

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function fromBase64Url(input: string): Uint8Array {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  const binary = atob(normalized + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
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

export function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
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
): Uint8Array {
  if (noncePrefix.byteLength !== STREAM_NONCE_PREFIX_BYTES) {
    throw new Error(`Expected ${STREAM_NONCE_PREFIX_BYTES}-byte nonce prefix`);
  }
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 0xffffffff) {
    throw new Error('chunkIndex out of uint32 bounds');
  }
  const nonce = new Uint8Array(AES_GCM_IV_BYTES);
  nonce.set(noncePrefix, 0);
  const view = new DataView(nonce.buffer);
  view.setUint32(7, chunkIndex, false);
  nonce[11] = isLast ? 1 : 0;
  return nonce;
}

/**
 * Constructs Associated Data binding protocol version, shareId, fileIndex, chunkIndex, and isLast.
 */
export function buildChunkAad(
  shareId: string,
  fileIndex: number,
  chunkIndex: number,
  isLast: boolean,
): Uint8Array {
  const prefixBytes = textEncoder.encode(`${AAD_PREFIX_CHUNK}:${shareId}:`);
  const aad = new Uint8Array(prefixBytes.length + 2 + 4 + 1);
  aad.set(prefixBytes, 0);
  const view = new DataView(aad.buffer);
  view.setUint16(prefixBytes.length, fileIndex, false);
  view.setUint32(prefixBytes.length + 2, chunkIndex, false);
  aad[prefixBytes.length + 6] = isLast ? 1 : 0;
  return aad;
}

export function buildManifestAad(shareId: string): Uint8Array {
  return textEncoder.encode(`${AAD_PREFIX_MANIFEST}:${shareId}`);
}

export function computeExpectedChunkCount(
  plaintextBytes: number,
  frameSize = CRYPTO_FRAME_PLAINTEXT_BYTES,
): number {
  if (plaintextBytes < 0) {
    throw new Error('plaintextBytes must be non-negative');
  }
  // Empty files still produce 1 final authenticated chunk (0 plaintext + 16 B tag)
  return plaintextBytes === 0 ? 1 : Math.ceil(plaintextBytes / frameSize);
}

export function computeExpectedCiphertextSize(
  plaintextBytes: number,
  frameSize = CRYPTO_FRAME_PLAINTEXT_BYTES,
): number {
  const chunkCount = computeExpectedChunkCount(plaintextBytes, frameSize);
  return plaintextBytes + chunkCount * AES_GCM_TAG_BYTES;
}
