/**
 * Strict Zero-Knowledge E2EE helper for One-Time File Requests.
 *
 * Flow:
 *  1. Requester calls createPassphraseWrappedKeypair(passphrase):
 *     - Generates ECDH P-256 keypair.
 *     - Wraps PKCS#8 private key with PBKDF2-SHA256 (600,000 iters) + AES-256-GCM.
 *     - Server stores ONLY publicKeyJwk + opaque wrappedPrivateKeyB64.
 *  2. 3rd-Party Uploader calls wrapFileKeyForRequester(publicKeyJwk, urlKey, requestId):
 *     - Generates ephemeral ECDH P-256 keypair.
 *     - Derives 256-bit shared secret -> HKDF-SHA256 -> AES-256-GCM wrapping key.
 *     - Wraps the random 32-byte AES STREAM root key (urlKey).
 *     - Encrypts files with existing AES-256-GCM STREAM engine & encrypts metadata manifest.
 *  3. Requester calls unlockRequestSubmission(passphrase, requestId, e2ee):
 *     - Unwraps PKCS#8 private key via PBKDF2-600k.
 *     - Derives shared ECDH secret with ephemeralPublicKeyJwk -> unwraps urlKey.
 *     - Derives share keys & decrypts the EncryptedRequestManifest.
 */

import {
  AES_GCM_IV_BYTES,
  AES_GCM_TAG_BYTES,
  CRYPTO_FRAME_PLAINTEXT_BYTES,
  PBKDF2_ITERATIONS,
  SHARE_SALT_BYTES,
  STREAM_NONCE_PREFIX_BYTES,
} from '../../shared/constants';
import { fromBase64Url, toBase64Url } from '../../shared/crypto-format';
import {
  FileRequestSubmissionMetadataSchema,
  type EncryptedManifestFile,
  type EncryptedRequestManifest,
} from '../../shared/types';
import { deriveShareKeys, type DerivedShareKeys } from './engine';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const AAD_PRIVKEY_WRAP = encoder.encode('3FSHARE-V1-REQ-PRIVKEY');
const HKDF_INFO_REQ_KEYWRAP = encoder.encode('3f-share-v1-req-keywrap');

function getSubtle(): SubtleCrypto {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto API is unavailable. HTTPS is required.');
  }
  return globalThis.crypto.subtle;
}

function randomBytes(len: number): Uint8Array<ArrayBuffer> {
  const buf = new Uint8Array(new ArrayBuffer(len));
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

async function derivePassphraseWrapKey(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
  const subtle = getSubtle();
  const baseKey = await subtle.importKey(
    'raw',
    encoder.encode(passphrase.normalize('NFC')),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function deriveEcdhKeyWrapAesKey(
  privateKey: CryptoKey,
  peerPublicKey: CryptoKey,
  requestId: string,
): Promise<CryptoKey> {
  const subtle = getSubtle();
  const sharedBits = await subtle.deriveBits(
    { name: 'ECDH', public: peerPublicKey },
    privateKey,
    256,
  );
  const hkdfBase = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: encoder.encode(requestId),
      info: HKDF_INFO_REQ_KEYWRAP,
    },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export interface PassphraseWrappedKeypair {
  publicKeyJwk: string;
  wrappedPrivateKeyB64: string;
  privateKeyIvB64: string;
  passphraseSaltB64: string;
}

export async function createPassphraseWrappedKeypair(
  passphrase: string,
): Promise<PassphraseWrappedKeypair> {
  const subtle = getSubtle();
  const keyPair = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );

  const pubJwk = await subtle.exportKey('jwk', keyPair.publicKey);
  const minimalPubJwk = JSON.stringify({
    kty: pubJwk.kty,
    crv: pubJwk.crv,
    x: pubJwk.x,
    y: pubJwk.y,
  });

  const pkcs8Priv = await subtle.exportKey('pkcs8', keyPair.privateKey);
  const passphraseSalt = randomBytes(SHARE_SALT_BYTES);
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const wrapKey = await derivePassphraseWrapKey(passphrase, passphraseSalt);
  const wrappedPriv = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: AAD_PRIVKEY_WRAP },
    wrapKey,
    pkcs8Priv,
  );

  return {
    publicKeyJwk: minimalPubJwk,
    wrappedPrivateKeyB64: toBase64Url(new Uint8Array(wrappedPriv)),
    privateKeyIvB64: toBase64Url(iv),
    passphraseSaltB64: toBase64Url(passphraseSalt),
  };
}

export async function wrapFileKeyForRequester(params: {
  requesterPublicKeyJwk: string;
  urlKey: Uint8Array<ArrayBuffer>;
  requestId: string;
}): Promise<{
  ephemeralPublicKeyJwk: string;
  wrappedFileKeyB64: string;
  wrappedFileKeyIvB64: string;
}> {
  const subtle = getSubtle();
  const parsedJwk = JSON.parse(params.requesterPublicKeyJwk) as JsonWebKey;
  const requesterPub = await subtle.importKey(
    'jwk',
    { kty: parsedJwk.kty, crv: parsedJwk.crv, x: parsedJwk.x, y: parsedJwk.y },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );

  const ephPair = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const ephJwk = await subtle.exportKey('jwk', ephPair.publicKey);
  const ephemeralPublicKeyJwk = JSON.stringify({
    kty: ephJwk.kty,
    crv: ephJwk.crv,
    x: ephJwk.x,
    y: ephJwk.y,
  });

  const wrapAesKey = await deriveEcdhKeyWrapAesKey(
    ephPair.privateKey,
    requesterPub,
    params.requestId,
  );
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const aad = encoder.encode(`3FSHARE-V1-REQ-KEY:${params.requestId}`);
  const wrapped = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    wrapAesKey,
    params.urlKey,
  );

  return {
    ephemeralPublicKeyJwk,
    wrappedFileKeyB64: toBase64Url(new Uint8Array(wrapped)),
    wrappedFileKeyIvB64: toBase64Url(iv),
  };
}

export async function encryptRequestManifest(
  metaKey: CryptoKey,
  requestId: string,
  manifest: EncryptedRequestManifest,
): Promise<{ manifestIvB64: string; manifestCiphertextB64: string }> {
  const subtle = getSubtle();
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const aad = encoder.encode(`3FSHARE-V1-REQ-MANIFEST:${requestId}`);
  const plaintext = encoder.encode(JSON.stringify(manifest));
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    metaKey,
    plaintext,
  );
  return {
    manifestIvB64: toBase64Url(iv),
    manifestCiphertextB64: toBase64Url(new Uint8Array(ct)),
  };
}

export function validateRequestManifestShape(parsed: unknown): EncryptedRequestManifest {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Invalid encrypted request manifest');
  }
  const m = parsed as Record<string, unknown>;
  if (
    m.version !== 1 ||
    typeof m.submitterName !== 'string' ||
    m.submitterName.trim().length === 0 ||
    m.submitterName.length > 120 ||
    typeof m.fileDescription !== 'string' ||
    m.fileDescription.trim().length === 0 ||
    m.fileDescription.length > 1000 ||
    typeof m.createdAt !== 'string' ||
    m.createdAt.length === 0 ||
    m.createdAt.length > 64 ||
    !Number.isSafeInteger(m.frameSize) ||
    (m.frameSize as number) <= 0 ||
    (m.frameSize as number) > CRYPTO_FRAME_PLAINTEXT_BYTES ||
    !Array.isArray(m.files) ||
    m.files.length === 0
  ) {
    throw new Error('Invalid encrypted request manifest fields');
  }

  let validatedMetadata: EncryptedRequestManifest['metadata'] = undefined;
  if (m.metadata !== undefined && m.metadata !== null) {
    const metaParsed = FileRequestSubmissionMetadataSchema.safeParse(m.metadata);
    if (!metaParsed.success) {
      throw new Error('Invalid encrypted request metadata');
    }
    validatedMetadata = metaParsed.data;
  }

  const frameSize = m.frameSize as number;
  const seenIds = new Set<string>();
  const seenIndices = new Set<number>();
  const validatedFiles: EncryptedManifestFile[] = [];

  for (const rawFile of m.files) {
    if (!rawFile || typeof rawFile !== 'object' || Array.isArray(rawFile)) {
      throw new Error('Invalid manifest file entry');
    }
    const f = rawFile as Record<string, unknown>;
    if (
      !Number.isInteger(f.index) ||
      (f.index as number) < 0 ||
      (f.index as number) > 0xffff ||
      seenIndices.has(f.index as number) ||
      typeof f.id !== 'string' ||
      f.id.length === 0 ||
      seenIds.has(f.id) ||
      typeof f.name !== 'string' ||
      f.name.length === 0 ||
      typeof f.mimeType !== 'string' ||
      !Number.isSafeInteger(f.plaintextSize) ||
      (f.plaintextSize as number) < 0 ||
      !Number.isSafeInteger(f.ciphertextSize) ||
      (f.ciphertextSize as number) < AES_GCM_TAG_BYTES ||
      !Number.isInteger(f.chunkCount) ||
      (f.chunkCount as number) < 1 ||
      typeof f.noncePrefixB64 !== 'string' ||
      fromBase64Url(f.noncePrefixB64).byteLength !== STREAM_NONCE_PREFIX_BYTES
    ) {
      throw new Error('Invalid manifest file entry');
    }

    const plaintextSize = f.plaintextSize as number;
    const ciphertextSize = f.ciphertextSize as number;
    const chunkCount = f.chunkCount as number;
    const expectedChunks = plaintextSize === 0 ? 1 : Math.ceil(plaintextSize / frameSize);
    if (chunkCount !== expectedChunks) {
      throw new Error('Manifest file chunkCount does not match plaintextSize');
    }
    if (ciphertextSize !== plaintextSize + chunkCount * AES_GCM_TAG_BYTES) {
      throw new Error('Manifest file ciphertextSize does not match plaintextSize');
    }

    seenIds.add(f.id);
    seenIndices.add(f.index as number);
    validatedFiles.push({
      index: f.index as number,
      id: f.id,
      name: f.name,
      mimeType: f.mimeType,
      plaintextSize,
      ciphertextSize,
      chunkCount,
      noncePrefixB64: f.noncePrefixB64,
    });
  }

  return {
    version: 1,
    submitterName: m.submitterName,
    fileDescription: m.fileDescription,
    ...(validatedMetadata ? { metadata: validatedMetadata } : {}),
    createdAt: m.createdAt,
    frameSize,
    files: validatedFiles,
  };
}

export async function decryptRequestManifest(
  metaKey: CryptoKey,
  requestId: string,
  manifestIvB64: string,
  manifestCiphertextB64: string,
): Promise<EncryptedRequestManifest> {
  const subtle = getSubtle();
  const iv = fromBase64Url(manifestIvB64);
  if (iv.byteLength !== AES_GCM_IV_BYTES) {
    throw new Error('Invalid manifest IV length');
  }
  const ct = fromBase64Url(manifestCiphertextB64);
  const aad = encoder.encode(`3FSHARE-V1-REQ-MANIFEST:${requestId}`);
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    metaKey,
    ct,
  );
  return validateRequestManifestShape(JSON.parse(decoder.decode(pt)));
}

export async function unlockRequestSubmission(params: {
  passphrase: string;
  requestId: string;
  wrappedPrivateKeyB64: string;
  privateKeyIvB64: string;
  passphraseSaltB64: string;
  ephemeralPublicKeyJwk: string;
  wrappedFileKeyB64: string;
  wrappedFileKeyIvB64: string;
  shareSaltB64: string;
  manifestIvB64: string;
  manifestCiphertextB64: string;
}): Promise<{ keys: DerivedShareKeys; manifest: EncryptedRequestManifest }> {
  const subtle = getSubtle();

  // 1. Unwrap requester's ECDH private key with passphrase
  const salt = fromBase64Url(params.passphraseSaltB64);
  const privIv = fromBase64Url(params.privateKeyIvB64);
  if (salt.byteLength !== SHARE_SALT_BYTES || privIv.byteLength !== AES_GCM_IV_BYTES) {
    throw new Error('Invalid key wrapping parameters');
  }
  const wrappedPriv = fromBase64Url(params.wrappedPrivateKeyB64);
  const wrapKey = await derivePassphraseWrapKey(params.passphrase, salt);

  let pkcs8Priv: ArrayBuffer;
  try {
    pkcs8Priv = await subtle.decrypt(
      { name: 'AES-GCM', iv: privIv, additionalData: AAD_PRIVKEY_WRAP },
      wrapKey,
      wrappedPriv,
    );
  } catch {
    throw new Error('Incorrect passphrase. Please verify and try again.');
  }

  const requesterPriv = await subtle.importKey(
    'pkcs8',
    pkcs8Priv,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );

  // 2. Derive ECDH shared secret with ephemeral public key and unwrap urlKey
  const ephJwk = JSON.parse(params.ephemeralPublicKeyJwk) as JsonWebKey;
  const ephPub = await subtle.importKey(
    'jwk',
    { kty: ephJwk.kty, crv: ephJwk.crv, x: ephJwk.x, y: ephJwk.y },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );

  const keyWrapAes = await deriveEcdhKeyWrapAesKey(requesterPriv, ephPub, params.requestId);
  const keyIv = fromBase64Url(params.wrappedFileKeyIvB64);
  if (keyIv.byteLength !== AES_GCM_IV_BYTES) {
    throw new Error('Invalid wrapped file key IV length');
  }
  const wrappedKey = fromBase64Url(params.wrappedFileKeyB64);
  const keyAad = encoder.encode(`3FSHARE-V1-REQ-KEY:${params.requestId}`);
  const rawUrlKey = await subtle.decrypt(
    { name: 'AES-GCM', iv: keyIv, additionalData: keyAad },
    keyWrapAes,
    wrappedKey,
  );

  const urlKey = new Uint8Array(rawUrlKey);
  const shareSalt = fromBase64Url(params.shareSaltB64);
  const keys = await deriveShareKeys({ urlKey, shareSalt });
  const manifest = await decryptRequestManifest(
    keys.metaKey,
    params.requestId,
    params.manifestIvB64,
    params.manifestCiphertextB64,
  );

  return { keys, manifest };
}
