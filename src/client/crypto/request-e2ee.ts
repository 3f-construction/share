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
  PBKDF2_ITERATIONS,
  SHARE_SALT_BYTES,
} from '../../shared/constants';
import { fromBase64Url, toBase64Url } from '../../shared/crypto-format';
import type { EncryptedRequestManifest } from '../../shared/types';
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

export async function decryptRequestManifest(
  metaKey: CryptoKey,
  requestId: string,
  manifestIvB64: string,
  manifestCiphertextB64: string,
): Promise<EncryptedRequestManifest> {
  const subtle = getSubtle();
  const iv = fromBase64Url(manifestIvB64);
  const ct = fromBase64Url(manifestCiphertextB64);
  const aad = encoder.encode(`3FSHARE-V1-REQ-MANIFEST:${requestId}`);
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    metaKey,
    ct,
  );
  return JSON.parse(decoder.decode(pt)) as EncryptedRequestManifest;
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
