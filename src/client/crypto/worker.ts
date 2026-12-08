/**
 * Dedicated Web Worker for non-blocking client-side AES-256-GCM STREAM encryption.
 * Uses a monotonic generationId to prevent cross-share key mix-ups across init() calls
 * and enforces strict STREAM frame alignment rules.
 */

import { AES_GCM_TAG_BYTES, CRYPTO_FRAME_PLAINTEXT_BYTES } from '../../shared/constants';
import type { EncryptedManifest } from '../../shared/types';
import { deriveShareKeys, encryptChunk, encryptManifest, type DerivedShareKeys } from './engine';

export type CryptoWorkerRequest =
  | {
      id: number;
      type: 'init';
      generationId: number;
      urlKey: Uint8Array;
      shareSalt: Uint8Array;
      password?: string;
    }
  | {
      id: number;
      type: 'encryptPart';
      generationId: number;
      shareId: string;
      fileIndex: number;
      startChunkIndex: number;
      totalChunks: number;
      noncePrefix: Uint8Array;
      plaintextPart: ArrayBuffer;
      frameSize?: number;
    }
  | {
      id: number;
      type: 'encryptManifest';
      generationId: number;
      shareId: string;
      manifest: EncryptedManifest;
    };

export type CryptoWorkerResponse =
  | {
      id: number;
      ok: true;
      type: 'init';
      generationId: number;
      authKeyB64: string;
    }
  | {
      id: number;
      ok: true;
      type: 'encryptPart';
      generationId: number;
      ciphertextPart: ArrayBuffer;
      chunksEncrypted: number;
    }
  | {
      id: number;
      ok: true;
      type: 'encryptManifest';
      generationId: number;
      manifestIvB64: string;
      manifestCiphertextB64: string;
    }
  | {
      id: number;
      ok: false;
      error: string;
    };

export interface WorkerLikeScope {
  onmessage: ((event: MessageEvent<CryptoWorkerRequest>) => void) | null;
  postMessage(message: CryptoWorkerResponse, transfer?: Transferable[]): void;
}

export function createCryptoWorkerHandler() {
  let currentGeneration = -1;
  let derivedKeys: DerivedShareKeys | null = null;
  const fileKeyCache = new Map<string, CryptoKey>();

  return async function handleMessage(
    msg: CryptoWorkerRequest,
  ): Promise<{ response: CryptoWorkerResponse; transfer?: Transferable[] }> {
    try {
      if (msg.type === 'init') {
        if (!Number.isInteger(msg.generationId) || msg.generationId <= currentGeneration) {
          throw new Error('Stale or invalid crypto worker generationId');
        }
        const gen = msg.generationId;
        const keys = await deriveShareKeys({
          urlKey: msg.urlKey,
          shareSalt: msg.shareSalt,
          password: msg.password,
        });
        // Guard against a newer init completing while PBKDF2 was running
        if (gen <= currentGeneration) {
          throw new Error('Superseded crypto worker init');
        }
        currentGeneration = gen;
        derivedKeys = keys;
        fileKeyCache.clear();
        return {
          response: {
            id: msg.id,
            ok: true,
            type: 'init',
            generationId: gen,
            authKeyB64: keys.authKeyB64,
          },
        };
      }

      if (msg.type === 'encryptPart') {
        if (!derivedKeys || msg.generationId !== currentGeneration) {
          throw new Error('Crypto worker generation mismatch or uninitialized');
        }
        const frameSize = msg.frameSize ?? CRYPTO_FRAME_PLAINTEXT_BYTES;
        if (
          !Number.isSafeInteger(frameSize) ||
          frameSize <= 0 ||
          frameSize > CRYPTO_FRAME_PLAINTEXT_BYTES
        ) {
          throw new Error('Invalid frameSize');
        }
        if (
          !Number.isInteger(msg.totalChunks) ||
          msg.totalChunks < 1 ||
          !Number.isInteger(msg.startChunkIndex) ||
          msg.startChunkIndex < 0 ||
          msg.startChunkIndex >= msg.totalChunks
        ) {
          throw new Error('Invalid chunk index bounds');
        }

        const input = new Uint8Array(msg.plaintextPart);
        const expectedFrames =
          input.byteLength === 0 ? 1 : Math.ceil(input.byteLength / frameSize);

        // Enforce strict STREAM framing invariants
        if (input.byteLength === 0 && !(msg.startChunkIndex === 0 && msg.totalChunks === 1)) {
          throw new Error('Empty plaintext part is only valid for a 0-byte single-chunk file');
        }
        if (msg.startChunkIndex + expectedFrames > msg.totalChunks) {
          throw new Error('Plaintext part exceeds declared totalChunks');
        }
        const endsAtFinalChunk = msg.startChunkIndex + expectedFrames === msg.totalChunks;
        if (!endsAtFinalChunk && input.byteLength % frameSize !== 0) {
          throw new Error('Non-final plaintext part must be an exact multiple of frameSize');
        }

        const cacheKey = `${msg.generationId}:${msg.fileIndex}`;
        let fileKey = fileKeyCache.get(cacheKey);
        if (!fileKey) {
          fileKey = await derivedKeys.deriveFileKey(msg.fileIndex);
          if (msg.generationId === currentGeneration) {
            fileKeyCache.set(cacheKey, fileKey);
          }
        }

        const totalCipherLen = input.byteLength + expectedFrames * AES_GCM_TAG_BYTES;
        const combined = new Uint8Array(new ArrayBuffer(totalCipherLen));
        let writePos = 0;

        if (input.byteLength === 0) {
          const ct = await encryptChunk({
            fileKey,
            shareId: msg.shareId,
            fileIndex: msg.fileIndex,
            chunkIndex: 0,
            isLast: true,
            noncePrefix: msg.noncePrefix,
            plaintext: input,
          });
          combined.set(ct, 0);
        } else {
          let offset = 0;
          let idx = msg.startChunkIndex;
          while (offset < input.byteLength) {
            const end = Math.min(offset + frameSize, input.byteLength);
            const slice = input.subarray(offset, end);
            const ct = await encryptChunk({
              fileKey,
              shareId: msg.shareId,
              fileIndex: msg.fileIndex,
              chunkIndex: idx,
              isLast: idx === msg.totalChunks - 1,
              noncePrefix: msg.noncePrefix,
              plaintext: slice,
            });
            combined.set(ct, writePos);
            writePos += ct.byteLength;
            offset = end;
            idx++;
          }
        }

        return {
          response: {
            id: msg.id,
            ok: true,
            type: 'encryptPart',
            generationId: msg.generationId,
            ciphertextPart: combined.buffer,
            chunksEncrypted: expectedFrames,
          },
          transfer: [combined.buffer],
        };
      }

      if (msg.type === 'encryptManifest') {
        if (!derivedKeys || msg.generationId !== currentGeneration) {
          throw new Error('Crypto worker generation mismatch or uninitialized');
        }
        const { manifestIvB64, manifestCiphertextB64 } = await encryptManifest(
          derivedKeys.metaKey,
          msg.shareId,
          msg.manifest,
        );
        return {
          response: {
            id: msg.id,
            ok: true,
            type: 'encryptManifest',
            generationId: msg.generationId,
            manifestIvB64,
            manifestCiphertextB64,
          },
        };
      }

      throw new Error('Unknown crypto worker message type');
    } catch (err) {
      return {
        response: {
          id: msg.id,
          ok: false,
          error: err instanceof Error ? err.message : 'Crypto worker error',
        },
      };
    }
  };
}

if (
  typeof self !== 'undefined' &&
  typeof window === 'undefined' &&
  typeof (self as unknown as WorkerLikeScope).postMessage === 'function'
) {
  const workerScope = self as unknown as WorkerLikeScope;
  const handler = createCryptoWorkerHandler();
  workerScope.onmessage = async (event: MessageEvent<CryptoWorkerRequest>) => {
    const { response, transfer } = await handler(event.data);
    if (transfer) {
      workerScope.postMessage(response, transfer);
    } else {
      workerScope.postMessage(response);
    }
  };
}
