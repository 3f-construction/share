/**
 * Dedicated Web Worker for non-blocking client-side AES-256-GCM STREAM encryption.
 * Encrypts one multipart part (up to 4 x 4 MiB frames = 16 MiB) per message and transfers
 * the ciphertext ArrayBuffer back zero-copy.
 */

import { CRYPTO_FRAME_PLAINTEXT_BYTES } from '../../shared/constants';
import { deriveShareKeys, encryptChunk, type DerivedShareKeys } from './engine';

export type CryptoWorkerRequest =
  | {
      id: number;
      type: 'init';
      urlKey: Uint8Array;
      shareSalt: Uint8Array;
      password?: string;
    }
  | {
      id: number;
      type: 'encryptPart';
      shareId: string;
      fileIndex: number;
      startChunkIndex: number;
      totalChunks: number;
      noncePrefix: Uint8Array;
      plaintextPart: ArrayBuffer;
      frameSize?: number;
    };

export type CryptoWorkerResponse =
  | {
      id: number;
      ok: true;
      type: 'init';
      authKeyB64: string;
    }
  | {
      id: number;
      ok: true;
      type: 'encryptPart';
      ciphertextPart: ArrayBuffer;
      chunksEncrypted: number;
    }
  | {
      id: number;
      ok: false;
      error: string;
    };

interface WorkerLikeScope {
  onmessage: ((event: MessageEvent<CryptoWorkerRequest>) => void) | null;
  postMessage(message: CryptoWorkerResponse, transfer?: Transferable[]): void;
}

const workerScope = self as unknown as WorkerLikeScope;

let derivedKeys: DerivedShareKeys | null = null;
const fileKeyCache = new Map<number, CryptoKey>();

workerScope.onmessage = async (event: MessageEvent<CryptoWorkerRequest>) => {
  const msg = event.data;
  try {
    if (msg.type === 'init') {
      fileKeyCache.clear();
      derivedKeys = await deriveShareKeys({
        urlKey: msg.urlKey,
        shareSalt: msg.shareSalt,
        password: msg.password,
      });
      const res: CryptoWorkerResponse = {
        id: msg.id,
        ok: true,
        type: 'init',
        authKeyB64: derivedKeys.authKeyB64,
      };
      workerScope.postMessage(res);
      return;
    }

    if (msg.type === 'encryptPart') {
      if (!derivedKeys) {
        throw new Error('Crypto worker not initialized');
      }
      let fileKey = fileKeyCache.get(msg.fileIndex);
      if (!fileKey) {
        fileKey = await derivedKeys.deriveFileKey(msg.fileIndex);
        fileKeyCache.set(msg.fileIndex, fileKey);
      }

      const frameSize = msg.frameSize ?? CRYPTO_FRAME_PLAINTEXT_BYTES;
      const input = new Uint8Array(msg.plaintextPart);
      const encryptedFrames: Uint8Array[] = [];
      let totalCipherLen = 0;

      if (input.byteLength === 0) {
        // Empty file produces 1 final authenticated 16-byte frame
        const ct = await encryptChunk({
          fileKey,
          shareId: msg.shareId,
          fileIndex: msg.fileIndex,
          chunkIndex: msg.startChunkIndex,
          isLast: msg.startChunkIndex === msg.totalChunks - 1,
          noncePrefix: msg.noncePrefix,
          plaintext: input,
        });
        encryptedFrames.push(ct);
        totalCipherLen += ct.byteLength;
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
          encryptedFrames.push(ct);
          totalCipherLen += ct.byteLength;
          offset = end;
          idx++;
        }
      }

      const combined = new Uint8Array(new ArrayBuffer(totalCipherLen));
      let writePos = 0;
      for (const frame of encryptedFrames) {
        combined.set(frame, writePos);
        writePos += frame.byteLength;
      }

      const res: CryptoWorkerResponse = {
        id: msg.id,
        ok: true,
        type: 'encryptPart',
        ciphertextPart: combined.buffer,
        chunksEncrypted: encryptedFrames.length,
      };
      workerScope.postMessage(res, [combined.buffer]);
    }
  } catch (err) {
    const res: CryptoWorkerResponse = {
      id: msg.id,
      ok: false,
      error: err instanceof Error ? err.message : 'Crypto worker error',
    };
    workerScope.postMessage(res);
  }
};
