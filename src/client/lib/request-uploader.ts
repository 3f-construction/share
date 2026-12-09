import {
  CRYPTO_FRAME_PLAINTEXT_BYTES,
  FRAMES_PER_MULTIPART_PART,
} from '../../shared/constants';
import {
  computeExpectedChunkCount,
  computeExpectedCiphertextSize,
  toBase64Url,
} from '../../shared/crypto-format';
import type {
  EncryptedManifestFile,
  EncryptedRequestManifest,
  FileRequestEncryptionMode,
  FileRequestSubmissionMetadata,
} from '../../shared/types';
import {
  deriveShareKeys,
  generateNoncePrefix,
  generateShareKey,
  generateShareSalt,
} from '../crypto/engine';
import { encryptRequestManifest, wrapFileKeyForRequester } from '../crypto/request-e2ee';
import type { CryptoWorkerRequest, CryptoWorkerResponse } from '../crypto/worker';
import { ApiError } from './api';

const PART_BYTES = CRYPTO_FRAME_PLAINTEXT_BYTES * FRAMES_PER_MULTIPART_PART; // 16 MiB
const MAX_PART_RETRIES = 3;
const MAX_FINALIZE_RETRIES = 3;
const MAX_CONCURRENT_UPLOADS = 3;

export interface RequestUploadProgress {
  phase: 'preparing' | 'uploading' | 'finalizing';
  uploadedBytes: number;
  totalBytes: number;
  speedBytesPerSec: number;
  activeFileName: string;
}

export interface UploadToFileRequestOptions {
  requestId: string;
  encryptionMode: FileRequestEncryptionMode;
  publicKeyJwk: string | null;
  files: File[];
  submitterName: string;
  fileDescription: string;
  metadata?: FileRequestSubmissionMetadata;
  turnstileToken?: string;
  onProgress?: (progress: RequestUploadProgress) => void;
  signal?: AbortSignal;
}

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
type WorkerRequestWithoutId = DistributiveOmit<CryptoWorkerRequest, 'id'>;

class RequestCryptoWorker {
  private worker: Worker;
  private nextId = 1;
  private pending = new Map<
    number,
    { resolve: (res: CryptoWorkerResponse) => void; reject: (err: Error) => void }
  >();

  constructor() {
    this.worker = new Worker(new URL('../crypto/worker.ts', import.meta.url), {
      type: 'module',
    });
    this.worker.onmessage = (event: MessageEvent<CryptoWorkerResponse>) => {
      const msg = event.data;
      const entry = this.pending.get(msg.id);
      if (!entry) return;
      this.pending.delete(msg.id);
      if (msg.ok) {
        entry.resolve(msg);
      } else {
        entry.reject(new Error(msg.error));
      }
    };
    this.worker.onerror = (err) => {
      const error = new Error(err.message || 'Encryption worker failed');
      for (const entry of this.pending.values()) {
        entry.reject(error);
      }
      this.pending.clear();
    };
  }

  send(
    req: WorkerRequestWithoutId,
    transfer: Transferable[] = [],
  ): Promise<CryptoWorkerResponse> {
    const id = this.nextId++;
    const full = { ...req, id } as CryptoWorkerRequest;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.worker.postMessage(full, transfer);
    });
  }

  terminate(): void {
    for (const entry of this.pending.values()) {
      entry.reject(new Error('Upload cancelled'));
    }
    this.pending.clear();
    this.worker.terminate();
  }
}

async function uploadRequestPartWithRetry(params: {
  requestId: string;
  fileId: string;
  uploadId: string;
  uploadToken: string;
  partNumber: number;
  body: ArrayBuffer;
  signal: AbortSignal;
}): Promise<{ partNumber: number; etag: string }> {
  let lastErr: unknown;
  for (let attempt = 1; attempt <= MAX_PART_RETRIES; attempt++) {
    if (params.signal.aborted) {
      throw new Error('Upload cancelled');
    }
    try {
      const res = await fetch(
        `/api/public/requests/${encodeURIComponent(params.requestId)}/files/${encodeURIComponent(params.fileId)}/parts/${params.partNumber}`,
        {
          method: 'PUT',
          credentials: 'same-origin',
          headers: {
            'Content-Type': 'application/octet-stream',
            'X-Upload-Id': params.uploadId,
            'X-Request-Upload-Token': params.uploadToken,
          },
          body: new Uint8Array(params.body),
          signal: params.signal,
        },
      );
      if (!res.ok) {
        const data = (await res.json().catch(() => ({}))) as { error?: string };
        const err = new ApiError(res.status, data.error || `Part upload failed (${res.status})`);
        if (res.status >= 400 && res.status < 500) throw err;
        throw err;
      }
      return (await res.json()) as { partNumber: number; etag: string };
    } catch (err) {
      if (params.signal.aborted) throw new Error('Upload cancelled');
      if (err instanceof ApiError && err.status >= 400 && err.status < 500) throw err;
      lastErr = err;
      if (attempt < MAX_PART_RETRIES) {
        await new Promise((r) => setTimeout(r, 500 * 2 ** (attempt - 1)));
      }
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error('Failed to upload part');
}

export async function uploadFilesToRequest(
  options: UploadToFileRequestOptions,
): Promise<{ fileCount: number; totalBytes: number }> {
  if (options.files.length === 0) {
    throw new Error('Please select at least one file');
  }
  const isE2ee = options.encryptionMode === 'e2ee_passphrase';
  if (isE2ee && !options.publicKeyJwk) {
    throw new Error('Missing encryption public key for this request');
  }

  const sources = options.files.map((file, idx) => {
    const chunkCount = isE2ee ? computeExpectedChunkCount(file.size) : 0;
    const expectedSize = isE2ee ? computeExpectedCiphertextSize(file.size) : file.size;
    return {
      index: idx,
      file,
      name: file.name,
      mimeType: file.type || 'application/octet-stream',
      plaintextSize: file.size,
      expectedSize,
      chunkCount,
      noncePrefix: isE2ee ? generateNoncePrefix() : null,
    };
  });

  const totalUploadBytes = sources.reduce((sum, s) => sum + s.expectedSize, 0);
  options.onProgress?.({
    phase: 'preparing',
    uploadedBytes: 0,
    totalBytes: totalUploadBytes,
    speedBytesPerSec: 0,
    activeFileName: sources[0]!.name,
  });

  const internalAbort = new AbortController();
  const onExternalAbort = () => internalAbort.abort();
  if (options.signal) {
    if (options.signal.aborted) throw new Error('Upload cancelled');
    options.signal.addEventListener('abort', onExternalAbort, { once: true });
  }

  let workerClient: RequestCryptoWorker | null = null;
  let uploadToken: string | null = null;

  try {
    let urlKey: Uint8Array<ArrayBuffer> | null = null;
    let shareSalt: Uint8Array<ArrayBuffer> | null = null;

    if (isE2ee) {
      urlKey = generateShareKey();
      shareSalt = generateShareSalt();
      workerClient = new RequestCryptoWorker();
      const initRes = await workerClient.send({
        type: 'init',
        generationId: 1,
        urlKey,
        shareSalt,
      });
      if (!initRes.ok || initRes.type !== 'init') {
        throw new Error('Failed to initialize encryption worker');
      }
    }

    // 1. Atomically claim one-time request link and create R2 multipart uploads
    const startRes = await fetch(
      `/api/public/requests/${encodeURIComponent(options.requestId)}/start`,
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          turnstileToken: options.turnstileToken,
          files: sources.map((s) => ({
            fileIndex: s.index,
            fileName: isE2ee ? undefined : s.name,
            mimeType: isE2ee ? undefined : s.mimeType,
            expectedSize: s.expectedSize,
            chunkCount: s.chunkCount,
          })),
        }),
        signal: internalAbort.signal,
      },
    );
    const startData = (await startRes.json().catch(() => ({}))) as {
      error?: string;
      uploadToken?: string;
      files?: Array<{ fileId: string; fileIndex: number; uploadId: string }>;
    };
    if (!startRes.ok || !startData.uploadToken || !startData.files) {
      throw new ApiError(startRes.status, startData.error || 'Failed to start file upload');
    }
    uploadToken = startData.uploadToken;
    const fileMap = new Map(startData.files.map((f) => [f.fileIndex, f]));

    // 2. Upload 16 MiB parts in parallel (encrypting in Web Worker if strict E2EE)
    const startTimeMs = performance.now();
    let uploadedBytes = 0;

    const finalizeFiles: Array<{
      fileId: string;
      uploadId: string;
      actualSize: number;
      parts: Array<{ partNumber: number; etag: string }>;
    }> = [];
    const manifestFiles: EncryptedManifestFile[] = [];

    for (const src of sources) {
      const remoteFile = fileMap.get(src.index);
      if (!remoteFile) {
        throw new Error(`Missing server file mapping for index ${src.index}`);
      }

      const uploadedParts: Array<{ partNumber: number; etag: string }> = [];
      const inFlight = new Set<Promise<void>>();
      const allPartPromises: Promise<void>[] = [];
      let firstPartError: Error | null = null;

      const schedulePartUpload = (partNumber: number, payloadBuf: ArrayBuffer) => {
        const partByteLen = payloadBuf.byteLength;
        const p = uploadRequestPartWithRetry({
          requestId: options.requestId,
          fileId: remoteFile.fileId,
          uploadId: remoteFile.uploadId,
          uploadToken: uploadToken!,
          partNumber,
          body: payloadBuf,
          signal: internalAbort.signal,
        })
          .then((uploaded) => {
            uploadedParts.push(uploaded);
            uploadedBytes += partByteLen;
            const elapsedSec = Math.max(0.05, (performance.now() - startTimeMs) / 1000);
            options.onProgress?.({
              phase: 'uploading',
              uploadedBytes,
              totalBytes: totalUploadBytes,
              speedBytesPerSec: uploadedBytes / elapsedSec,
              activeFileName: src.name,
            });
          })
          .catch((err) => {
            if (!firstPartError) {
              firstPartError = err instanceof Error ? err : new Error('Part upload failed');
              internalAbort.abort();
            }
          });
        inFlight.add(p);
        allPartPromises.push(p);
        void p.finally(() => inFlight.delete(p));
      };

      const checkPartFailure = () => {
        if (firstPartError) throw firstPartError;
        if (internalAbort.signal.aborted) throw new Error('Upload cancelled');
      };

      let partNumber = 1;
      let startChunkIndex = 0;

      if (src.plaintextSize === 0) {
        if (isE2ee && workerClient && src.noncePrefix) {
          const emptyBuf = new ArrayBuffer(0);
          const encRes = await workerClient.send(
            {
              type: 'encryptPart',
              generationId: 1,
              shareId: options.requestId,
              fileIndex: src.index,
              startChunkIndex: 0,
              totalChunks: 1,
              noncePrefix: src.noncePrefix,
              plaintextPart: emptyBuf,
            },
            [emptyBuf],
          );
          if (!encRes.ok || encRes.type !== 'encryptPart') {
            throw new Error('Failed to encrypt empty file');
          }
          schedulePartUpload(1, encRes.ciphertextPart);
        } else {
          schedulePartUpload(1, new ArrayBuffer(0));
        }
      } else {
        let offset = 0;
        while (offset < src.plaintextSize) {
          checkPartFailure();
          const end = Math.min(offset + PART_BYTES, src.plaintextSize);
          const sliceBuf = await src.file.slice(offset, end).arrayBuffer();

          let partPayload = sliceBuf;
          if (isE2ee && workerClient && src.noncePrefix) {
            const encRes = await workerClient.send(
              {
                type: 'encryptPart',
                generationId: 1,
                shareId: options.requestId,
                fileIndex: src.index,
                startChunkIndex,
                totalChunks: src.chunkCount,
                noncePrefix: src.noncePrefix,
                plaintextPart: sliceBuf,
              },
              [sliceBuf],
            );
            if (!encRes.ok || encRes.type !== 'encryptPart') {
              throw new Error('Failed to encrypt file part');
            }
            partPayload = encRes.ciphertextPart;
            startChunkIndex += encRes.chunksEncrypted;
          }

          if (inFlight.size >= MAX_CONCURRENT_UPLOADS) {
            await Promise.race(inFlight);
            checkPartFailure();
          }
          schedulePartUpload(partNumber, partPayload);
          partNumber++;
          offset = end;
        }
      }

      await Promise.all(allPartPromises);
      checkPartFailure();
      uploadedParts.sort((a, b) => a.partNumber - b.partNumber);

      finalizeFiles.push({
        fileId: remoteFile.fileId,
        uploadId: remoteFile.uploadId,
        actualSize: src.expectedSize,
        parts: uploadedParts,
      });

      if (isE2ee && src.noncePrefix) {
        manifestFiles.push({
          index: src.index,
          id: remoteFile.fileId,
          name: src.name,
          mimeType: src.mimeType,
          plaintextSize: src.plaintextSize,
          ciphertextSize: src.expectedSize,
          chunkCount: src.chunkCount,
          noncePrefixB64: toBase64Url(src.noncePrefix),
        });
      }
    }

    // 3. Finalize (with retries on 5xx / transient network errors)
    options.onProgress?.({
      phase: 'finalizing',
      uploadedBytes: totalUploadBytes,
      totalBytes: totalUploadBytes,
      speedBytesPerSec: 0,
      activeFileName: sources[0]!.name,
    });

    let finalizeBodyObj: Record<string, unknown>;
    if (isE2ee && urlKey && shareSalt && options.publicKeyJwk) {
      const wrapped = await wrapFileKeyForRequester({
        requesterPublicKeyJwk: options.publicKeyJwk,
        urlKey,
        requestId: options.requestId,
      });
      const derived = await deriveShareKeys({ urlKey, shareSalt });
      const manifest: EncryptedRequestManifest = {
        version: 1,
        submitterName: options.submitterName.trim(),
        fileDescription: options.fileDescription.trim(),
        metadata: options.metadata,
        createdAt: new Date().toISOString(),
        frameSize: CRYPTO_FRAME_PLAINTEXT_BYTES,
        files: manifestFiles,
      };
      const encManifest = await encryptRequestManifest(
        derived.metaKey,
        options.requestId,
        manifest,
      );
      finalizeBodyObj = {
        ephemeralPublicKeyJwk: wrapped.ephemeralPublicKeyJwk,
        wrappedFileKeyB64: wrapped.wrappedFileKeyB64,
        wrappedFileKeyIvB64: wrapped.wrappedFileKeyIvB64,
        shareSaltB64: toBase64Url(shareSalt),
        manifestIvB64: encManifest.manifestIvB64,
        manifestCiphertextB64: encManifest.manifestCiphertextB64,
        files: finalizeFiles,
      };
    } else {
      finalizeBodyObj = {
        submitterName: options.submitterName.trim(),
        fileDescription: options.fileDescription.trim(),
        metadata: options.metadata,
        files: finalizeFiles,
      };
    }

    const finalizePayload = JSON.stringify(finalizeBodyObj);
    let finalizeResult: { fileCount?: number; totalBytes?: number; error?: string } = {};
    let lastFinalizeErr: unknown;

    for (let attempt = 1; attempt <= MAX_FINALIZE_RETRIES; attempt++) {
      if (internalAbort.signal.aborted) {
        throw new Error('Upload cancelled');
      }
      try {
        const res = await fetch(
          `/api/public/requests/${encodeURIComponent(options.requestId)}/finalize`,
          {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
              'Content-Type': 'application/json',
              'X-Request-Upload-Token': uploadToken,
            },
            body: finalizePayload,
            signal: internalAbort.signal,
          },
        );
        finalizeResult = (await res.json().catch(() => ({}))) as typeof finalizeResult;
        if (res.ok) {
          lastFinalizeErr = null;
          break;
        }
        const err = new ApiError(res.status, finalizeResult.error || 'Failed to finalize upload');
        if (res.status >= 400 && res.status < 500) throw err;
        lastFinalizeErr = err;
      } catch (err) {
        if (internalAbort.signal.aborted) throw new Error('Upload cancelled');
        if (err instanceof ApiError && err.status >= 400 && err.status < 500) throw err;
        lastFinalizeErr = err;
      }
      if (attempt < MAX_FINALIZE_RETRIES) {
        await new Promise((r) => setTimeout(r, 600 * 3 ** (attempt - 1)));
      }
    }

    if (lastFinalizeErr) {
      throw lastFinalizeErr instanceof Error
        ? lastFinalizeErr
        : new Error('Failed to finalize upload');
    }

    return {
      fileCount: finalizeResult.fileCount ?? sources.length,
      totalBytes: finalizeResult.totalBytes ?? totalUploadBytes,
    };
  } catch (err) {
    internalAbort.abort();
    if (uploadToken) {
      void fetch(`/api/public/requests/${encodeURIComponent(options.requestId)}/abort`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-Request-Upload-Token': uploadToken },
      }).catch(() => undefined);
    }
    throw err;
  } finally {
    options.signal?.removeEventListener('abort', onExternalAbort);
    workerClient?.terminate();
  }
}
