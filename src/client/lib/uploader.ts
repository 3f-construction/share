import {
  CRYPTO_FRAME_PLAINTEXT_BYTES,
  FRAMES_PER_MULTIPART_PART,
} from '../../shared/constants';
import {
  computeExpectedChunkCount,
  computeExpectedCiphertextSize,
  toBase64Url,
} from '../../shared/crypto-format';
import type { AccessMode, EncryptedManifest, EncryptedManifestFile } from '../../shared/types';
import {
  generateNoncePrefix,
  generateShareKey,
  generateShareSalt,
} from '../crypto/engine';
import type { CryptoWorkerRequest, CryptoWorkerResponse } from '../crypto/worker';
import { createStoreZipStream } from '../crypto/zip-stream';
import { ApiError } from './api';

const PART_PLAINTEXT_BYTES = CRYPTO_FRAME_PLAINTEXT_BYTES * FRAMES_PER_MULTIPART_PART; // 16 MiB
const MAX_PART_RETRIES = 3;
const MAX_FINALIZE_RETRIES = 3;
const MAX_CONCURRENT_UPLOADS = 3;

export interface UploadProgress {
  phase: 'preparing' | 'encrypting_and_uploading' | 'finalizing';
  uploadedBytes: number;
  totalBytes: number;
  speedBytesPerSec: number;
  activeFileName: string;
}

export interface UploadShareOptions {
  files: File[];
  accessMode: AccessMode;
  password?: string;
  recipients?: string[];
  expiresInSeconds: number;
  maxDownloads: number | null;
  title?: string;
  note?: string;
  senderLabel?: string;
  notifyOnDownload: boolean;
  emailLinkDirectly?: boolean;
  directNotifyEmails?: string[];
  onProgress?: (progress: UploadProgress) => void;
  signal?: AbortSignal;
}

export interface UploadShareResult {
  shareId: string;
  shareUrl: string;
  expiresAt: number;
  password?: string;
  notifiedCount: number;
  notifyFailedCount: number;
  bundledAsZip: boolean;
}

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
type WorkerRequestWithoutId = DistributiveOmit<CryptoWorkerRequest, 'id'>;

class DedicatedCryptoWorkerClient {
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

async function readExactBytesFromStream(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  targetBytes: number,
  carry: { buf: Uint8Array },
): Promise<Uint8Array<ArrayBuffer> | null> {
  const chunks: Uint8Array[] = [];
  let collected = 0;

  if (carry.buf.byteLength > 0) {
    if (carry.buf.byteLength >= targetBytes) {
      const out = new Uint8Array(new ArrayBuffer(targetBytes));
      out.set(carry.buf.subarray(0, targetBytes), 0);
      carry.buf = carry.buf.subarray(targetBytes);
      return out;
    }
    chunks.push(carry.buf);
    collected += carry.buf.byteLength;
    carry.buf = new Uint8Array(0);
  }

  while (collected < targetBytes) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value || value.byteLength === 0) continue;
    const needed = targetBytes - collected;
    if (value.byteLength > needed) {
      chunks.push(value.subarray(0, needed));
      carry.buf = value.subarray(needed);
      collected += needed;
    } else {
      chunks.push(value);
      collected += value.byteLength;
    }
  }

  if (collected === 0) return null;
  const out = new Uint8Array(new ArrayBuffer(collected));
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

async function uploadPartWithRetry(params: {
  shareId: string;
  fileId: string;
  uploadId: string;
  partNumber: number;
  ciphertext: ArrayBuffer;
  signal: AbortSignal;
}): Promise<{ partNumber: number; etag: string }> {
  let lastErr: unknown;
  for (let attempt = 1; attempt <= MAX_PART_RETRIES; attempt++) {
    if (params.signal.aborted) {
      throw new Error('Upload cancelled');
    }
    try {
      const res = await fetch(
        `/api/shares/${encodeURIComponent(params.shareId)}/files/${encodeURIComponent(params.fileId)}/parts/${params.partNumber}`,
        {
          method: 'PUT',
          credentials: 'same-origin',
          headers: {
            'Content-Type': 'application/octet-stream',
            'X-Upload-Id': params.uploadId,
          },
          body: new Uint8Array(params.ciphertext),
          signal: params.signal,
        },
      );
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { error?: string };
        const err = new ApiError(res.status, body.error || `Part upload failed (${res.status})`);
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

export async function uploadEncryptedShare(
  options: UploadShareOptions,
): Promise<UploadShareResult> {
  if (options.files.length === 0) {
    throw new Error('Please select at least one file');
  }

  const needsPassword =
    options.accessMode === 'password' || options.accessMode === 'email_otp_and_password';
  if (needsPassword && (!options.password || options.password.length === 0)) {
    throw new Error('Password is required for this security mode');
  }

  const bundleAsZip = options.maxDownloads === 1 && options.files.length > 1;
  const zipBundleName =
    options.title?.trim()
      ? `${options.title.trim().replace(/[^A-Za-z0-9._ -]/g, '_')}.zip`
      : `3F-Secure-Transfer-${new Date().toISOString().slice(0, 10)}.zip`;

  interface UploadSource {
    index: number;
    name: string;
    mimeType: string;
    plaintextSize: number;
    expectedCiphertextSize: number;
    chunkCount: number;
    noncePrefix: Uint8Array<ArrayBuffer>;
    isZipBundle: boolean;
    file?: File;
    zipStream?: ReadableStream<Uint8Array>;
  }

  const sources: UploadSource[] = [];
  if (bundleAsZip) {
    const zipEntries = options.files.map((f) => ({
      name: f.webkitRelativePath || f.name,
      size: f.size,
      lastModified: f.lastModified,
      stream: () => f.stream() as ReadableStream<Uint8Array>,
    }));
    const { totalSize, stream } = createStoreZipStream(zipEntries);
    sources.push({
      index: 0,
      name: zipBundleName,
      mimeType: 'application/zip',
      plaintextSize: totalSize,
      expectedCiphertextSize: computeExpectedCiphertextSize(totalSize),
      chunkCount: computeExpectedChunkCount(totalSize),
      noncePrefix: generateNoncePrefix(),
      isZipBundle: true,
      zipStream: stream,
    });
  } else {
    options.files.forEach((f, idx) => {
      sources.push({
        index: idx,
        name: f.name,
        mimeType: f.type || 'application/octet-stream',
        plaintextSize: f.size,
        expectedCiphertextSize: computeExpectedCiphertextSize(f.size),
        chunkCount: computeExpectedChunkCount(f.size),
        noncePrefix: generateNoncePrefix(),
        isZipBundle: false,
        file: f,
      });
    });
  }

  const totalCiphertextBytes = sources.reduce((sum, s) => sum + s.expectedCiphertextSize, 0);
  options.onProgress?.({
    phase: 'preparing',
    uploadedBytes: 0,
    totalBytes: totalCiphertextBytes,
    speedBytesPerSec: 0,
    activeFileName: sources[0]!.name,
  });

  // Internal AbortController linked to caller signal so any part failure immediately cancels siblings
  const internalAbort = new AbortController();
  const onExternalAbort = () => internalAbort.abort();
  if (options.signal) {
    if (options.signal.aborted) {
      throw new Error('Upload cancelled');
    }
    options.signal.addEventListener('abort', onExternalAbort, { once: true });
  }

  const urlKey = generateShareKey();
  const shareSalt = generateShareSalt();
  const workerClient = new DedicatedCryptoWorkerClient();
  let createdShareId: string | null = null;

  try {
    // 1. Single PBKDF2/HKDF derivation inside the dedicated Web Worker (used for both chunks & manifest!)
    const initWorkerRes = await workerClient.send({
      type: 'init',
      generationId: 1,
      urlKey,
      shareSalt,
      password: needsPassword ? options.password : undefined,
    });
    if (!initWorkerRes.ok || initWorkerRes.type !== 'init') {
      throw new Error('Failed to initialize encryption worker');
    }

    // 2. Initialize share & R2 multipart uploads on server
    const createRes = await fetch('/api/shares', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        accessMode: options.accessMode,
        expiresInSeconds: options.expiresInSeconds,
        maxDownloads: options.maxDownloads,
        shareSaltB64: toBase64Url(shareSalt),
        passwordVerifierB64: needsPassword ? initWorkerRes.authKeyB64 : undefined,
        recipients: options.recipients,
        senderLabel: options.senderLabel?.trim() || undefined,
        notifyOnDownload: options.notifyOnDownload,
        files: sources.map((s) => ({
          fileIndex: s.index,
          expectedCiphertextSize: s.expectedCiphertextSize,
          chunkCount: s.chunkCount,
        })),
      }),
      signal: internalAbort.signal,
    });
    const createData = (await createRes.json().catch(() => ({}))) as {
      error?: string;
      shareId?: string;
      expiresAt?: number;
      files?: Array<{ fileId: string; fileIndex: number; uploadId: string }>;
    };
    if (!createRes.ok || !createData.shareId || !createData.files) {
      throw new ApiError(createRes.status, createData.error || 'Failed to initialize upload');
    }
    createdShareId = createData.shareId;
    const shareId = createData.shareId;
    const fileMap = new Map(createData.files.map((f) => [f.fileIndex, f]));

    // 3. Encrypt 16 MiB parts in Web Worker & upload up to 3 parts in parallel (fail-fast on first error)
    const startTimeMs = performance.now();
    let uploadedBytes = 0;

    const finalizeFiles: Array<{
      fileId: string;
      uploadId: string;
      ciphertextSize: number;
      chunkCount: number;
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

      const schedulePartUpload = (partNumber: number, ciphertextBuf: ArrayBuffer) => {
        const partByteLen = ciphertextBuf.byteLength;
        const p = uploadPartWithRetry({
          shareId,
          fileId: remoteFile.fileId,
          uploadId: remoteFile.uploadId,
          partNumber,
          ciphertext: ciphertextBuf,
          signal: internalAbort.signal,
        })
          .then((uploaded) => {
            uploadedParts.push(uploaded);
            uploadedBytes += partByteLen;
            const elapsedSec = Math.max(0.05, (performance.now() - startTimeMs) / 1000);
            options.onProgress?.({
              phase: 'encrypting_and_uploading',
              uploadedBytes,
              totalBytes: totalCiphertextBytes,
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

      if (src.isZipBundle && src.zipStream) {
        const reader = src.zipStream.getReader();
        const carry = { buf: new Uint8Array(0) };
        try {
          while (true) {
            checkPartFailure();
            const partBytes = await readExactBytesFromStream(reader, PART_PLAINTEXT_BYTES, carry);
            if (!partBytes) break;

            const encRes = await workerClient.send(
              {
                type: 'encryptPart',
                generationId: 1,
                shareId,
                fileIndex: src.index,
                startChunkIndex,
                totalChunks: src.chunkCount,
                noncePrefix: src.noncePrefix,
                plaintextPart: partBytes.buffer,
              },
              [partBytes.buffer],
            );
            if (!encRes.ok || encRes.type !== 'encryptPart') {
              throw new Error('Failed to encrypt part');
            }

            if (inFlight.size >= MAX_CONCURRENT_UPLOADS) {
              await Promise.race(inFlight);
              checkPartFailure();
            }
            schedulePartUpload(partNumber, encRes.ciphertextPart);
            partNumber++;
            startChunkIndex += encRes.chunksEncrypted;
          }
        } finally {
          await reader.cancel().catch(() => undefined);
          reader.releaseLock();
        }
      } else if (src.file) {
        if (src.plaintextSize === 0) {
          const emptyBuf = new ArrayBuffer(0);
          const encRes = await workerClient.send(
            {
              type: 'encryptPart',
              generationId: 1,
              shareId,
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
          let offset = 0;
          while (offset < src.plaintextSize) {
            checkPartFailure();
            const end = Math.min(offset + PART_PLAINTEXT_BYTES, src.plaintextSize);
            const sliceBuf = await src.file.slice(offset, end).arrayBuffer();
            const encRes = await workerClient.send(
              {
                type: 'encryptPart',
                generationId: 1,
                shareId,
                fileIndex: src.index,
                startChunkIndex,
                totalChunks: src.chunkCount,
                noncePrefix: src.noncePrefix,
                plaintextPart: sliceBuf,
              },
              [sliceBuf],
            );
            if (!encRes.ok || encRes.type !== 'encryptPart') {
              throw new Error('Failed to encrypt part');
            }

            if (inFlight.size >= MAX_CONCURRENT_UPLOADS) {
              await Promise.race(inFlight);
              checkPartFailure();
            }
            schedulePartUpload(partNumber, encRes.ciphertextPart);
            partNumber++;
            startChunkIndex += encRes.chunksEncrypted;
            offset = end;
          }
        }
      }

      await Promise.all(allPartPromises);
      checkPartFailure();
      uploadedParts.sort((a, b) => a.partNumber - b.partNumber);

      finalizeFiles.push({
        fileId: remoteFile.fileId,
        uploadId: remoteFile.uploadId,
        ciphertextSize: src.expectedCiphertextSize,
        chunkCount: src.chunkCount,
        parts: uploadedParts,
      });

      manifestFiles.push({
        index: src.index,
        id: remoteFile.fileId,
        name: src.name,
        mimeType: src.mimeType,
        plaintextSize: src.plaintextSize,
        ciphertextSize: src.expectedCiphertextSize,
        chunkCount: src.chunkCount,
        noncePrefixB64: toBase64Url(src.noncePrefix),
        isZipBundle: src.isZipBundle || undefined,
      });
    }

    // 4. Encrypt manifest inside the already-initialized worker & finalize share
    options.onProgress?.({
      phase: 'finalizing',
      uploadedBytes: totalCiphertextBytes,
      totalBytes: totalCiphertextBytes,
      speedBytesPerSec: 0,
      activeFileName: sources[0]!.name,
    });

    const manifest: EncryptedManifest = {
      version: 1,
      title: options.title?.trim() || undefined,
      note: options.note?.trim() || undefined,
      createdAt: new Date().toISOString(),
      frameSize: CRYPTO_FRAME_PLAINTEXT_BYTES,
      files: manifestFiles,
    };
    const manifestRes = await workerClient.send({
      type: 'encryptManifest',
      generationId: 1,
      shareId,
      manifest,
    });
    if (!manifestRes.ok || manifestRes.type !== 'encryptManifest') {
      throw new Error('Failed to encrypt manifest');
    }

    const shareUrl = `${window.location.origin}/s/${shareId}#${toBase64Url(urlKey)}`;
    const finalizePayload = JSON.stringify({
      manifestIvB64: manifestRes.manifestIvB64,
      manifestCiphertextB64: manifestRes.manifestCiphertextB64,
      files: finalizeFiles,
      notifyRecipients:
        options.emailLinkDirectly && options.directNotifyEmails?.length
          ? {
              enabled: true,
              shareUrl,
              emails: options.directNotifyEmails,
            }
          : undefined,
    });

    let finalizeData: {
      error?: string;
      expiresAt?: number;
      notifiedCount?: number;
      notifyFailedCount?: number;
    } = {};
    let lastFinalizeErr: unknown;

    for (let attempt = 1; attempt <= MAX_FINALIZE_RETRIES; attempt++) {
      if (internalAbort.signal.aborted) {
        throw new Error('Upload cancelled');
      }
      try {
        const finalizeRes = await fetch(`/api/shares/${encodeURIComponent(shareId)}/finalize`, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: finalizePayload,
          signal: internalAbort.signal,
        });
        finalizeData = (await finalizeRes.json().catch(() => ({}))) as typeof finalizeData;
        if (finalizeRes.ok) {
          lastFinalizeErr = null;
          break;
        }
        const err = new ApiError(
          finalizeRes.status,
          finalizeData.error || 'Failed to finalize share',
        );
        if (finalizeRes.status >= 400 && finalizeRes.status < 500) {
          throw err;
        }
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
        : new Error('Failed to finalize share');
    }

    return {
      shareId,
      shareUrl,
      expiresAt: finalizeData.expiresAt ?? createData.expiresAt ?? 0,
      password: needsPassword ? options.password : undefined,
      notifiedCount: finalizeData.notifiedCount ?? 0,
      notifyFailedCount: finalizeData.notifyFailedCount ?? 0,
      bundledAsZip: bundleAsZip,
    };
  } catch (err) {
    internalAbort.abort();
    if (createdShareId) {
      void fetch(`/api/shares/${encodeURIComponent(createdShareId)}`, {
        method: 'DELETE',
        credentials: 'same-origin',
      }).catch(() => undefined);
    }
    throw err;
  } finally {
    options.signal?.removeEventListener('abort', onExternalAbort);
    workerClient.terminate();
  }
}
