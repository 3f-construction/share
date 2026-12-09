import { fromBase64Url } from '../../shared/crypto-format';
import type { EncryptedManifestFile } from '../../shared/types';
import { createDecryptTransformStream } from './engine';

const BLOB_FALLBACK_MAX_BYTES = 250 * 1024 * 1024; // 250 MiB safety cap for in-memory Blob fallback
const BLOB_PREFERRED_MAX_BYTES = 50 * 1024 * 1024; // 50 MiB fast path for smaller files
const SW_CLAIM_TIMEOUT_MS = 10_000;
const SW_PULL_TIMEOUT_MS = 30_000;

interface SaveFilePickerWindow extends Window {
  showSaveFilePicker?: (options?: {
    suggestedName?: string;
  }) => Promise<{
    createWritable(): Promise<WritableStream<Uint8Array>>;
  }>;
}

/**
 * Sanitizes a filename safely by Unicode code points (never splitting surrogate pairs)
 * while preserving the file extension.
 */
export function sanitizeDownloadFilename(raw: string, maxCodePoints = 200): string {
  const wellFormed =
    typeof (raw as unknown as { toWellFormed?: () => string }).toWellFormed === 'function'
      ? (raw as unknown as { toWellFormed: () => string }).toWellFormed()
      : raw;
  const cleaned = wellFormed
    .replace(/[/\\]/g, '_')
    .replace(/[\u0000-\u001f\u007f<>:"|?*\u202a-\u202e\u2066-\u2069]/g, '_')
    .trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return 'download';
  }
  const codePoints = Array.from(cleaned);
  if (codePoints.length <= maxCodePoints) {
    return cleaned;
  }
  const lastDot = cleaned.lastIndexOf('.');
  if (lastDot > 0) {
    const extPoints = Array.from(cleaned.slice(lastDot));
    if (extPoints.length > 1 && extPoints.length <= 20) {
      const stemBudget = Math.max(1, maxCodePoints - extPoints.length);
      return [...codePoints.slice(0, stemBudget), ...extPoints].join('');
    }
  }
  return codePoints.slice(0, maxCodePoints).join('');
}

async function getActiveDownloadServiceWorker(): Promise<ServiceWorker | null> {
  if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
    return null;
  }
  try {
    const registration = await navigator.serviceWorker.register('/sw-download.js', {
      scope: '/sw-download/',
    });
    const sw = registration.active ?? registration.waiting ?? registration.installing;
    if (!sw) return null;
    if (sw.state === 'activated') return sw;
    await new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error('SW activation timed out')), 5000);
      sw.addEventListener('statechange', () => {
        if (sw.state === 'activated') {
          clearTimeout(timeout);
          resolve();
        } else if (sw.state === 'redundant') {
          clearTimeout(timeout);
          reject(new Error('SW became redundant'));
        }
      });
    });
    return registration.active;
  } catch {
    return null;
  }
}

/**
 * Pre-flight check to run BEFORE consuming a one-click download grant.
 * Ensures large files (> 250 MiB) can stream on this browser before burning the link.
 */
export async function checkDownloadCapability(
  plaintextSize: number,
): Promise<{ supported: true; tier: 'fs' | 'sw' | 'blob' } | { supported: false; reason: string }> {
  if (plaintextSize <= BLOB_PREFERRED_MAX_BYTES) {
    return { supported: true, tier: 'blob' };
  }
  const win = typeof window !== 'undefined' ? (window as SaveFilePickerWindow) : undefined;
  if (typeof win?.showSaveFilePicker === 'function') {
    return { supported: true, tier: 'fs' };
  }
  const sw = await getActiveDownloadServiceWorker();
  if (sw) {
    return { supported: true, tier: 'sw' };
  }
  if (plaintextSize <= BLOB_FALLBACK_MAX_BYTES) {
    return { supported: true, tier: 'blob' };
  }
  return {
    supported: false,
    reason:
      'Files larger than 250 MiB require streaming downloads. Please open this link in a normal (non-private) browser tab.',
  };
}

async function streamViaServiceWorker(
  sw: ServiceWorker,
  plaintextStream: ReadableStream<Uint8Array>,
  filename: string,
  expectedSize: number,
): Promise<void> {
  const tokenBytes = new Uint8Array(16);
  crypto.getRandomValues(tokenBytes);
  const token = Array.from(tokenBytes, (b) => b.toString(16).padStart(2, '0')).join('');

  const channel = new MessageChannel();
  let cancelled = false;
  let pendingPullResolve: (() => void) | null = null;
  let pendingPullReject: ((err: Error) => void) | null = null;
  let queuedPulls = 0;

  let readyResolve!: () => void;
  let readyReject!: (err: Error) => void;
  const readyPromise = new Promise<void>((resolve, reject) => {
    readyResolve = resolve;
    readyReject = reject;
  });

  let claimedResolve!: () => void;
  let claimedReject!: (err: Error) => void;
  const claimedPromise = new Promise<void>((resolve, reject) => {
    claimedResolve = resolve;
    claimedReject = reject;
  });

  channel.port1.onmessage = (e) => {
    const type = e.data?.type;
    if (type === 'ready') {
      readyResolve();
    } else if (type === 'claimed') {
      claimedResolve();
    } else if (type === 'pull') {
      if (pendingPullResolve) {
        const res = pendingPullResolve;
        pendingPullResolve = null;
        pendingPullReject = null;
        res();
      } else {
        queuedPulls++;
      }
    } else if (type === 'cancel') {
      cancelled = true;
      const cancelErr = new Error('Download was cancelled');
      readyReject(cancelErr);
      claimedReject(cancelErr);
      if (pendingPullReject) {
        const rej = pendingPullReject;
        pendingPullResolve = null;
        pendingPullReject = null;
        rej(cancelErr);
      }
    }
  };

  const waitForPull = (): Promise<void> => {
    if (cancelled) return Promise.reject(new Error('Download was cancelled'));
    if (queuedPulls > 0) {
      queuedPulls--;
      return Promise.resolve();
    }
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingPullResolve = null;
        pendingPullReject = null;
        reject(new Error('Download stream stalled or Service Worker became inactive'));
      }, SW_PULL_TIMEOUT_MS);
      pendingPullResolve = () => {
        clearTimeout(timer);
        resolve();
      };
      pendingPullReject = (err) => {
        clearTimeout(timer);
        reject(err);
      };
    });
  };

  let iframe: HTMLIFrameElement | null = null;
  const reader = plaintextStream.getReader();

  try {
    sw.postMessage({ type: 'register-download', token, filename, size: expectedSize }, [
      channel.port2,
    ]);

    await Promise.race([
      readyPromise,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('Download stream handshake timed out')), 5000),
      ),
    ]);

    iframe = document.createElement('iframe');
    iframe.style.display = 'none';
    iframe.src = `/sw-download/${token}`;
    document.body.appendChild(iframe);

    await Promise.race([
      claimedPromise,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('Browser did not start streaming download')), SW_CLAIM_TIMEOUT_MS),
      ),
    ]);

    // Pump strictly on SW pull() demand — true end-to-end backpressure
    while (true) {
      await waitForPull();
      const { done, value } = await reader.read();
      if (cancelled) {
        throw new Error('Download was cancelled');
      }
      if (done) break;
      if (value && value.byteLength > 0) {
        const buf =
          value.buffer instanceof ArrayBuffer &&
          value.byteOffset === 0 &&
          value.byteLength === value.buffer.byteLength
            ? value.buffer
            : value.slice().buffer;
        channel.port1.postMessage({ type: 'chunk', bytes: buf }, [buf]);
      }
    }

    channel.port1.postMessage({ type: 'end' });
  } catch (err) {
    await reader.cancel().catch(() => undefined);
    try {
      channel.port1.postMessage({
        type: 'abort',
        reason: err instanceof Error ? err.message : 'Decryption failed',
      });
    } catch {
      // Ignore closed port
    }
    throw err;
  } finally {
    reader.releaseLock();
    setTimeout(() => {
      iframe?.remove();
      channel.port1.close();
    }, 5000);
  }
}

export async function downloadAndDecryptFile(params: {
  shareId: string;
  file: EncryptedManifestFile;
  fileKey: CryptoKey;
  frameSize: number;
  streamUrl: string;
  onProgress?: (decryptedBytes: number) => void;
  signal?: AbortSignal;
}): Promise<void> {
  const safeName = sanitizeDownloadFilename(params.file.name);
  const noncePrefix = fromBase64Url(params.file.noncePrefixB64);

  const win = window as SaveFilePickerWindow;
  const canUseFsPicker =
    typeof win.showSaveFilePicker === 'function' &&
    params.file.plaintextSize > BLOB_PREFERRED_MAX_BYTES;

  // Pre-acquire Tier 2 SW before starting the network request so we fail cleanly without wasting bytes
  let activeSw: ServiceWorker | null = null;
  let fsWritable: WritableStream<Uint8Array> | null = null;

  if (canUseFsPicker && win.showSaveFilePicker) {
    try {
      const handle = await win.showSaveFilePicker({ suggestedName: safeName });
      fsWritable = await handle.createWritable();
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        throw new Error('Download cancelled by user');
      }
      fsWritable = null;
    }
  }

  if (!fsWritable && params.file.plaintextSize > BLOB_PREFERRED_MAX_BYTES) {
    activeSw = await getActiveDownloadServiceWorker();
    if (!activeSw && params.file.plaintextSize > BLOB_FALLBACK_MAX_BYTES) {
      throw new Error(
        'This file is larger than 250 MiB and requires streaming downloads. Please open this link in a normal (non-private) browser tab.',
      );
    }
  }

  let response: Response;
  try {
    response = await fetch(params.streamUrl, {
      credentials: 'same-origin',
      signal: params.signal,
    });
  } catch (err) {
    if (fsWritable) {
      await fsWritable.abort().catch(() => undefined);
    }
    throw err;
  }

  if (!response.ok || !response.body) {
    if (fsWritable) {
      await fsWritable.abort().catch(() => undefined);
    }
    throw new Error(`Download failed (${response.status})`);
  }

  const decryptTransform = createDecryptTransformStream({
    fileKey: params.fileKey,
    shareId: params.shareId,
    fileIndex: params.file.index,
    noncePrefix,
    chunkCount: params.file.chunkCount,
    expectedPlaintextSize: params.file.plaintextSize,
    frameSize: params.frameSize,
    onProgress: params.onProgress,
  });

  const plaintextStream = response.body.pipeThrough(decryptTransform);

  // Tier 1: File System Access API
  if (fsWritable) {
    try {
      await plaintextStream.pipeTo(fsWritable, { signal: params.signal });
      return;
    } catch (err) {
      await fsWritable.abort().catch(() => undefined);
      throw err;
    }
  }

  // Tier 2: Pull-driven Service Worker Streaming Download
  if (activeSw) {
    await streamViaServiceWorker(activeSw, plaintextStream, safeName, params.file.plaintextSize);
    return;
  }

  // Tier 3: In-memory Blob fallback (files <= 50 MiB, or <= 250 MiB if SW unavailable)
  const chunks: ArrayBuffer[] = [];
  let bufferedBytes = 0;
  const reader = plaintextStream.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        bufferedBytes += value.byteLength;
        if (bufferedBytes > BLOB_FALLBACK_MAX_BYTES) {
          throw new Error(
            'Decrypted file stream exceeded the 250 MiB in-memory download safety limit.',
          );
        }
        const buf =
          value.buffer instanceof ArrayBuffer &&
          value.byteOffset === 0 &&
          value.byteLength === value.buffer.byteLength
            ? value.buffer
            : value.slice().buffer;
        chunks.push(buf);
      }
    }
  } catch (err) {
    await reader.cancel().catch(() => undefined);
    throw err;
  } finally {
    reader.releaseLock();
  }

  const blob = new Blob(chunks, { type: 'application/octet-stream' });
  const blobUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = blobUrl;
  anchor.download = safeName;
  anchor.rel = 'noopener';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 10_000);
}
