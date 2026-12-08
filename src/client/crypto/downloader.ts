import { fromBase64Url } from '../../shared/crypto-format';
import type { EncryptedManifestFile } from '../../shared/types';
import { createDecryptTransformStream } from './engine';

const BLOB_FALLBACK_MAX_BYTES = 250 * 1024 * 1024; // 250 MiB safety cap for in-memory Blob fallback
const BLOB_PREFERRED_MAX_BYTES = 50 * 1024 * 1024; // 50 MiB fast path for tiny files

interface SaveFilePickerWindow extends Window {
  showSaveFilePicker?: (options?: {
    suggestedName?: string;
  }) => Promise<{
    createWritable(): Promise<WritableStream<Uint8Array>>;
  }>;
}

export function sanitizeDownloadFilename(raw: string): string {
  const cleaned = raw
    .replace(/[/\\]/g, '_')
    .replace(/[\u0000-\u001f\u007f<>:"|?*]/g, '_')
    .trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return 'download';
  }
  return cleaned.slice(0, 200);
}

async function getActiveDownloadServiceWorker(): Promise<ServiceWorker | null> {
  if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
    return null;
  }
  try {
    const registration = await navigator.serviceWorker.register('/sw-download.js', {
      scope: '/',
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
  const readyPromise = new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Download stream handshake timed out')), 5000);
    channel.port1.onmessage = (e) => {
      if (e.data?.type === 'ready') {
        clearTimeout(timer);
        resolve();
      }
    };
  });

  sw.postMessage({ type: 'register-download', token, filename, size: expectedSize }, [
    channel.port2,
  ]);
  await readyPromise;

  // Trigger download via hidden same-origin iframe (permitted by CSP frame-src 'self')
  const iframe = document.createElement('iframe');
  iframe.style.display = 'none';
  iframe.src = `/sw-download/${token}`;
  document.body.appendChild(iframe);

  const reader = plaintextStream.getReader();
  let cancelled = false;
  let ackResolver: (() => void) | null = null;

  channel.port1.onmessage = (e) => {
    if (e.data?.type === 'ack' && ackResolver) {
      const resolve = ackResolver;
      ackResolver = null;
      resolve();
    } else if (e.data?.type === 'cancel') {
      cancelled = true;
      if (ackResolver) {
        const resolve = ackResolver;
        ackResolver = null;
        resolve();
      }
    }
  };

  try {
    while (true) {
      if (cancelled) {
        await reader.cancel();
        throw new Error('Download was cancelled');
      }
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        const copy = new Uint8Array(new ArrayBuffer(value.byteLength));
        copy.set(value);
        const ackPromise = new Promise<void>((resolve) => {
          ackResolver = resolve;
        });
        channel.port1.postMessage({ type: 'chunk', bytes: copy.buffer }, [copy.buffer]);
        await ackPromise;
      }
    }
    channel.port1.postMessage({ type: 'end' });
  } catch (err) {
    channel.port1.postMessage({
      type: 'abort',
      reason: err instanceof Error ? err.message : 'Decryption failed',
    });
    throw err;
  } finally {
    setTimeout(() => {
      iframe.remove();
      channel.port1.close();
    }, 3000);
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

  // Acquire native file handle synchronously inside user gesture before network fetch if using Tier 1
  let fsWritable: WritableStream<Uint8Array> | null = null;
  if (canUseFsPicker && win.showSaveFilePicker) {
    try {
      const handle = await win.showSaveFilePicker({ suggestedName: safeName });
      fsWritable = await handle.createWritable();
    } catch (err) {
      // If user explicitly cancelled the save dialog, stop immediately without fetching
      if (err instanceof DOMException && err.name === 'AbortError') {
        throw new Error('Download cancelled by user');
      }
      fsWritable = null;
    }
  }

  const response = await fetch(params.streamUrl, {
    credentials: 'same-origin',
    signal: params.signal,
  });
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
    frameSize: params.frameSize,
    onProgress: params.onProgress,
  });

  const plaintextStream = response.body.pipeThrough(decryptTransform);

  // Tier 1: File System Access API (direct to disk, < 25 MiB RAM)
  if (fsWritable) {
    try {
      await plaintextStream.pipeTo(fsWritable, { signal: params.signal });
      return;
    } catch (err) {
      await fsWritable.abort().catch(() => undefined);
      throw err;
    }
  }

  // Tier 2: Service Worker Streaming Download (Firefox / Safari / large files)
  if (params.file.plaintextSize > BLOB_PREFERRED_MAX_BYTES) {
    const sw = await getActiveDownloadServiceWorker();
    if (sw) {
      await streamViaServiceWorker(sw, plaintextStream, safeName, params.file.plaintextSize);
      return;
    }
    if (params.file.plaintextSize > BLOB_FALLBACK_MAX_BYTES) {
      await plaintextStream.cancel();
      throw new Error(
        'This file is larger than 250 MiB and requires streaming downloads. Please open this link in a normal (non-private) browser tab.',
      );
    }
  }

  // Tier 3: In-memory Blob fallback (small files < 50 MiB or restricted private mode <= 250 MiB)
  const chunks: Uint8Array<ArrayBuffer>[] = [];
  const reader = plaintextStream.getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      const owned = new Uint8Array(new ArrayBuffer(value.byteLength));
      owned.set(value);
      chunks.push(owned);
    }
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
