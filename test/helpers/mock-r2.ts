import { toHex } from '../../src/shared/crypto-format';

function normalizeSsecKey(key: ArrayBuffer | string | undefined): string | null {
  if (!key) return null;
  if (typeof key === 'string') return key.toLowerCase();
  return toHex(new Uint8Array(key));
}

async function readBodyToBytes(
  value: ReadableStream | ArrayBuffer | ArrayBufferView | string | Blob,
): Promise<Uint8Array> {
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (typeof value === 'string') return new TextEncoder().encode(value);
  if (value instanceof Blob) return new Uint8Array(await value.arrayBuffer());
  const reader = (value as ReadableStream<Uint8Array>).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value: chunk } = await reader.read();
    if (done) break;
    if (chunk) {
      chunks.push(chunk);
      total += chunk.byteLength;
    }
  }
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.byteLength;
  }
  return out;
}

export interface TestR2Bucket {
  bucket: R2Bucket;
  objects: Map<string, { bytes: Uint8Array; ssecKeyHex: string | null }>;
  activeMultiparts: Map<
    string,
    { key: string; ssecKeyHex: string | null; parts: Map<number, { bytes: Uint8Array; etag: string }> }
  >;
}

/**
 * In-memory R2Bucket test double that strictly enforces SSE-C key matching across
 * createMultipartUpload -> uploadPart -> complete -> get, plus Range reads, abort, and delete.
 */
export function createTestR2(): TestR2Bucket {
  const objects = new Map<string, { bytes: Uint8Array; ssecKeyHex: string | null }>();
  const activeMultiparts = new Map<
    string,
    { key: string; ssecKeyHex: string | null; parts: Map<number, { bytes: Uint8Array; etag: string }> }
  >();
  let uploadCounter = 0;

  function makeMultipartHandle(key: string, uploadId: string): R2MultipartUpload {
    return {
      key,
      uploadId,
      async uploadPart(partNumber, value, options) {
        const mp = activeMultiparts.get(uploadId);
        if (!mp || mp.key !== key) throw new Error('NoSuchUpload');
        const partKey = normalizeSsecKey(options?.ssecKey);
        if (partKey !== mp.ssecKeyHex) {
          throw new Error('SSE-C key mismatch on uploadPart');
        }
        const bytes = await readBodyToBytes(value);
        const etag = `etag-${uploadId}-${partNumber}-${bytes.byteLength}`;
        mp.parts.set(partNumber, { bytes, etag });
        return { partNumber, etag };
      },
      async abort() {
        activeMultiparts.delete(uploadId);
      },
      async complete(uploadedParts) {
        const mp = activeMultiparts.get(uploadId);
        if (!mp || mp.key !== key) throw new Error('NoSuchUpload');
        const ordered = [...uploadedParts].sort((a, b) => a.partNumber - b.partNumber);
        const buffers: Uint8Array[] = [];
        let total = 0;
        for (const p of ordered) {
          const stored = mp.parts.get(p.partNumber);
          if (!stored || stored.etag !== p.etag) {
            throw new Error(`InvalidPart ${p.partNumber}`);
          }
          buffers.push(stored.bytes);
          total += stored.bytes.byteLength;
        }
        const combined = new Uint8Array(total);
        let pos = 0;
        for (const b of buffers) {
          combined.set(b, pos);
          pos += b.byteLength;
        }
        objects.set(key, { bytes: combined, ssecKeyHex: mp.ssecKeyHex });
        activeMultiparts.delete(uploadId);
        return {
          key,
          size: combined.byteLength,
          etag: `complete-${uploadId}`,
        } as unknown as R2Object;
      },
    };
  }

  const bucket = {
    async head(key: string) {
      const obj = objects.get(key);
      if (!obj) return null;
      return { key, size: obj.bytes.byteLength } as unknown as R2Object;
    },
    async createMultipartUpload(key: string, options?: R2MultipartOptions) {
      const uploadId = `mp_${++uploadCounter}`;
      activeMultiparts.set(uploadId, {
        key,
        ssecKeyHex: normalizeSsecKey(options?.ssecKey),
        parts: new Map(),
      });
      return makeMultipartHandle(key, uploadId);
    },
    resumeMultipartUpload(key: string, uploadId: string) {
      return makeMultipartHandle(key, uploadId);
    },
    async get(key: string, options?: R2GetOptions) {
      const obj = objects.get(key);
      if (!obj) return null;
      const reqKey = normalizeSsecKey(options?.ssecKey);
      if (obj.ssecKeyHex !== reqKey) {
        throw new Error('SSE-C key mismatch on get');
      }
      let slice = obj.bytes;
      const range = options?.range as { offset?: number; length?: number } | undefined;
      if (range && typeof range.offset === 'number') {
        const start = range.offset;
        const end =
          typeof range.length === 'number'
            ? Math.min(obj.bytes.byteLength, start + range.length)
            : obj.bytes.byteLength;
        slice = obj.bytes.subarray(start, end);
      }
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(slice);
          controller.close();
        },
      });
      return {
        key,
        size: slice.byteLength,
        body: stream,
      } as unknown as R2ObjectBody;
    },
    async delete(keys: string | string[]) {
      const arr = Array.isArray(keys) ? keys : [keys];
      for (const k of arr) {
        objects.delete(k);
      }
    },
  } as unknown as R2Bucket;

  return { bucket, objects, activeMultiparts };
}
