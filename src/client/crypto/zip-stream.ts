/**
 * Zero-dependency, pull-driven streaming Store (uncompressed, method 0) ZIP builder.
 * Uses ZIP data descriptors (bit 3) + UTF-8 flag (bit 11) so the exact output byte
 * length is known upfront before reading file bytes, and drives reads lazily from
 * ReadableStream.pull() so memory usage remains constant even for 1 GiB multi-file shares.
 *
 * Note: Store + data descriptor is supported by macOS Archive Utility/ditto, Windows Explorer,
 * Info-ZIP unzip, Python zipfile, and 7-Zip (non-seekable stdin pipes like `bsdtar -xf -`
 * require seekable archives).
 */

const textEncoder = new TextEncoder();
const MAX_ZIP_ENTRIES = 65_535;
const MAX_ZIP_NAME_BYTES = 65_535;

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

export function updateCrc32(crc: number, chunk: Uint8Array): number {
  let c = (crc ^ 0xffffffff) >>> 0;
  for (let i = 0; i < chunk.length; i++) {
    c = CRC_TABLE[(c ^ chunk[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export interface ZipInputEntry {
  name: string;
  size: number;
  lastModified?: number;
  stream: () => ReadableStream<Uint8Array>;
}

interface PreparedZipEntry {
  safeName: string;
  nameBytes: Uint8Array;
  size: number;
  dosTime: number;
  dosDate: number;
  stream: () => ReadableStream<Uint8Array>;
}

const WINDOWS_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;

/**
 * Sanitizes a filename for safe ZIP entry storage: strips drive letters, leading slashes,
 * backslashes, path-traversal segments ('..'), bidi/control characters, and Windows reserved names.
 */
export function sanitizeZipEntryName(raw: string): string {
  const normalized = raw
    .replace(/\\/g, '/')
    .replace(/^[A-Za-z]:/, '')
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '');
  const segments = normalized
    .split('/')
    .map((s) => s.replace(/[:*?"<>|]/g, '_').trim())
    .filter((s) => s.length > 0 && s !== '.' && s !== '..')
    .map((s) => (WINDOWS_RESERVED_RE.test(s) ? `_${s}` : s));
  const joined = segments.join('/');
  return joined || 'file';
}

function toDosDateTime(timestampMs: number): { dosTime: number; dosDate: number } {
  const d = new Date(timestampMs);
  const year = Math.min(2107, Math.max(1980, d.getFullYear()));
  const dosTime =
    ((d.getHours() & 0x1f) << 11) |
    ((d.getMinutes() & 0x3f) << 5) |
    (Math.floor(d.getSeconds() / 2) & 0x1f);
  const dosDate =
    (((year - 1980) & 0x7f) << 9) |
    (((d.getMonth() + 1) & 0x0f) << 5) |
    (d.getDate() & 0x1f);
  return { dosTime, dosDate };
}

function deduplicateZipPath(candidate: string, used: Set<string>): string {
  if (!used.has(candidate.toLowerCase())) {
    return candidate;
  }
  const slash = candidate.lastIndexOf('/');
  const dir = slash >= 0 ? candidate.slice(0, slash + 1) : '';
  const base = slash >= 0 ? candidate.slice(slash + 1) : candidate;
  const dot = base.lastIndexOf('.');
  const stem = dot > 0 ? base.slice(0, dot) : base;
  const ext = dot > 0 ? base.slice(dot) : '';
  let counter = 2;
  let next = `${dir}${stem} (${counter})${ext}`;
  while (used.has(next.toLowerCase())) {
    counter++;
    next = `${dir}${stem} (${counter})${ext}`;
  }
  return next;
}

function prepareEntries(entries: ZipInputEntry[]): PreparedZipEntry[] {
  if (entries.length > MAX_ZIP_ENTRIES) {
    throw new Error(`ZIP archive supports at most ${MAX_ZIP_ENTRIES} entries`);
  }
  const used = new Set<string>();
  return entries.map((entry) => {
    if (!Number.isSafeInteger(entry.size) || entry.size < 0 || entry.size > 0xffffffff) {
      throw new Error(`Invalid ZIP entry size for "${entry.name}"`);
    }
    const safeName = deduplicateZipPath(sanitizeZipEntryName(entry.name), used);
    used.add(safeName.toLowerCase());
    const nameBytes = textEncoder.encode(safeName);
    if (nameBytes.byteLength > MAX_ZIP_NAME_BYTES) {
      throw new Error(`ZIP entry name exceeds ${MAX_ZIP_NAME_BYTES} bytes`);
    }
    const { dosTime, dosDate } = toDosDateTime(entry.lastModified ?? Date.now());
    return {
      safeName,
      nameBytes,
      size: entry.size,
      dosTime,
      dosDate,
      stream: entry.stream,
    };
  });
}

export function computeStoreZipSize(entries: ZipInputEntry[]): number {
  const prepared = prepareEntries(entries);
  let total = 22;
  for (const e of prepared) {
    total += 30 + e.nameBytes.length + e.size + 16 + 46 + e.nameBytes.length;
  }
  return total;
}

async function* generateStoreZipChunks(
  prepared: PreparedZipEntry[],
): AsyncGenerator<Uint8Array, void, void> {
  let offset = 0;
  const centralRecords: Array<{
    entry: PreparedZipEntry;
    crc32: number;
    localHeaderOffset: number;
  }> = [];

  // Flags: bit 3 (0x0008 = data descriptor follows) | bit 11 (0x0800 = UTF-8 filenames)
  const GP_FLAGS = 0x0808;

  for (const entry of prepared) {
    const localHeaderOffset = offset;
    const localHeader = new Uint8Array(30 + entry.nameBytes.length);
    const lv = new DataView(localHeader.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, GP_FLAGS, true);
    lv.setUint16(8, 0, true); // Store
    lv.setUint16(10, entry.dosTime, true);
    lv.setUint16(12, entry.dosDate, true);
    lv.setUint32(14, 0, true);
    lv.setUint32(18, 0, true);
    lv.setUint32(22, 0, true);
    lv.setUint16(26, entry.nameBytes.length, true);
    lv.setUint16(28, 0, true);
    localHeader.set(entry.nameBytes, 30);

    offset += localHeader.byteLength;
    yield localHeader;

    let crc = 0;
    let bytesWritten = 0;
    const reader = entry.stream().getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          if (bytesWritten + value.byteLength > entry.size) {
            throw new Error(
              `ZIP entry "${entry.safeName}" exceeded declared size of ${entry.size} bytes`,
            );
          }
          crc = updateCrc32(crc, value);
          bytesWritten += value.byteLength;
          offset += value.byteLength;
          yield value;
        }
      }
      if (bytesWritten !== entry.size) {
        throw new Error(
          `ZIP entry "${entry.safeName}" size mismatch: expected ${entry.size}, got ${bytesWritten}`,
        );
      }
    } finally {
      await reader.cancel().catch(() => undefined);
      reader.releaseLock();
    }

    const descriptor = new Uint8Array(16);
    const dv = new DataView(descriptor.buffer);
    dv.setUint32(0, 0x08074b50, true);
    dv.setUint32(4, crc >>> 0, true);
    dv.setUint32(8, entry.size >>> 0, true);
    dv.setUint32(12, entry.size >>> 0, true);
    offset += descriptor.byteLength;
    yield descriptor;

    centralRecords.push({ entry, crc32: crc >>> 0, localHeaderOffset });
  }

  const centralDirStart = offset;
  for (const rec of centralRecords) {
    const cd = new Uint8Array(46 + rec.entry.nameBytes.length);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, GP_FLAGS, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, rec.entry.dosTime, true);
    cv.setUint16(14, rec.entry.dosDate, true);
    cv.setUint32(16, rec.crc32, true);
    cv.setUint32(20, rec.entry.size >>> 0, true);
    cv.setUint32(24, rec.entry.size >>> 0, true);
    cv.setUint16(28, rec.entry.nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, rec.localHeaderOffset >>> 0, true);
    cd.set(rec.entry.nameBytes, 46);

    offset += cd.byteLength;
    yield cd;
  }
  const centralDirSize = offset - centralDirStart;

  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, centralRecords.length, true);
  ev.setUint16(10, centralRecords.length, true);
  ev.setUint32(12, centralDirSize >>> 0, true);
  ev.setUint32(16, centralDirStart >>> 0, true);
  ev.setUint16(20, 0, true);
  yield eocd;
}

/**
 * Returns both the exact byte length and a pull-driven ReadableStream with true backpressure.
 */
export function createStoreZipStream(entries: ZipInputEntry[]): {
  totalSize: number;
  stream: ReadableStream<Uint8Array>;
} {
  const prepared = prepareEntries(entries);
  const totalSize = computeStoreZipSize(entries);
  if (totalSize > 0xffffffff) {
    throw new Error('ZIP archive exceeds 4 GiB standard ZIP limit');
  }

  const generator = generateStoreZipChunks(prepared);
  const stream = new ReadableStream<Uint8Array>(
    {
      async pull(controller) {
        try {
          const { done, value } = await generator.next();
          if (done) {
            controller.close();
          } else {
            controller.enqueue(value);
          }
        } catch (err) {
          controller.error(err);
        }
      },
      async cancel() {
        await generator.return();
      },
    },
    { highWaterMark: 1 },
  );

  return { totalSize, stream };
}
