/**
 * Zero-dependency streaming Store (uncompressed, method 0) ZIP builder.
 * Uses ZIP data descriptors (bit 3) + UTF-8 flag (bit 11) so the exact output byte
 * length is known upfront before reading a single byte of file content — allowing
 * 1 GiB multi-file One-Click shares to stream through encryption in constant RAM.
 */

const textEncoder = new TextEncoder();

// Standard IEEE 802.3 CRC-32 lookup table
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

/**
 * Sanitizes a filename for safe ZIP entry storage: strips leading slashes, backslashes,
 * path-traversal segments ('..'), and control characters.
 */
export function sanitizeZipEntryName(raw: string): string {
  const normalized = raw.replace(/\\/g, '/').replace(/[\u0000-\u001f\u007f]/g, '');
  const segments = normalized
    .split('/')
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s !== '.' && s !== '..');
  const joined = segments.join('/');
  return joined || 'file';
}

function toDosDateTime(timestampMs: number): { dosTime: number; dosDate: number } {
  const d = new Date(timestampMs);
  const year = Math.min(2107, Math.max(1980, d.getUTCFullYear()));
  const dosTime =
    ((d.getUTCHours() & 0x1f) << 11) |
    ((d.getUTCMinutes() & 0x3f) << 5) |
    ((Math.floor(d.getUTCSeconds() / 2)) & 0x1f);
  const dosDate =
    (((year - 1980) & 0x7f) << 9) |
    (((d.getUTCMonth() + 1) & 0x0f) << 5) |
    (d.getUTCDate() & 0x1f);
  return { dosTime, dosDate };
}

function prepareEntries(entries: ZipInputEntry[]): PreparedZipEntry[] {
  const used = new Set<string>();
  return entries.map((entry) => {
    let candidate = sanitizeZipEntryName(entry.name);
    if (used.has(candidate.toLowerCase())) {
      const dot = candidate.lastIndexOf('.');
      const stem = dot > 0 ? candidate.slice(0, dot) : candidate;
      const ext = dot > 0 ? candidate.slice(dot) : '';
      let counter = 2;
      while (used.has(`${stem} (${counter})${ext}`.toLowerCase())) {
        counter++;
      }
      candidate = `${stem} (${counter})${ext}`;
    }
    used.add(candidate.toLowerCase());
    const nameBytes = textEncoder.encode(candidate);
    const { dosTime, dosDate } = toDosDateTime(entry.lastModified ?? Date.now());
    return {
      safeName: candidate,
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
  let total = 22; // End of Central Directory (EOCD)
  for (const e of prepared) {
    // Local header (30 + name) + data (size) + data descriptor (16) + central dir header (46 + name)
    total += 30 + e.nameBytes.length + e.size + 16 + 46 + e.nameBytes.length;
  }
  return total;
}

/**
 * Returns both the exact byte length and a ReadableStream emitting a valid Store-mode ZIP archive.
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

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      try {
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
          lv.setUint32(0, 0x04034b50, true); // Local file header signature
          lv.setUint16(4, 20, true); // Version needed (2.0)
          lv.setUint16(6, GP_FLAGS, true);
          lv.setUint16(8, 0, true); // Compression method 0 (Store)
          lv.setUint16(10, entry.dosTime, true);
          lv.setUint16(12, entry.dosDate, true);
          lv.setUint32(14, 0, true); // CRC-32 deferred to data descriptor
          lv.setUint32(18, 0, true); // Compressed size deferred
          lv.setUint32(22, 0, true); // Uncompressed size deferred
          lv.setUint16(26, entry.nameBytes.length, true);
          lv.setUint16(28, 0, true); // Extra field length
          localHeader.set(entry.nameBytes, 30);

          controller.enqueue(localHeader);
          offset += localHeader.byteLength;

          let crc = 0;
          let bytesWritten = 0;
          const reader = entry.stream().getReader();
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value && value.byteLength > 0) {
              crc = updateCrc32(crc, value);
              bytesWritten += value.byteLength;
              controller.enqueue(value);
              offset += value.byteLength;
            }
          }
          if (bytesWritten !== entry.size) {
            throw new Error(
              `ZIP entry "${entry.safeName}" size mismatch: expected ${entry.size}, got ${bytesWritten}`,
            );
          }

          // 16-byte Data Descriptor
          const descriptor = new Uint8Array(16);
          const dv = new DataView(descriptor.buffer);
          dv.setUint32(0, 0x08074b50, true); // Data descriptor signature
          dv.setUint32(4, crc >>> 0, true);
          dv.setUint32(8, entry.size >>> 0, true);
          dv.setUint32(12, entry.size >>> 0, true);
          controller.enqueue(descriptor);
          offset += descriptor.byteLength;

          centralRecords.push({ entry, crc32: crc >>> 0, localHeaderOffset });
        }

        const centralDirStart = offset;
        for (const rec of centralRecords) {
          const cd = new Uint8Array(46 + rec.entry.nameBytes.length);
          const cv = new DataView(cd.buffer);
          cv.setUint32(0, 0x02014b50, true); // Central directory header signature
          cv.setUint16(4, 20, true); // Version made by
          cv.setUint16(6, 20, true); // Version needed
          cv.setUint16(8, GP_FLAGS, true);
          cv.setUint16(10, 0, true); // Store
          cv.setUint16(12, rec.entry.dosTime, true);
          cv.setUint16(14, rec.entry.dosDate, true);
          cv.setUint32(16, rec.crc32, true);
          cv.setUint32(20, rec.entry.size >>> 0, true);
          cv.setUint32(24, rec.entry.size >>> 0, true);
          cv.setUint16(28, rec.entry.nameBytes.length, true);
          cv.setUint16(30, 0, true); // Extra
          cv.setUint16(32, 0, true); // Comment
          cv.setUint16(34, 0, true); // Disk number
          cv.setUint16(36, 0, true); // Internal attrs
          cv.setUint32(38, 0, true); // External attrs
          cv.setUint32(42, rec.localHeaderOffset >>> 0, true);
          cd.set(rec.entry.nameBytes, 46);

          controller.enqueue(cd);
          offset += cd.byteLength;
        }
        const centralDirSize = offset - centralDirStart;

        // 22-byte End of Central Directory (EOCD)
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
        controller.enqueue(eocd);

        controller.close();
      } catch (err) {
        controller.error(err);
      }
    },
  });

  return { totalSize, stream };
}
