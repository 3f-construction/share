import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  createDecryptTransformStream,
  decryptChunk,
  decryptManifest,
  deriveShareKeys,
  encryptChunk,
  encryptManifest,
  extractShareKeyFromHash,
  generateNoncePrefix,
  generateShareKey,
  generateShareSalt,
  generateStrongPassphrase,
} from '../src/client/crypto/engine';
import {
  computeStoreZipSize,
  createStoreZipStream,
  sanitizeZipEntryName,
  updateCrc32,
} from '../src/client/crypto/zip-stream';
import { sanitizeDownloadFilename } from '../src/client/crypto/downloader';
import { fromBase64Url, toBase64Url } from '../src/shared/crypto-format';
import { sha256Hex } from '../src/worker/services/crypto';
import type { EncryptedManifest } from '../src/shared/types';

async function collectStream(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      chunks.push(value);
      total += value.byteLength;
    }
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function streamFromBytes(bytes: Uint8Array, packetSize: number): ReadableStream<Uint8Array> {
  let offset = 0;
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset >= bytes.byteLength) {
        controller.close();
        return;
      }
      const end = Math.min(offset + packetSize, bytes.byteLength);
      controller.enqueue(bytes.subarray(offset, end));
      offset = end;
    },
  });
}

describe('3F Share Crypto Protocol v1 — deterministic vectors & round-trips', () => {
  it('matches all cross-repo deterministic vectors in crypto-vectors-v1.json', async () => {
    const vectors = JSON.parse(
      readFileSync(resolve(process.cwd(), 'crypto-vectors-v1.json'), 'utf8'),
    ) as {
      shareId: string;
      urlKeyB64: string;
      shareSaltB64: string;
      noncePrefixB64: string;
      manifestIvB64: string;
      manifest: EncryptedManifest;
      unprotected: {
        authKeyB64: string;
        manifestCiphertextB64: string;
        frame0PlaintextB64: string;
        frame0CiphertextB64: string;
        frame1PlaintextB64: string;
        frame1CiphertextB64: string;
      };
      passwordProtected: {
        password: string;
        pbkdf2Iterations: number;
        authKeyB64: string;
        authVerifierHashHex: string;
        singleFramePlaintextB64: string;
        singleFrameCiphertextB64: string;
      };
    };

    const urlKey = fromBase64Url(vectors.urlKeyB64);
    const shareSalt = fromBase64Url(vectors.shareSaltB64);
    const noncePrefix = fromBase64Url(vectors.noncePrefixB64);
    const manifestIv = fromBase64Url(vectors.manifestIvB64);

    // Unprotected vector
    const unprot = await deriveShareKeys({ urlKey, shareSalt });
    expect(unprot.authKeyB64).toBe(vectors.unprotected.authKeyB64);

    const encManifest = await encryptManifest(
      unprot.metaKey,
      vectors.shareId,
      vectors.manifest,
      manifestIv,
    );
    expect(encManifest.manifestCiphertextB64).toBe(vectors.unprotected.manifestCiphertextB64);

    const decManifest = await decryptManifest(
      unprot.metaKey,
      vectors.shareId,
      vectors.manifestIvB64,
      vectors.unprotected.manifestCiphertextB64,
    );
    expect(decManifest).toEqual(vectors.manifest);

    const fileKey0 = await unprot.deriveFileKey(0);
    const c0 = await encryptChunk({
      fileKey: fileKey0,
      shareId: vectors.shareId,
      fileIndex: 0,
      chunkIndex: 0,
      isLast: false,
      noncePrefix,
      plaintext: fromBase64Url(vectors.unprotected.frame0PlaintextB64),
    });
    expect(toBase64Url(c0)).toBe(vectors.unprotected.frame0CiphertextB64);

    const c1 = await encryptChunk({
      fileKey: fileKey0,
      shareId: vectors.shareId,
      fileIndex: 0,
      chunkIndex: 1,
      isLast: true,
      noncePrefix,
      plaintext: fromBase64Url(vectors.unprotected.frame1PlaintextB64),
    });
    expect(toBase64Url(c1)).toBe(vectors.unprotected.frame1CiphertextB64);

    // Password-protected vector
    const pwd = await deriveShareKeys({
      urlKey,
      shareSalt,
      password: vectors.passwordProtected.password,
      pbkdf2Iterations: vectors.passwordProtected.pbkdf2Iterations,
    });
    expect(pwd.authKeyB64).toBe(vectors.passwordProtected.authKeyB64);
    expect(await sha256Hex(pwd.authKeyBytes)).toBe(vectors.passwordProtected.authVerifierHashHex);

    const pwdFileKey = await pwd.deriveFileKey(0);
    const p0 = await encryptChunk({
      fileKey: pwdFileKey,
      shareId: vectors.shareId,
      fileIndex: 0,
      chunkIndex: 0,
      isLast: true,
      noncePrefix,
      plaintext: fromBase64Url(vectors.passwordProtected.singleFramePlaintextB64),
    });
    expect(toBase64Url(p0)).toBe(vectors.passwordProtected.singleFrameCiphertextB64);
  });

  it('streams 0-byte, 1-byte, exact-boundary, and multi-frame files under odd network packet sizes', async () => {
    const shareId = 'streamShare00001';
    const frameSize = 64;
    const urlKey = generateShareKey();
    const shareSalt = generateShareSalt();
    const keys = await deriveShareKeys({ urlKey, shareSalt });
    const fileKey = await keys.deriveFileKey(0);

    for (const totalLen of [0, 1, 64, 65, 200]) {
      const noncePrefix = generateNoncePrefix();
      const plaintext = new Uint8Array(totalLen).map((_, i) => (i * 37) & 0xff);
      const chunkCount = totalLen === 0 ? 1 : Math.ceil(totalLen / frameSize);
      const cipherParts: Uint8Array[] = [];

      if (totalLen === 0) {
        cipherParts.push(
          await encryptChunk({
            fileKey,
            shareId,
            fileIndex: 0,
            chunkIndex: 0,
            isLast: true,
            noncePrefix,
            plaintext: new Uint8Array(0),
          }),
        );
      } else {
        for (let i = 0; i < chunkCount; i++) {
          const slice = plaintext.subarray(i * frameSize, Math.min((i + 1) * frameSize, totalLen));
          cipherParts.push(
            await encryptChunk({
              fileKey,
              shareId,
              fileIndex: 0,
              chunkIndex: i,
              isLast: i === chunkCount - 1,
              noncePrefix,
              plaintext: slice,
            }),
          );
        }
      }

      const fullCipher = new Uint8Array(cipherParts.reduce((a, b) => a + b.byteLength, 0));
      let pos = 0;
      for (const p of cipherParts) {
        fullCipher.set(p, pos);
        pos += p.byteLength;
      }

      let lastProgress = 0;
      const decrypted = await collectStream(
        streamFromBytes(fullCipher, 13).pipeThrough(
          createDecryptTransformStream({
            fileKey,
            shareId,
            fileIndex: 0,
            noncePrefix,
            chunkCount,
            frameSize,
            onProgress: (n) => {
              lastProgress = n;
            },
          }),
        ),
      );
      expect(decrypted).toEqual(plaintext);
      expect(lastProgress).toBe(totalLen);
    }
  });

  it('rejects bit-flips, chunk reordering, truncation, trailing bytes, wrong password, and AAD splicing', async () => {
    const shareId = 'tamperShare00001';
    const frameSize = 32;
    const urlKey = generateShareKey();
    const shareSalt = generateShareSalt();
    const noncePrefix = generateNoncePrefix();

    const keys = await deriveShareKeys({
      urlKey,
      shareSalt,
      password: 'MyStrongPassword!23',
      pbkdf2Iterations: 1000,
    });
    const fileKey = await keys.deriveFileKey(0);

    const p0 = new Uint8Array(32).fill(0xaa);
    const p1 = new Uint8Array(12).fill(0xbb);
    const c0 = await encryptChunk({
      fileKey,
      shareId,
      fileIndex: 0,
      chunkIndex: 0,
      isLast: false,
      noncePrefix,
      plaintext: p0,
    });
    const c1 = await encryptChunk({
      fileKey,
      shareId,
      fileIndex: 0,
      chunkIndex: 1,
      isLast: true,
      noncePrefix,
      plaintext: p1,
    });

    // 1. Bit flip in ciphertext
    const flipped = new Uint8Array(c0);
    flipped[5] = flipped[5]! ^ 0x01;
    await expect(
      decryptChunk({
        fileKey,
        shareId,
        fileIndex: 0,
        chunkIndex: 0,
        isLast: false,
        noncePrefix,
        ciphertext: flipped,
      }),
    ).rejects.toThrow();

    // 2. Chunk reordering (chunk 1 placed at index 0)
    await expect(
      decryptChunk({
        fileKey,
        shareId,
        fileIndex: 0,
        chunkIndex: 0,
        isLast: false,
        noncePrefix,
        ciphertext: c1,
      }),
    ).rejects.toThrow();

    // 3. Truncation (only sending chunk 0 when chunkCount=2)
    await expect(
      collectStream(
        streamFromBytes(c0, 16).pipeThrough(
          createDecryptTransformStream({
            fileKey,
            shareId,
            fileIndex: 0,
            noncePrefix,
            chunkCount: 2,
            frameSize,
          }),
        ),
      ),
    ).rejects.toThrow();

    // 4. Trailing garbage bytes after final chunk
    const withGarbage = new Uint8Array(c0.byteLength + c1.byteLength + 10);
    withGarbage.set(c0, 0);
    withGarbage.set(c1, c0.byteLength);
    await expect(
      collectStream(
        streamFromBytes(withGarbage, 20).pipeThrough(
          createDecryptTransformStream({
            fileKey,
            shareId,
            fileIndex: 0,
            noncePrefix,
            chunkCount: 2,
            frameSize,
          }),
        ),
      ),
    ).rejects.toThrow();

    // 5. Cross-share AAD splicing
    await expect(
      decryptChunk({
        fileKey,
        shareId: 'differentShare99',
        fileIndex: 0,
        chunkIndex: 0,
        isLast: false,
        noncePrefix,
        ciphertext: c0,
      }),
    ).rejects.toThrow();

    // 6. Cross-file AAD splicing
    await expect(
      decryptChunk({
        fileKey,
        shareId,
        fileIndex: 1,
        chunkIndex: 0,
        isLast: false,
        noncePrefix,
        ciphertext: c0,
      }),
    ).rejects.toThrow();

    // 7. Wrong password
    const wrongPwdKeys = await deriveShareKeys({
      urlKey,
      shareSalt,
      password: 'WrongPassword!',
      pbkdf2Iterations: 1000,
    });
    expect(wrongPwdKeys.authKeyB64).not.toBe(keys.authKeyB64);
    await expect(
      decryptChunk({
        fileKey: await wrongPwdKeys.deriveFileKey(0),
        shareId,
        fileIndex: 0,
        chunkIndex: 0,
        isLast: false,
        noncePrefix,
        ciphertext: c0,
      }),
    ).rejects.toThrow();
  });

  it('derives production 600,000-iteration PBKDF2 keys and validates helper utilities', async () => {
    const urlKey = generateShareKey();
    const shareSalt = generateShareSalt();
    const derived = await deriveShareKeys({
      urlKey,
      shareSalt,
      password: 'Production-600k-Test',
    });
    expect(derived.authKeyBytes.byteLength).toBe(32);

    const hash = `#${toBase64Url(urlKey)}`;
    expect(extractShareKeyFromHash(hash)).toEqual(urlKey);
    expect(extractShareKeyFromHash('#too-short')).toBeNull();

    const passphrase = generateStrongPassphrase();
    expect(passphrase).toMatch(/^[2-9A-HJ-NP-Z]{4}(-[2-9A-HJ-NP-Z]{4}){4}$/);

    expect(sanitizeDownloadFilename('../../evil/plan.pdf')).toBe('.._.._evil_plan.pdf');
    expect(sanitizeDownloadFilename('..')).toBe('download');
  });
});

describe('Streaming Store-ZIP builder (multi-file One-Click shares)', () => {
  it('produces exact predicted byte size, valid ZIP headers, CRC-32, and safe deduplicated names', async () => {
    const enc = new TextEncoder();
    const fileA = enc.encode('Structural drawing contents — sheet A101');
    const fileB = enc.encode('Permit revision notes — UTF-8 ✓');

    const entries = [
      {
        name: '../../unsafe/plan.txt',
        size: fileA.byteLength,
        lastModified: Date.UTC(2026, 11, 8, 12, 0, 0),
        stream: () => streamFromBytes(fileA, 11),
      },
      {
        name: 'unsafe/plan.txt', // duplicate after sanitization -> should become unsafe/plan (2).txt
        size: fileB.byteLength,
        lastModified: Date.UTC(2026, 11, 8, 12, 0, 0),
        stream: () => streamFromBytes(fileB, 7),
      },
    ];

    expect(sanitizeZipEntryName('..\\..\\foo/bar.pdf')).toBe('foo/bar.pdf');
    const predicted = computeStoreZipSize(entries);
    const { totalSize, stream } = createStoreZipStream(entries);
    expect(totalSize).toBe(predicted);

    const zipBytes = await collectStream(stream);
    expect(zipBytes.byteLength).toBe(predicted);

    const dv = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
    // Local file header signature at offset 0
    expect(dv.getUint32(0, true)).toBe(0x04034b50);
    // End of Central Directory signature at offset (len - 22)
    const eocdOffset = zipBytes.byteLength - 22;
    expect(dv.getUint32(eocdOffset, true)).toBe(0x06054b50);
    expect(dv.getUint16(eocdOffset + 10, true)).toBe(2); // 2 entries

    // Verify Central Directory entry CRCs & deduplicated names
    const cdOffset = dv.getUint32(eocdOffset + 16, true);
    expect(dv.getUint32(cdOffset, true)).toBe(0x02014b50);
    expect(dv.getUint32(cdOffset + 16, true)).toBe(updateCrc32(0, fileA));
    const nameLen0 = dv.getUint16(cdOffset + 28, true);
    const name0 = new TextDecoder().decode(zipBytes.subarray(cdOffset + 46, cdOffset + 46 + nameLen0));
    expect(name0).toBe('unsafe/plan.txt');

    const cdOffset1 = cdOffset + 46 + nameLen0;
    expect(dv.getUint32(cdOffset1, true)).toBe(0x02014b50);
    expect(dv.getUint32(cdOffset1 + 16, true)).toBe(updateCrc32(0, fileB));
    const nameLen1 = dv.getUint16(cdOffset1 + 28, true);
    const name1 = new TextDecoder().decode(
      zipBytes.subarray(cdOffset1 + 46, cdOffset1 + 46 + nameLen1),
    );
    expect(name1).toBe('unsafe/plan (2).txt');
  });
});
