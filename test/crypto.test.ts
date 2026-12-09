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
import { createCryptoWorkerHandler } from '../src/client/crypto/worker';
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
  it('matches all cross-repo deterministic vectors in crypto-vectors-v1.json (including 600k PBKDF2 & full stream)', async () => {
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
        fullStreamCiphertextB64: string;
        zeroByteFileCiphertextB64: string;
      };
      passwordProtected600k: {
        password: string;
        pbkdf2Iterations: number;
        authKeyB64: string;
        authVerifierHashHex: string;
        manifestCiphertextB64: string;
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
    const pt0 = fromBase64Url(vectors.unprotected.frame0PlaintextB64);
    const pt1 = fromBase64Url(vectors.unprotected.frame1PlaintextB64);

    const c0 = await encryptChunk({
      fileKey: fileKey0,
      shareId: vectors.shareId,
      fileIndex: 0,
      chunkIndex: 0,
      isLast: false,
      noncePrefix,
      plaintext: pt0,
    });
    expect(toBase64Url(c0)).toBe(vectors.unprotected.frame0CiphertextB64);

    const c1 = await encryptChunk({
      fileKey: fileKey0,
      shareId: vectors.shareId,
      fileIndex: 0,
      chunkIndex: 1,
      isLast: true,
      noncePrefix,
      plaintext: pt1,
    });
    expect(toBase64Url(c1)).toBe(vectors.unprotected.frame1CiphertextB64);

    // Full concatenated stream must decrypt cleanly with manifest's own frameSize & expectedPlaintextSize
    const fullDecrypted = await collectStream(
      streamFromBytes(fromBase64Url(vectors.unprotected.fullStreamCiphertextB64), 11).pipeThrough(
        createDecryptTransformStream({
          fileKey: fileKey0,
          shareId: vectors.shareId,
          fileIndex: 0,
          noncePrefix,
          chunkCount: vectors.manifest.files[0]!.chunkCount,
          expectedPlaintextSize: vectors.manifest.files[0]!.plaintextSize,
          frameSize: vectors.manifest.frameSize,
        }),
      ),
    );
    const expectedCombined = new Uint8Array(pt0.byteLength + pt1.byteLength);
    expectedCombined.set(pt0, 0);
    expectedCombined.set(pt1, pt0.byteLength);
    expect(fullDecrypted).toEqual(expectedCombined);

    // Zero-byte file vector
    const zeroDec = await collectStream(
      streamFromBytes(fromBase64Url(vectors.unprotected.zeroByteFileCiphertextB64), 5).pipeThrough(
        createDecryptTransformStream({
          fileKey: fileKey0,
          shareId: vectors.shareId,
          fileIndex: 0,
          noncePrefix,
          chunkCount: 1,
          expectedPlaintextSize: 0,
          frameSize: vectors.manifest.frameSize,
        }),
      ),
    );
    expect(zeroDec.byteLength).toBe(0);

    // Production 600,000-iteration PBKDF2 vector (uses default PBKDF2_ITERATIONS)
    const pwd = await deriveShareKeys({
      urlKey,
      shareSalt,
      password: vectors.passwordProtected600k.password,
    });
    expect(pwd.authKeyB64).toBe(vectors.passwordProtected600k.authKeyB64);
    expect(await sha256Hex(pwd.authKeyBytes)).toBe(
      vectors.passwordProtected600k.authVerifierHashHex,
    );

    const pwdManifest = await decryptManifest(
      pwd.metaKey,
      vectors.shareId,
      vectors.manifestIvB64,
      vectors.passwordProtected600k.manifestCiphertextB64,
    );
    expect(pwdManifest).toEqual(vectors.manifest);

    const pwdFileKey = await pwd.deriveFileKey(0);
    const p0 = await encryptChunk({
      fileKey: pwdFileKey,
      shareId: vectors.shareId,
      fileIndex: 0,
      chunkIndex: 0,
      isLast: true,
      noncePrefix,
      plaintext: fromBase64Url(vectors.passwordProtected600k.singleFramePlaintextB64),
    });
    expect(toBase64Url(p0)).toBe(vectors.passwordProtected600k.singleFrameCiphertextB64);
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
            expectedPlaintextSize: totalLen,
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

  it('rejects bit-flips, chunk reordering, truncation, trailing bytes, size mismatch, empty password, and AAD splicing', async () => {
    const shareId = 'tamperShare00001';
    const frameSize = 32;
    const urlKey = generateShareKey();
    const shareSalt = generateShareSalt();
    const noncePrefix = generateNoncePrefix();

    await expect(deriveShareKeys({ urlKey, shareSalt, password: '' })).rejects.toThrow();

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

    const fullValid = new Uint8Array(c0.byteLength + c1.byteLength);
    fullValid.set(c0, 0);
    fullValid.set(c1, c0.byteLength);

    // Declared expectedPlaintextSize mismatch must fail
    await expect(
      collectStream(
        streamFromBytes(fullValid, 20).pipeThrough(
          createDecryptTransformStream({
            fileKey,
            shareId,
            fileIndex: 0,
            noncePrefix,
            chunkCount: 2,
            expectedPlaintextSize: 999,
            frameSize,
          }),
        ),
      ),
    ).rejects.toThrow();

    // Trailing garbage bytes must fail
    const withGarbage = new Uint8Array(fullValid.byteLength + 10);
    withGarbage.set(fullValid, 0);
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
  });

  it('enforces generation isolation and strict framing rules in the crypto worker handler', async () => {
    const handle = createCryptoWorkerHandler();
    const urlKeyA = generateShareKey();
    const saltA = generateShareSalt();
    const urlKeyB = generateShareKey();
    const saltB = generateShareSalt();
    const prefix = generateNoncePrefix();

    const initA = await handle({
      id: 1,
      type: 'init',
      generationId: 1,
      urlKey: urlKeyA,
      shareSalt: saltA,
    });
    expect(initA.response.ok).toBe(true);

    const initB = await handle({
      id: 2,
      type: 'init',
      generationId: 2,
      urlKey: urlKeyB,
      shareSalt: saltB,
    });
    expect(initB.response.ok).toBe(true);

    // Stale generation 1 encryptPart must be rejected
    const stale = await handle({
      id: 3,
      type: 'encryptPart',
      generationId: 1,
      shareId: 'shareA0000000001',
      fileIndex: 0,
      startChunkIndex: 0,
      totalChunks: 1,
      noncePrefix: prefix,
      plaintextPart: new Uint8Array(16).buffer,
      frameSize: 32,
    });
    expect(stale.response.ok).toBe(false);

    // Unaligned non-final part must be rejected
    const unaligned = await handle({
      id: 4,
      type: 'encryptPart',
      generationId: 2,
      shareId: 'shareB0000000001',
      fileIndex: 0,
      startChunkIndex: 0,
      totalChunks: 2,
      noncePrefix: prefix,
      plaintextPart: new Uint8Array(20).buffer,
      frameSize: 32,
    });
    expect(unaligned.response.ok).toBe(false);

    // Overflowing totalChunks must be rejected
    const overflow = await handle({
      id: 5,
      type: 'encryptPart',
      generationId: 2,
      shareId: 'shareB0000000001',
      fileIndex: 0,
      startChunkIndex: 0,
      totalChunks: 1,
      noncePrefix: prefix,
      plaintextPart: new Uint8Array(40).buffer,
      frameSize: 32,
    });
    expect(overflow.response.ok).toBe(false);

    // Valid part succeeds and decrypts with B's keys
    const valid = await handle({
      id: 6,
      type: 'encryptPart',
      generationId: 2,
      shareId: 'shareB0000000001',
      fileIndex: 0,
      startChunkIndex: 0,
      totalChunks: 1,
      noncePrefix: prefix,
      plaintextPart: new Uint8Array([1, 2, 3, 4]).buffer,
      frameSize: 32,
    });
    expect(valid.response.ok).toBe(true);
    if (valid.response.ok && valid.response.type === 'encryptPart') {
      const keysB = await deriveShareKeys({ urlKey: urlKeyB, shareSalt: saltB });
      const dec = await decryptChunk({
        fileKey: await keysB.deriveFileKey(0),
        shareId: 'shareB0000000001',
        fileIndex: 0,
        chunkIndex: 0,
        isLast: true,
        noncePrefix: prefix,
        ciphertext: new Uint8Array(valid.response.ciphertextPart),
      });
      expect(dec).toEqual(new Uint8Array([1, 2, 3, 4]));
    }
  });

  it('validates helper utilities including surrogate-safe extension-preserving filename sanitization', () => {
    const urlKey = generateShareKey();
    expect(extractShareKeyFromHash(`#${toBase64Url(urlKey)}`)).toEqual(urlKey);
    expect(extractShareKeyFromHash('#too-short')).toBeNull();
    expect(generateStrongPassphrase()).toMatch(/^[2-9A-HJ-NP-Z]{4}(-[2-9A-HJ-NP-Z]{4}){4}$/);

    // Long name with 4-byte emoji surrogate pairs must preserve .pdf and remain well-formed URI-encodable
    const longEmojiName = `${'🏗️'.repeat(120)}.pdf`;
    const safe = sanitizeDownloadFilename(longEmojiName, 40);
    expect(safe.endsWith('.pdf')).toBe(true);
    expect(() => encodeURIComponent(safe)).not.toThrow();
    expect(Array.from(safe).length).toBeLessThanOrEqual(40);
    expect(sanitizeDownloadFilename('..')).toBe('download');
  });
});

describe('Streaming Store-ZIP builder (pull-driven backpressure & format compliance)', () => {
  it('enforces pull-driven backpressure and cancels underlying reader on abort', async () => {
    let pulls = 0;
    let sourceCancelled = false;
    const chunkBytes = 1024;
    const totalChunks = 100;

    const { stream } = createStoreZipStream([
      {
        name: 'big.bin',
        size: chunkBytes * totalChunks,
        stream: () =>
          new ReadableStream<Uint8Array>({
            pull(controller) {
              if (pulls >= totalChunks) {
                controller.close();
                return;
              }
              pulls++;
              controller.enqueue(new Uint8Array(chunkBytes));
            },
            cancel() {
              sourceCancelled = true;
            },
          }),
      },
    ]);

    const reader = stream.getReader();
    // Read local header + first 2 data chunks, then stop
    await reader.read();
    await reader.read();
    await reader.read();

    // Must NOT have buffered the whole 100-chunk source!
    expect(pulls).toBeLessThanOrEqual(4);

    await reader.cancel();
    expect(sourceCancelled).toBe(true);
  });

  it('produces exact predicted byte size, valid ZIP headers, CRC-32, and safe basename deduplication', async () => {
    const enc = new TextEncoder();
    const fileA = enc.encode('Structural drawing contents — sheet A101');
    const fileB = enc.encode('Permit revision notes — UTF-8 ✓');

    const entries = [
      {
        name: '../../V1.2/readme',
        size: fileA.byteLength,
        lastModified: Date.UTC(2026, 11, 8, 12, 0, 0),
        stream: () => streamFromBytes(fileA, 11),
      },
      {
        name: 'V1.2/readme',
        size: fileB.byteLength,
        lastModified: Date.UTC(2026, 11, 8, 12, 0, 0),
        stream: () => streamFromBytes(fileB, 7),
      },
    ];

    expect(sanitizeZipEntryName('C:\\..\\..\\CON\\bar.pdf')).toBe('_CON/bar.pdf');
    const predicted = computeStoreZipSize(entries);
    const { totalSize, stream } = createStoreZipStream(entries);
    expect(totalSize).toBe(predicted);

    const zipBytes = await collectStream(stream);
    expect(zipBytes.byteLength).toBe(predicted);

    const dv = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
    expect(dv.getUint32(0, true)).toBe(0x04034b50);
    const eocdOffset = zipBytes.byteLength - 22;
    expect(dv.getUint32(eocdOffset, true)).toBe(0x06054b50);
    expect(dv.getUint16(eocdOffset + 10, true)).toBe(2);

    const cdOffset = dv.getUint32(eocdOffset + 16, true);
    expect(dv.getUint32(cdOffset + 16, true)).toBe(updateCrc32(0, fileA));
    const nameLen0 = dv.getUint16(cdOffset + 28, true);
    const name0 = new TextDecoder().decode(zipBytes.subarray(cdOffset + 46, cdOffset + 46 + nameLen0));
    expect(name0).toBe('V1.2/readme');

    const cdOffset1 = cdOffset + 46 + nameLen0;
    const nameLen1 = dv.getUint16(cdOffset1 + 28, true);
    const name1 = new TextDecoder().decode(
      zipBytes.subarray(cdOffset1 + 46, cdOffset1 + 46 + nameLen1),
    );
    expect(name1).toBe('V1.2/readme (2)');
  });

  it('aborts decrypt stream early if decrypted plaintext exceeds expectedPlaintextSize', async () => {
    const shareId = 'overflowShare001';
    const frameSize = 32;
    const urlKey = generateShareKey();
    const shareSalt = generateShareSalt();
    const keys = await deriveShareKeys({ urlKey, shareSalt });
    const fileKey = await keys.deriveFileKey(0);
    const noncePrefix = generateNoncePrefix();

    const plaintext = new Uint8Array(96).fill(0x41);
    const c0 = await encryptChunk({
      fileKey,
      shareId,
      fileIndex: 0,
      chunkIndex: 0,
      isLast: false,
      noncePrefix,
      plaintext: plaintext.subarray(0, 32),
    });
    const c1 = await encryptChunk({
      fileKey,
      shareId,
      fileIndex: 0,
      chunkIndex: 1,
      isLast: false,
      noncePrefix,
      plaintext: plaintext.subarray(32, 64),
    });
    const c2 = await encryptChunk({
      fileKey,
      shareId,
      fileIndex: 0,
      chunkIndex: 2,
      isLast: true,
      noncePrefix,
      plaintext: plaintext.subarray(64, 96),
    });

    const fullCipher = new Uint8Array(c0.byteLength + c1.byteLength + c2.byteLength);
    fullCipher.set(c0, 0);
    fullCipher.set(c1, c0.byteLength);
    fullCipher.set(c2, c0.byteLength + c1.byteLength);

    const decryptStream = createDecryptTransformStream({
      fileKey,
      shareId,
      fileIndex: 0,
      noncePrefix,
      frameSize,
      chunkCount: 3,
      expectedPlaintextSize: 50, // forged smaller expected size
    });

    await expect(
      collectStream(streamFromBytes(fullCipher, 19).pipeThrough(decryptStream)),
    ).rejects.toThrow(/exceeded expected size/);
  });
});
