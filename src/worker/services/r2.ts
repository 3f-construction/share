import type { Env } from '../env';
import { deriveR2SsecKey } from './crypto';

let warnedMissingSsec = false;

export async function getShareSsecKey(
  env: Pick<Env, 'R2_SSEC_MASTER_KEY'>,
  shareId: string,
): Promise<ArrayBuffer | undefined> {
  if (!env.R2_SSEC_MASTER_KEY) {
    if (!warnedMissingSsec) {
      warnedMissingSsec = true;
      console.warn(
        'R2_SSEC_MASTER_KEY is not configured; falling back to default R2 encryption at rest (Layer 1 E2EE + Layer 3 R2 AES-256). Set R2_SSEC_MASTER_KEY in production.',
      );
    }
    return undefined;
  }
  return deriveR2SsecKey(env.R2_SSEC_MASTER_KEY, shareId);
}

export function buildR2ObjectKey(shareId: string, fileId: string): string {
  return `v1/${shareId}/${fileId}.enc`;
}

export function buildRequestR2ObjectKey(requestId: string, fileId: string): string {
  return `req/v1/${requestId}/${fileId}`;
}

/**
 * Domain-separated SSE-C scope for file requests so keys never collide with outgoing share IDs.
 */
export function requestSsecScope(requestId: string): string {
  return `req:${requestId}`;
}

export async function createEncryptedMultipartUpload(
  env: Pick<Env, 'FILES_BUCKET' | 'R2_SSEC_MASTER_KEY'>,
  shareId: string,
  objectKey: string,
): Promise<R2MultipartUpload> {
  const ssecKey = await getShareSsecKey(env, shareId);
  const options: R2MultipartOptions = {
    httpMetadata: {
      contentType: 'application/octet-stream',
      cacheControl: 'no-store',
    },
    ...(ssecKey ? { ssecKey } : {}),
  };
  return env.FILES_BUCKET.createMultipartUpload(objectKey, options);
}

export async function uploadEncryptedPart(
  env: Pick<Env, 'FILES_BUCKET' | 'R2_SSEC_MASTER_KEY'>,
  shareId: string,
  objectKey: string,
  uploadId: string,
  partNumber: number,
  body: ReadableStream | ArrayBuffer,
): Promise<R2UploadedPart> {
  const ssecKey = await getShareSsecKey(env, shareId);
  const multipart = env.FILES_BUCKET.resumeMultipartUpload(objectKey, uploadId);
  return multipart.uploadPart(partNumber, body, ssecKey ? { ssecKey } : undefined);
}

const COMPLETE_RETRY_DELAYS_MS = [300, 900, 2000];

function isNonRetryableCompleteError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const msg = err.message.toLowerCase();
  return (
    msg.includes('entitytoosmall') ||
    msg.includes('invalidpartorder') ||
    msg.includes('malformedxml') ||
    msg.includes('same length')
  );
}

export async function completeEncryptedMultipartUpload(
  env: Pick<Env, 'FILES_BUCKET' | 'R2_SSEC_MASTER_KEY'>,
  shareId: string,
  objectKey: string,
  uploadId: string,
  parts: R2UploadedPart[],
): Promise<R2Object> {
  const sorted = [...parts].sort((a, b) => a.partNumber - b.partNumber);
  let lastErr: unknown;

  for (let attempt = 0; attempt <= COMPLETE_RETRY_DELAYS_MS.length; attempt++) {
    try {
      const multipart = env.FILES_BUCKET.resumeMultipartUpload(objectKey, uploadId);
      return await multipart.complete(sorted);
    } catch (err) {
      lastErr = err;
      if (isNonRetryableCompleteError(err)) {
        throw err;
      }

      // If a previous attempt committed on R2 but its response dropped, verify object existence
      if (attempt > 0) {
        try {
          const existing = await getEncryptedObject(env, shareId, objectKey, {
            offset: 0,
            length: 1,
          });
          if (existing) {
            await existing.body?.cancel().catch(() => undefined);
            return existing;
          }
        } catch {
          // Object not yet committed; proceed with backoff retry
        }
      }

      const delayMs = COMPLETE_RETRY_DELAYS_MS[attempt];
      if (delayMs === undefined) {
        break;
      }
      console.warn(
        `R2 multipart.complete retry ${attempt + 1}/${COMPLETE_RETRY_DELAYS_MS.length} for ${shareId}: ${err instanceof Error ? err.message : 'unknown'}`,
      );
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }

  throw lastErr instanceof Error ? lastErr : new Error('R2 multipart complete failed');
}

export async function abortMultipartUploadSafe(
  env: Pick<Env, 'FILES_BUCKET'>,
  objectKey: string,
  uploadId: string,
): Promise<void> {
  try {
    const multipart = env.FILES_BUCKET.resumeMultipartUpload(objectKey, uploadId);
    await multipart.abort();
  } catch {
    // Upload may already be completed or aborted
  }
}

export async function getEncryptedObject(
  env: Pick<Env, 'FILES_BUCKET' | 'R2_SSEC_MASTER_KEY'>,
  shareId: string,
  objectKey: string,
  range?: R2Range,
): Promise<R2ObjectBody | null> {
  const ssecKey = await getShareSsecKey(env, shareId);
  const options: R2GetOptions = {
    ...(range ? { range } : {}),
    ...(ssecKey ? { ssecKey } : {}),
  };
  return env.FILES_BUCKET.get(objectKey, options);
}

export async function deleteShareObjects(
  env: Pick<Env, 'FILES_BUCKET'>,
  objectKeys: string[],
): Promise<void> {
  if (objectKeys.length === 0) return;
  await env.FILES_BUCKET.delete(objectKeys);
}
