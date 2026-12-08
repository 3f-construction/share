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

export async function completeEncryptedMultipartUpload(
  env: Pick<Env, 'FILES_BUCKET'>,
  objectKey: string,
  uploadId: string,
  parts: R2UploadedPart[],
): Promise<R2Object> {
  const sorted = [...parts].sort((a, b) => a.partNumber - b.partNumber);
  const multipart = env.FILES_BUCKET.resumeMultipartUpload(objectKey, uploadId);
  return multipart.complete(sorted);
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
