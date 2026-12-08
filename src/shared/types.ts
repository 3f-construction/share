import { z } from 'zod';
import {
  AES_GCM_IV_BYTES,
  AES_GCM_TAG_BYTES,
  CRYPTO_FRAME_PLAINTEXT_BYTES,
  DEFAULT_MAX_SHARE_BYTES,
  MAX_FILES_PER_SHARE,
  MAX_RECIPIENTS_PER_SHARE,
  SHARE_KEY_BYTES,
  SHARE_SALT_BYTES,
} from './constants';
import { fromBase64Url } from './crypto-format';

const MAX_CHUNKS_PER_SHARE =
  Math.ceil(DEFAULT_MAX_SHARE_BYTES / CRYPTO_FRAME_PLAINTEXT_BYTES) + MAX_FILES_PER_SHARE;
const MAX_CIPHERTEXT_BYTES_PER_SHARE =
  DEFAULT_MAX_SHARE_BYTES + MAX_CHUNKS_PER_SHARE * AES_GCM_TAG_BYTES;

const SAFE_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const STRICT_EMAIL_LOCAL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$/;
const STRICT_DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function base64UrlOfExactLength(expectedBytes: number, label: string) {
  const maxEncodedLen = Math.ceil((expectedBytes * 4) / 3);
  return z
    .string()
    .max(maxEncodedLen)
    .refine(
      (val) => {
        try {
          return fromBase64Url(val).byteLength === expectedBytes;
        } catch {
          return false;
        }
      },
      { message: `${label} must be valid canonical base64url encoding ${expectedBytes} bytes` },
    );
}

function validBase64Url(minBytes: number, maxBytes: number, label: string) {
  const maxEncodedLen = Math.ceil((maxBytes * 4) / 3);
  return z
    .string()
    .max(maxEncodedLen)
    .refine(
      (val) => {
        try {
          const len = fromBase64Url(val).byteLength;
          return len >= minBytes && len <= maxBytes;
        } catch {
          return false;
        }
      },
      {
        message: `${label} must be valid canonical base64url between ${minBytes} and ${maxBytes} bytes`,
      },
    );
}

export const AccessModeSchema = z.enum([
  'unprotected',
  'password',
  'email_otp',
  'email_otp_and_password',
]);
export type AccessMode = z.infer<typeof AccessModeSchema>;

export const ShareStatusSchema = z.enum([
  'uploading',
  'active',
  'exhausted',
  'expired',
  'revoked',
  'locked',
  'abandoned',
]);
export type ShareStatus = z.infer<typeof ShareStatusSchema>;

export const StrictEmailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3)
  .max(254)
  .refine(
    (val) => {
      const parts = val.split('@');
      if (parts.length !== 2) return false;
      const [local, domain] = parts;
      if (!local || !domain) return false;
      if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
      return STRICT_EMAIL_LOCAL_RE.test(local) && STRICT_DOMAIN_RE.test(domain);
    },
    { message: 'Must be a valid email address' },
  );

export const RecipientInputSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3)
  .max(254)
  .refine(
    (val) => {
      if (val.startsWith('@')) {
        return STRICT_DOMAIN_RE.test(val.slice(1));
      }
      return StrictEmailSchema.safeParse(val).success;
    },
    { message: 'Must be a valid email address or @domain.com rule' },
  );

export const CreateShareRequestSchema = z
  .object({
    accessMode: AccessModeSchema,
    expiresInSeconds: z.number().int().min(300).max(30 * 24 * 60 * 60),
    maxDownloads: z.number().int().min(1).max(1000).nullable(),
    shareSaltB64: base64UrlOfExactLength(SHARE_SALT_BYTES, 'shareSaltB64'),
    passwordVerifierB64: base64UrlOfExactLength(SHARE_KEY_BYTES, 'passwordVerifierB64').optional(),
    recipients: z.array(RecipientInputSchema).max(MAX_RECIPIENTS_PER_SHARE).optional(),
    senderLabel: z.string().trim().max(120).optional(),
    notifyOnDownload: z.boolean().optional().default(false),
    files: z
      .array(
        z.object({
          fileIndex: z.number().int().min(0).max(MAX_FILES_PER_SHARE - 1),
          expectedCiphertextSize: z
            .number()
            .int()
            .min(AES_GCM_TAG_BYTES)
            .max(MAX_CIPHERTEXT_BYTES_PER_SHARE),
          chunkCount: z.number().int().min(1).max(MAX_CHUNKS_PER_SHARE),
        }),
      )
      .min(1)
      .max(MAX_FILES_PER_SHARE),
  })
  .superRefine((data, ctx) => {
    const needsPassword =
      data.accessMode === 'password' || data.accessMode === 'email_otp_and_password';
    const needsEmail =
      data.accessMode === 'email_otp' || data.accessMode === 'email_otp_and_password';

    if (needsPassword && !data.passwordVerifierB64) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['passwordVerifierB64'],
        message: 'passwordVerifierB64 is required for password-protected shares',
      });
    }
    if (!needsPassword && data.passwordVerifierB64) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['passwordVerifierB64'],
        message: 'passwordVerifierB64 is not allowed when password protection is disabled',
      });
    }
    if (needsEmail && (!data.recipients || data.recipients.length === 0)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['recipients'],
        message: 'At least one recipient email or @domain rule is required for email-gated shares',
      });
    }
    if (!needsEmail && data.recipients && data.recipients.length > 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['recipients'],
        message: 'recipients are only allowed for email-gated shares',
      });
    }

    // Require contiguous unique file indices: 0, 1, ..., N-1
    const sortedIndices = [...data.files.map((f) => f.fileIndex)].sort((a, b) => a - b);
    for (let i = 0; i < sortedIndices.length; i++) {
      if (sortedIndices[i] !== i) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['files'],
          message: 'files must have unique contiguous fileIndex values starting at 0',
        });
        break;
      }
    }

    // Validate aggregate ciphertext size and per-file chunkCount consistency
    let totalCiphertext = 0;
    for (let i = 0; i < data.files.length; i++) {
      const f = data.files[i]!;
      const minSize =
        f.chunkCount === 1
          ? AES_GCM_TAG_BYTES
          : (f.chunkCount - 1) * (CRYPTO_FRAME_PLAINTEXT_BYTES + AES_GCM_TAG_BYTES) +
            1 +
            AES_GCM_TAG_BYTES;
      const maxSize = f.chunkCount * (CRYPTO_FRAME_PLAINTEXT_BYTES + AES_GCM_TAG_BYTES);
      if (f.expectedCiphertextSize < minSize || f.expectedCiphertextSize > maxSize) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['files', i, 'expectedCiphertextSize'],
          message: 'expectedCiphertextSize is inconsistent with chunkCount',
        });
      }
      totalCiphertext += f.expectedCiphertextSize;
    }
    if (totalCiphertext > MAX_CIPHERTEXT_BYTES_PER_SHARE) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['files'],
        message: 'Total share size exceeds the 1 GiB limit',
      });
    }
  });
export type CreateShareRequest = z.infer<typeof CreateShareRequestSchema>;

export const FinalizeShareRequestSchema = z.object({
  manifestIvB64: base64UrlOfExactLength(AES_GCM_IV_BYTES, 'manifestIvB64'),
  manifestCiphertextB64: validBase64Url(16, 384_000, 'manifestCiphertextB64'),
  files: z
    .array(
      z.object({
        fileId: z.string().regex(SAFE_ID_RE, 'Invalid fileId'),
        uploadId: z.string().min(1).max(512),
        ciphertextSize: z
          .number()
          .int()
          .min(AES_GCM_TAG_BYTES)
          .max(MAX_CIPHERTEXT_BYTES_PER_SHARE),
        chunkCount: z.number().int().min(1).max(MAX_CHUNKS_PER_SHARE),
        parts: z
          .array(
            z.object({
              partNumber: z.number().int().min(1).max(10_000),
              etag: z.string().min(1).max(256),
            }),
          )
          .min(1)
          .max(10_000)
          .refine(
            (parts) => new Set(parts.map((p) => p.partNumber)).size === parts.length,
            { message: 'partNumber values must be unique' },
          ),
      }),
    )
    .min(1)
    .max(MAX_FILES_PER_SHARE)
    .refine(
      (files) => new Set(files.map((f) => f.fileId)).size === files.length,
      { message: 'fileId values must be unique' },
    ),
  notifyRecipients: z
    .object({
      enabled: z.boolean(),
      shareUrl: z
        .string()
        .max(2048)
        .refine(
          (val) => {
            try {
              const parsed = new URL(val);
              if (parsed.protocol === 'https:') return true;
              return (
                parsed.protocol === 'http:' &&
                (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')
              );
            } catch {
              return false;
            }
          },
          { message: 'shareUrl must be a valid https URL' },
        )
        .optional(),
      emails: z.array(StrictEmailSchema).max(MAX_RECIPIENTS_PER_SHARE).optional(),
    })
    .optional(),
});
export type FinalizeShareRequest = z.infer<typeof FinalizeShareRequestSchema>;

export const PatchShareRequestSchema = z.object({
  expiresAt: z
    .number()
    .int()
    .min(1_700_000_000)
    .max(4_102_444_800) // Year 2100 ceiling
    .optional(),
  notifyOnDownload: z.boolean().optional(),
  senderLabel: z.string().trim().max(120).nullable().optional(),
  unlock: z.boolean().optional(),
});
export type PatchShareRequest = z.infer<typeof PatchShareRequestSchema>;

export interface EncryptedManifestFile {
  index: number;
  id: string;
  name: string;
  mimeType: string;
  plaintextSize: number;
  ciphertextSize: number;
  chunkCount: number;
  noncePrefixB64: string;
  isZipBundle?: boolean;
}

export interface EncryptedManifest {
  version: 1;
  title?: string;
  note?: string;
  createdAt: string;
  frameSize: number;
  files: EncryptedManifestFile[];
}

export interface PublicShareInfo {
  id: string;
  status: ShareStatus;
  accessMode: AccessMode;
  requiresPassword: boolean;
  requiresEmailOtp: boolean;
  emailVerified: boolean;
  expiresAt: number;
  isOneClick: boolean;
  downloadsRemaining: number | null;
  fileCount: number;
  totalCiphertextBytes: number;
  cryptoVersion: number;
  shareSaltB64: string;
  turnstileSiteKey: string | null;
}

export interface AuthUser {
  id: string;
  email: string;
  domain: string;
  firstName: string | null;
  lastName: string | null;
}

export interface AuthMeResponse {
  authenticated: boolean;
  user: AuthUser | null;
  config: {
    appName: string;
    appUrl: string;
    allowedDomains: string[];
    maxShareBytes: number;
    maxExpiryDays: number;
    defaultOneClickExpiryDays: number;
    turnstileSiteKey: string | null;
  };
}
