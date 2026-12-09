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

// ============================================================================
// One-Time 3rd-Party File Requests (/r/:requestId)
// ============================================================================

export const FileRequestStatusSchema = z.enum([
  'pending',
  'uploading',
  'fulfilled',
  'burned',
  'expired',
  'revoked',
]);
export type FileRequestStatus = z.infer<typeof FileRequestStatusSchema>;

export const FileRequestEncryptionModeSchema = z.enum(['r2_ssec', 'e2ee_passphrase']);
export type FileRequestEncryptionMode = z.infer<typeof FileRequestEncryptionModeSchema>;

export const FileRequestCustomMetaItemSchema = z.object({
  key: z.string().trim().min(1).max(60),
  value: z.string().trim().min(1).max(300),
});

export const FileRequestSubmissionMetadataSchema = z.object({
  company: z.string().trim().max(120).optional(),
  projectRef: z.string().trim().max(120).optional(),
  notes: z.string().trim().max(2000).optional(),
  custom: z.array(FileRequestCustomMetaItemSchema).max(15).optional(),
});
export type FileRequestSubmissionMetadata = z.infer<typeof FileRequestSubmissionMetadataSchema>;

export const CreateFileRequestSchema = z
  .object({
    title: z.string().trim().min(1, 'Title is required').max(140),
    instructions: z.string().trim().max(2000).optional(),
    recipientEmail: StrictEmailSchema.optional(),
    sendInviteEmail: z.boolean().optional().default(false),
    linkExpiresInSeconds: z.number().int().min(3600).max(30 * 24 * 60 * 60),
    retentionDays: z.number().int().min(1).max(30).default(14),
    burnAfterDownload: z.boolean().optional().default(false),
    notifyOnUpload: z.boolean().optional().default(true),
    encryptionMode: FileRequestEncryptionModeSchema.default('r2_ssec'),
    // Strict zero-knowledge ECDH P-256 keypair parameters (required iff encryptionMode === 'e2ee_passphrase')
    publicKeyJwk: z.string().min(20).max(2048).optional(),
    wrappedPrivateKeyB64: validBase64Url(32, 4096, 'wrappedPrivateKeyB64').optional(),
    privateKeyIvB64: base64UrlOfExactLength(AES_GCM_IV_BYTES, 'privateKeyIvB64').optional(),
    passphraseSaltB64: base64UrlOfExactLength(SHARE_SALT_BYTES, 'passphraseSaltB64').optional(),
  })
  .superRefine((data, ctx) => {
    if (data.sendInviteEmail && !data.recipientEmail) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['recipientEmail'],
        message: 'Recipient email is required to send an invitation email',
      });
    }
    if (data.encryptionMode === 'e2ee_passphrase') {
      if (
        !data.publicKeyJwk ||
        !data.wrappedPrivateKeyB64 ||
        !data.privateKeyIvB64 ||
        !data.passphraseSaltB64
      ) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['publicKeyJwk'],
          message: 'ECDH keypair parameters are required for passphrase E2EE requests',
        });
      } else {
        try {
          const parsed = JSON.parse(data.publicKeyJwk) as Record<string, unknown>;
          if (parsed.kty !== 'EC' || parsed.crv !== 'P-256' || typeof parsed.x !== 'string' || typeof parsed.y !== 'string' || 'd' in parsed) {
            ctx.addIssue({
              code: z.ZodIssueCode.custom,
              path: ['publicKeyJwk'],
              message: 'publicKeyJwk must be a valid P-256 public JWK without private key material',
            });
          }
        } catch {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['publicKeyJwk'],
            message: 'publicKeyJwk must be valid JSON',
          });
        }
      }
    } else if (
      data.publicKeyJwk ||
      data.wrappedPrivateKeyB64 ||
      data.privateKeyIvB64 ||
      data.passphraseSaltB64
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['encryptionMode'],
        message: 'ECDH keypair parameters are only allowed for e2ee_passphrase requests',
      });
    }
  });
export type CreateFileRequestInput = z.infer<typeof CreateFileRequestSchema>;

export const SendFileRequestInviteSchema = z.object({
  recipientEmail: StrictEmailSchema,
});

export const StartFileRequestUploadSchema = z
  .object({
    turnstileToken: z.string().max(4096).optional(),
    files: z
      .array(
        z.object({
          fileIndex: z.number().int().min(0).max(MAX_FILES_PER_SHARE - 1),
          fileName: z.string().trim().min(1).max(255).optional(),
          mimeType: z.string().trim().max(160).optional(),
          expectedSize: z.number().int().min(0).max(MAX_CIPHERTEXT_BYTES_PER_SHARE),
          chunkCount: z.number().int().min(0).max(MAX_CHUNKS_PER_SHARE).default(0),
        }),
      )
      .min(1)
      .max(MAX_FILES_PER_SHARE),
  })
  .superRefine((data, ctx) => {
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
    const total = data.files.reduce((sum, f) => sum + f.expectedSize, 0);
    if (total > MAX_CIPHERTEXT_BYTES_PER_SHARE) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['files'],
        message: 'Total upload size exceeds the 1 GiB limit',
      });
    }
  });
export type StartFileRequestUploadInput = z.infer<typeof StartFileRequestUploadSchema>;

export const FinalizeFileRequestUploadSchema = z.object({
  // Plaintext submission metadata (used for r2_ssec; for e2ee_passphrase submitterName is optional hint and full details are in encrypted manifest)
  submitterName: z.string().trim().min(1).max(120).optional(),
  fileDescription: z.string().trim().min(1).max(1000).optional(),
  metadata: FileRequestSubmissionMetadataSchema.optional(),
  // Optional E2EE envelope (required iff encryptionMode === 'e2ee_passphrase')
  ephemeralPublicKeyJwk: z.string().min(20).max(2048).optional(),
  wrappedFileKeyB64: validBase64Url(32, 128, 'wrappedFileKeyB64').optional(),
  wrappedFileKeyIvB64: base64UrlOfExactLength(AES_GCM_IV_BYTES, 'wrappedFileKeyIvB64').optional(),
  shareSaltB64: base64UrlOfExactLength(SHARE_SALT_BYTES, 'shareSaltB64').optional(),
  manifestIvB64: base64UrlOfExactLength(AES_GCM_IV_BYTES, 'manifestIvB64').optional(),
  manifestCiphertextB64: validBase64Url(16, 384_000, 'manifestCiphertextB64').optional(),
  files: z
    .array(
      z.object({
        fileId: z.string().regex(SAFE_ID_RE, 'Invalid fileId'),
        uploadId: z.string().min(1).max(512),
        actualSize: z.number().int().min(0).max(MAX_CIPHERTEXT_BYTES_PER_SHARE),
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
});
export type FinalizeFileRequestUploadInput = z.infer<typeof FinalizeFileRequestUploadSchema>;

export interface EncryptedRequestManifest {
  version: 1;
  submitterName: string;
  fileDescription: string;
  metadata?: FileRequestSubmissionMetadata;
  createdAt: string;
  frameSize: number;
  files: EncryptedManifestFile[];
}

export interface PublicFileRequestInfo {
  id: string;
  status: FileRequestStatus;
  title: string;
  instructions: string | null;
  requesterName: string;
  linkExpiresAt: number;
  maxShareBytes: number;
  encryptionMode: FileRequestEncryptionMode;
  publicKeyJwk: string | null;
  turnstileSiteKey: string | null;
}

export interface OwnerFileRequestSummary {
  id: string;
  status: FileRequestStatus;
  title: string;
  instructions: string | null;
  recipientEmail: string | null;
  encryptionMode: FileRequestEncryptionMode;
  burnAfterDownload: boolean;
  notifyOnUpload: boolean;
  createdAt: number;
  linkExpiresAt: number;
  retentionDays: number;
  retentionExpiresAt: number | null;
  fulfilledAt: number | null;
  submitterName: string | null;
  fileDescription: string | null;
  fileCount: number;
  totalBytes: number;
  downloadsUsed: number;
  lastDownloadedAt: number | null;
  requestUrl: string;
}

export interface OwnerFileRequestDetail {
  request: OwnerFileRequestSummary & {
    metadata: FileRequestSubmissionMetadata | null;
    e2ee: {
      wrappedPrivateKeyB64: string;
      privateKeyIvB64: string;
      passphraseSaltB64: string;
      ephemeralPublicKeyJwk: string | null;
      wrappedFileKeyB64: string | null;
      wrappedFileKeyIvB64: string | null;
      shareSaltB64: string | null;
      manifestIvB64: string | null;
      manifestCiphertextB64: string | null;
    } | null;
  };
  files: Array<{
    id: string;
    fileIndex: number;
    fileName: string | null;
    mimeType: string | null;
    size: number;
    chunkCount: number;
    status: string;
  }>;
  auditLogs: Array<{
    event: string;
    actorType: string;
    actorId: string | null;
    createdAt: number;
    meta: unknown;
  }>;
}
