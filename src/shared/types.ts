import { z } from 'zod';
import { MAX_FILES_PER_SHARE, MAX_RECIPIENTS_PER_SHARE } from './constants';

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

export const RecipientInputSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3)
  .max(254)
  .refine(
    (val) => {
      // Allow either exact email (user@domain.tld) or wildcard domain (@domain.tld)
      if (val.startsWith('@')) {
        return /^@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
          val,
        );
      }
      return /^[^\s@]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
        val,
      );
    },
    { message: 'Must be a valid email address or @domain.com rule' },
  );

export const CreateShareRequestSchema = z.object({
  accessMode: AccessModeSchema,
  expiresInSeconds: z.number().int().min(300).max(30 * 24 * 60 * 60),
  maxDownloads: z.number().int().min(1).max(1000).nullable(),
  shareSaltB64: z.string().min(16).max(64),
  passwordVerifierB64: z.string().min(32).max(128).optional(),
  recipients: z.array(RecipientInputSchema).max(MAX_RECIPIENTS_PER_SHARE).optional(),
  senderLabel: z.string().trim().max(120).optional(),
  notifyOnDownload: z.boolean().optional().default(false),
  files: z
    .array(
      z.object({
        fileIndex: z.number().int().min(0).max(MAX_FILES_PER_SHARE - 1),
        expectedCiphertextSize: z.number().int().min(16),
        chunkCount: z.number().int().min(1),
      }),
    )
    .min(1)
    .max(MAX_FILES_PER_SHARE),
});
export type CreateShareRequest = z.infer<typeof CreateShareRequestSchema>;

export const FinalizeShareRequestSchema = z.object({
  manifestIvB64: z.string().min(12).max(32),
  manifestCiphertextB64: z.string().min(16).max(512_000),
  files: z
    .array(
      z.object({
        fileId: z.string().min(8).max(64),
        uploadId: z.string().min(1).max(512),
        ciphertextSize: z.number().int().min(16),
        chunkCount: z.number().int().min(1),
        parts: z
          .array(
            z.object({
              partNumber: z.number().int().min(1).max(10_000),
              etag: z.string().min(1).max(256),
            }),
          )
          .min(1),
      }),
    )
    .min(1)
    .max(MAX_FILES_PER_SHARE),
  notifyRecipients: z
    .object({
      enabled: z.boolean(),
      shareUrl: z.string().url().optional(),
      emails: z.array(z.string().email()).max(MAX_RECIPIENTS_PER_SHARE).optional(),
    })
    .optional(),
});
export type FinalizeShareRequest = z.infer<typeof FinalizeShareRequestSchema>;

export const PatchShareRequestSchema = z.object({
  expiresAt: z.number().int().optional(),
  notifyOnDownload: z.boolean().optional(),
  senderLabel: z.string().trim().max(120).nullable().optional(),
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
