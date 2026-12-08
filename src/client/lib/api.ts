import type { AuthMeResponse, PublicShareInfo } from '../../shared/types';

export interface OwnerShareSummary {
  id: string;
  status: string;
  createdAt: number;
  finalizedAt: number | null;
  expiresAt: number;
  revokedAt: number | null;
  maxDownloads: number | null;
  downloadsUsed: number;
  lastDownloadedAt: number | null;
  accessMode: string;
  senderLabel: string | null;
  fileCount: number;
  totalCiphertextBytes: number;
  notifyOnDownload: boolean;
}

export interface OwnerShareDetail {
  share: OwnerShareSummary;
  recipients: Array<{ matchType: string; maskedHint: string | null }>;
  auditLogs: Array<{
    id: number;
    actorType: string;
    event: string;
    meta: Record<string, unknown> | null;
    createdAt: number;
  }>;
}

export interface GrantResponse {
  grantExpiresAt: number;
  manifestIvB64: string;
  manifestCiphertextB64: string;
  files: Array<{
    id: string;
    fileIndex: number;
    ciphertextSize: number;
    chunkCount: number;
  }>;
}

export class ApiError extends Error {
  status: number;
  data: Record<string, unknown>;

  constructor(status: number, message: string, data: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

async function parseResponse<T>(res: Response): Promise<T> {
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    const message =
      typeof data.error === 'string' ? data.error : `Request failed (${res.status})`;
    throw new ApiError(res.status, message, data);
  }
  return data as T;
}

export async function fetchAuthMe(): Promise<AuthMeResponse> {
  const res = await fetch('/api/auth/me', { credentials: 'same-origin' });
  return parseResponse<AuthMeResponse>(res);
}

export async function postLogout(): Promise<void> {
  const res = await fetch('/api/auth/logout', {
    method: 'POST',
    credentials: 'same-origin',
  });
  await parseResponse<{ ok: boolean }>(res);
}

export async function fetchMyShares(status?: string): Promise<OwnerShareSummary[]> {
  const qs = status && status !== 'all' ? `?status=${encodeURIComponent(status)}` : '';
  const res = await fetch(`/api/shares${qs}`, { credentials: 'same-origin' });
  const data = await parseResponse<{ shares: OwnerShareSummary[] }>(res);
  return data.shares;
}

export async function fetchShareDetail(shareId: string): Promise<OwnerShareDetail> {
  const res = await fetch(`/api/shares/${encodeURIComponent(shareId)}`, {
    credentials: 'same-origin',
  });
  return parseResponse<OwnerShareDetail>(res);
}

export async function patchShare(
  shareId: string,
  payload: {
    expiresAt?: number;
    notifyOnDownload?: boolean;
    senderLabel?: string | null;
    unlock?: boolean;
  },
): Promise<void> {
  const res = await fetch(`/api/shares/${encodeURIComponent(shareId)}`, {
    method: 'PATCH',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  await parseResponse(res);
}

export async function revokeShare(shareId: string): Promise<void> {
  const res = await fetch(`/api/shares/${encodeURIComponent(shareId)}`, {
    method: 'DELETE',
    credentials: 'same-origin',
  });
  await parseResponse(res);
}

export async function fetchPublicShareInfo(shareId: string): Promise<PublicShareInfo> {
  const res = await fetch(`/api/public/shares/${encodeURIComponent(shareId)}/info`, {
    credentials: 'same-origin',
  });
  return parseResponse<PublicShareInfo>(res);
}

export async function requestOtpCode(
  shareId: string,
  email: string,
  turnstileToken?: string,
): Promise<{ sent: boolean; message: string }> {
  const res = await fetch(`/api/public/shares/${encodeURIComponent(shareId)}/otp/request`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, turnstileToken }),
  });
  return parseResponse<{ sent: boolean; message: string }>(res);
}

export async function verifyOtpCode(
  shareId: string,
  email: string,
  code: string,
): Promise<{ verified: boolean; maskedEmail: string }> {
  const res = await fetch(`/api/public/shares/${encodeURIComponent(shareId)}/otp/verify`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, code }),
  });
  return parseResponse<{ verified: boolean; maskedEmail: string }>(res);
}

export async function requestDownloadGrant(
  shareId: string,
  params: { authKeyB64?: string; turnstileToken?: string },
): Promise<GrantResponse> {
  const res = await fetch(`/api/public/shares/${encodeURIComponent(shareId)}/grant`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return parseResponse<GrantResponse>(res);
}

export async function markDownloadComplete(
  shareId: string,
): Promise<{ ok: boolean; burned?: boolean }> {
  const res = await fetch(`/api/public/shares/${encodeURIComponent(shareId)}/complete`, {
    method: 'POST',
    credentials: 'same-origin',
  });
  return parseResponse<{ ok: boolean; burned?: boolean }>(res);
}
