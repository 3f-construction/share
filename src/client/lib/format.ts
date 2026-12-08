import type { AccessMode, ShareStatus } from '../../shared/types';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes / 1024;
  let unitIdx = 0;
  while (val >= 1024 && unitIdx < units.length - 1) {
    val /= 1024;
    unitIdx++;
  }
  return `${val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)} ${units[unitIdx]}`;
}

export function formatDurationRemaining(expiresAtSec: number): string {
  const diff = expiresAtSec - Math.floor(Date.now() / 1000);
  if (diff <= 0) return 'Expired';
  if (diff < 60) return `${diff}s left`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m left`;
  if (diff < 86400) {
    const h = Math.floor(diff / 3600);
    const m = Math.floor((diff % 3600) / 60);
    return m > 0 ? `${h}h ${m}m left` : `${h}h left`;
  }
  const d = Math.floor(diff / 86400);
  const h = Math.floor((diff % 86400) / 3600);
  return h > 0 ? `${d}d ${h}h left` : `${d}d left`;
}

export function formatDateTime(unixSec: number): string {
  return new Date(unixSec * 1000).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
}

export function accessModeLabel(mode: AccessMode | string): string {
  switch (mode) {
    case 'unprotected':
      return 'Anyone with link';
    case 'password':
      return 'Password protected';
    case 'email_otp':
      return 'Email verified';
    case 'email_otp_and_password':
      return 'Email + Password';
    default:
      return mode;
  }
}

export function statusBadgeStyle(status: ShareStatus | string): { label: string; className: string } {
  switch (status) {
    case 'active':
      return {
        label: 'Active',
        className: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
      };
    case 'exhausted':
      return {
        label: 'Downloaded (Burned)',
        className: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
      };
    case 'expired':
      return {
        label: 'Expired',
        className: 'bg-slate-500/15 text-slate-300 border-slate-600/40',
      };
    case 'revoked':
      return {
        label: 'Revoked',
        className: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
      };
    case 'locked':
      return {
        label: 'Locked',
        className: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
      };
    default:
      return {
        label: status,
        className: 'bg-slate-500/15 text-slate-300 border-slate-600/40',
      };
  }
}
