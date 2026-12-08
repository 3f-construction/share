import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Clock,
  Flame,
  Loader2,
  PlusCircle,
  RefreshCw,
  Trash2,
  Unlock,
  X,
} from 'lucide-react';
import {
  fetchMyShares,
  fetchShareDetail,
  patchShare,
  revokeShare,
  type OwnerShareDetail,
  type OwnerShareSummary,
} from '../lib/api';
import {
  accessModeLabel,
  formatBytes,
  formatDateTime,
  formatDurationRemaining,
  statusBadgeStyle,
} from '../lib/format';

interface DashboardPageProps {
  maxExpiryDays: number;
  onNewShare: () => void;
}

type FilterTab = 'all' | 'active' | 'exhausted' | 'locked' | 'expired' | 'revoked';

export function DashboardPage({ maxExpiryDays, onNewShare }: DashboardPageProps) {
  const [filter, setFilter] = useState<FilterTab>('all');
  const [shares, setShares] = useState<OwnerShareSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [detail, setDetail] = useState<OwnerShareDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const loadShares = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      // Fetch full list and filter client-side by effective status so tabs match badges (fixes L6)
      const list = await fetchMyShares('all');
      setShares(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load shares');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadShares();
  }, [loadShares]);

  useEffect(() => {
    if (!detail && !detailLoading) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDetail(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [detail, detailLoading]);

  const visibleShares =
    filter === 'all' ? shares : shares.filter((s) => s.status === filter);

  const handleRevoke = async (share: OwnerShareSummary) => {
    const label = share.senderLabel || share.id;
    const actionWord = share.status === 'uploading' ? 'abort and clean up' : 'permanently revoke and delete';
    if (!window.confirm(`Are you sure you want to ${actionWord} encrypted files for "${label}"?`)) {
      return;
    }
    setBusyId(share.id);
    try {
      await revokeShare(share.id);
      if (detail?.share.id === share.id) setDetail(null);
      await loadShares();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revoke failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleUnlock = async (share: OwnerShareSummary) => {
    setBusyId(share.id);
    try {
      await patchShare(share.id, { unlock: true });
      await loadShares();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unlock failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleExtend = async (share: OwnerShareSummary) => {
    setBusyId(share.id);
    try {
      const hardMax = share.createdAt + maxExpiryDays * 86400;
      const nextExpiry = Math.min(hardMax, share.expiresAt + 7 * 86400);
      await patchShare(share.id, { expiresAt: nextExpiry });
      await loadShares();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to extend expiration');
    } finally {
      setBusyId(null);
    }
  };

  const openDetail = async (shareId: string) => {
    setDetailLoading(true);
    try {
      const data = await fetchShareDetail(shareId);
      setDetail(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load activity');
    } finally {
      setDetailLoading(false);
    }
  };

  return (
    <div className="bg-[var(--color-stone-bg)] py-8 sm:py-10">
      <div className="mx-auto max-w-5xl px-4 sm:px-6 lg:px-8">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-[var(--color-ink)] sm:text-3xl">
              My Shares
            </h1>
            <p className="mt-1 text-sm text-[var(--color-ink-muted)]">
              Monitor download activity, unlock locked shares, or immediately revoke active links.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadShares()}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[var(--color-stone-border)] bg-white px-3.5 py-2 text-xs font-semibold text-[var(--color-ink)] hover:bg-[var(--color-stone-bg)]"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={onNewShare}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl bg-[var(--color-brand-dark)] px-4 py-2 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)]"
            >
              <PlusCircle className="h-3.5 w-3.5" />
              <span>New Share</span>
            </button>
          </div>
        </div>

        <div className="mt-6 flex flex-wrap gap-2">
          {(['all', 'active', 'exhausted', 'locked', 'expired', 'revoked'] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setFilter(tab)}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold capitalize transition ${
                filter === tab
                  ? 'bg-[var(--color-ink)] text-white'
                  : 'border border-[var(--color-stone-border)] bg-white text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]'
              }`}
            >
              {tab === 'exhausted' ? 'Burned' : tab}
            </button>
          ))}
        </div>

        {error && (
          <div
            role="alert"
            className="mt-4 rounded-xl border border-red-200 bg-red-50 p-3 text-xs text-red-900"
          >
            {error}
          </div>
        )}

        {loading ? (
          <div className="mt-12 flex justify-center">
            <Loader2 className="h-6 w-6 animate-spin text-[var(--color-brand-dark)]" />
          </div>
        ) : visibleShares.length === 0 ? (
          <div className="mt-8 rounded-2xl border border-[var(--color-stone-border)] bg-white p-12 text-center">
            <p className="text-sm text-[var(--color-ink-muted)]">No shares found for this filter.</p>
            <button
              type="button"
              onClick={onNewShare}
              className="mt-4 rounded-xl bg-[var(--color-brand-dark)] px-4 py-2.5 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)]"
            >
              Create your first encrypted share
            </button>
          </div>
        ) : (
          <div className="mt-4 space-y-3">
            {visibleShares.map((share) => {
              const badge = statusBadgeStyle(share.status);
              const hardMax = share.createdAt + maxExpiryDays * 86400;
              const canExtend = share.status === 'active' && share.expiresAt < hardMax - 3600;
              const isBusy = busyId === share.id;

              return (
                <div
                  key={share.id}
                  className="flex flex-col justify-between gap-4 rounded-2xl border border-[var(--color-stone-border)] bg-white p-4 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-display font-bold text-[var(--color-ink)]">
                        {share.senderLabel || `Share ${share.id}`}
                      </span>
                      <span
                        className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${badge.className}`}
                      >
                        {badge.label}
                      </span>
                      {share.maxDownloads === 1 && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-[var(--color-brand)]/30 bg-[var(--color-brand-tint)] px-2 py-0.5 text-[11px] font-medium text-[var(--color-brand-deep)]">
                          <Flame className="h-3 w-3" /> One-Click
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--color-ink-muted)]">
                      <span className="font-mono text-[11px]">{share.id}</span>
                      <span>{accessModeLabel(share.accessMode)}</span>
                      <span>
                        {share.fileCount} file{share.fileCount === 1 ? '' : 's'} (
                        {formatBytes(share.totalCiphertextBytes)})
                      </span>
                      <span>
                        Downloads: {share.downloadsUsed} /{' '}
                        {share.maxDownloads === null ? '∞' : share.maxDownloads}
                      </span>
                      <span className="inline-flex items-center gap-1">
                        <Clock className="h-3 w-3" />
                        {share.status === 'active' || share.status === 'locked'
                          ? formatDurationRemaining(share.expiresAt)
                          : formatDateTime(share.expiresAt)}
                      </span>
                    </div>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void openDetail(share.id)}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-1.5 text-xs font-medium text-[var(--color-ink)] hover:bg-white"
                    >
                      <Activity className="h-3.5 w-3.5" />
                      <span>Activity</span>
                    </button>

                    {share.status === 'locked' && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleUnlock(share)}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-900 hover:bg-amber-100 disabled:opacity-50"
                      >
                        <Unlock className="h-3.5 w-3.5" />
                        <span>Unlock</span>
                      </button>
                    )}

                    {canExtend && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleExtend(share)}
                        className="rounded-xl border border-[var(--color-stone-border)] bg-white px-3 py-1.5 text-xs font-medium text-[var(--color-ink)] hover:bg-[var(--color-stone-bg)] disabled:opacity-50"
                      >
                        +7d
                      </button>
                    )}

                    {(share.status === 'active' ||
                      share.status === 'locked' ||
                      share.status === 'uploading') && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleRevoke(share)}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-red-200 bg-red-50 px-3 py-1.5 text-xs font-semibold text-red-800 hover:bg-red-100 disabled:opacity-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>{share.status === 'uploading' ? 'Abort' : 'Revoke'}</span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {(detail || detailLoading) && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="activity-dialog-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-[var(--color-ink)]/70 p-4 backdrop-blur-sm"
        >
          <div className="w-full max-w-lg rounded-2xl border border-[var(--color-stone-border)] bg-white p-6 shadow-2xl">
            <div className="flex items-center justify-between">
              <h2
                id="activity-dialog-title"
                className="font-display text-base font-bold text-[var(--color-ink)]"
              >
                Share Activity {detail ? `• ${detail.share.senderLabel || detail.share.id}` : ''}
              </h2>
              <button
                type="button"
                aria-label="Close activity dialog"
                onClick={() => setDetail(null)}
                className="rounded-lg p-1 text-[var(--color-ink-muted)] hover:bg-[var(--color-stone-bg)] hover:text-[var(--color-ink)]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {detailLoading ? (
              <div className="py-12 text-center">
                <Loader2 className="mx-auto h-6 w-6 animate-spin text-[var(--color-brand-dark)]" />
              </div>
            ) : (
              detail && (
                <div className="mt-4 space-y-4">
                  {detail.recipients.length > 0 && (
                    <div className="rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-3">
                      <div className="text-[11px] font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                        Authorized Recipients (Masked)
                      </div>
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {detail.recipients.map((r, i) => (
                          <span
                            key={i}
                            className="rounded-full border border-[var(--color-stone-border)] bg-white px-2.5 py-0.5 text-xs text-[var(--color-ink)]"
                          >
                            {r.maskedHint || r.matchType}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  <div>
                    <div className="text-[11px] font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                      Audit Events
                    </div>
                    <ul className="mt-2 max-h-64 space-y-2 overflow-y-auto pr-1">
                      {detail.auditLogs.length === 0 ? (
                        <li className="text-xs text-[var(--color-ink-muted)]">
                          No events recorded yet.
                        </li>
                      ) : (
                        detail.auditLogs.map((log) => (
                          <li
                            key={log.id}
                            className="flex items-center justify-between rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2 text-xs"
                          >
                            <span className="font-mono font-medium text-[var(--color-ink)]">
                              {log.event}
                            </span>
                            <span className="text-[11px] text-[var(--color-ink-muted)]">
                              {formatDateTime(log.createdAt)}
                            </span>
                          </li>
                        ))
                      )}
                    </ul>
                  </div>
                </div>
              )
            )}
          </div>
        </div>
      )}
    </div>
  );
}
