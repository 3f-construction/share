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

export function DashboardPage({ maxExpiryDays, onNewShare }: DashboardPageProps) {
  const [filter, setFilter] = useState<'all' | 'active' | 'locked' | 'expired' | 'revoked'>('all');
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
      const list = await fetchMyShares(filter);
      setShares(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load shares');
    } finally {
      setLoading(false);
    }
  }, [filter]);

  useEffect(() => {
    void loadShares();
  }, [loadShares]);

  const handleRevoke = async (share: OwnerShareSummary) => {
    const label = share.senderLabel || share.id;
    if (!window.confirm(`Permanently revoke and delete encrypted files for "${label}"?`)) {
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
    <div className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">My Shares</h1>
          <p className="mt-1 text-sm text-slate-400">
            Monitor download activity, unlock locked shares, or immediately revoke active links.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadShares()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800 hover:text-white"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={onNewShare}
            className="inline-flex items-center gap-1.5 rounded-xl bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400"
          >
            <PlusCircle className="h-3.5 w-3.5" />
            <span>New Share</span>
          </button>
        </div>
      </div>

      {/* Filter tabs */}
      <div className="mt-6 flex flex-wrap gap-2">
        {(['all', 'active', 'locked', 'expired', 'revoked'] as const).map((tab) => (
          <button
            key={tab}
            type="button"
            onClick={() => setFilter(tab)}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium capitalize transition ${
              filter === tab
                ? 'bg-slate-800 text-white ring-1 ring-slate-700'
                : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
            }`}
          >
            {tab}
          </button>
        ))}
      </div>

      {error && (
        <div className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {loading ? (
        <div className="mt-12 flex justify-center">
          <Loader2 className="h-6 w-6 animate-spin text-amber-400" />
        </div>
      ) : shares.length === 0 ? (
        <div className="mt-8 rounded-2xl border border-slate-800 bg-slate-900/50 p-12 text-center">
          <p className="text-sm text-slate-300">No shares found for this filter.</p>
          <button
            type="button"
            onClick={onNewShare}
            className="mt-4 rounded-xl bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400"
          >
            Create your first encrypted share
          </button>
        </div>
      ) : (
        <div className="mt-4 space-y-3">
          {shares.map((share) => {
            const badge = statusBadgeStyle(share.status);
            const hardMax = share.createdAt + maxExpiryDays * 86400;
            const canExtend = share.status === 'active' && share.expiresAt < hardMax - 3600;
            const isBusy = busyId === share.id;

            return (
              <div
                key={share.id}
                className="flex flex-col justify-between gap-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-4 sm:flex-row sm:items-center"
              >
                <div className="min-w-0 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-white">
                      {share.senderLabel || `Share ${share.id}`}
                    </span>
                    <span
                      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium ${badge.className}`}
                    >
                      {badge.label}
                    </span>
                    {share.maxDownloads === 1 && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] text-rose-300">
                        <Flame className="h-3 w-3" /> One-Click
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
                    <span className="font-mono text-[11px] text-slate-500">{share.id}</span>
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
                    className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-slate-950 px-3 py-1.5 text-xs text-slate-300 hover:border-slate-700 hover:text-white"
                  >
                    <Activity className="h-3.5 w-3.5" />
                    <span>Activity</span>
                  </button>

                  {share.status === 'locked' && (
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleUnlock(share)}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-300 hover:bg-amber-500/25 disabled:opacity-50"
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
                      className="rounded-xl border border-slate-800 bg-slate-950 px-3 py-1.5 text-xs text-slate-300 hover:border-slate-700 hover:text-white disabled:opacity-50"
                    >
                      +7d
                    </button>
                  )}

                  {(share.status === 'active' || share.status === 'locked') && (
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleRevoke(share)}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span>Revoke</span>
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Activity & Audit Log Modal */}
      {(detail || detailLoading) && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-white">
                Share Activity {detail ? `• ${detail.share.senderLabel || detail.share.id}` : ''}
              </h2>
              <button
                type="button"
                onClick={() => setDetail(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {detailLoading ? (
              <div className="py-12 text-center">
                <Loader2 className="mx-auto h-6 w-6 animate-spin text-amber-400" />
              </div>
            ) : (
              detail && (
                <div className="mt-4 space-y-4">
                  {detail.recipients.length > 0 && (
                    <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                        Authorized Recipients (Masked)
                      </div>
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {detail.recipients.map((r, i) => (
                          <span
                            key={i}
                            className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 text-xs text-slate-300"
                          >
                            {r.maskedHint || r.matchType}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  <div>
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      Audit Events
                    </div>
                    <ul className="mt-2 max-h-64 space-y-2 overflow-y-auto pr-1">
                      {detail.auditLogs.length === 0 ? (
                        <li className="text-xs text-slate-500">No events recorded yet.</li>
                      ) : (
                        detail.auditLogs.map((log) => (
                          <li
                            key={log.id}
                            className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs"
                          >
                            <span className="font-mono text-slate-200">{log.event}</span>
                            <span className="text-[11px] text-slate-400">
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
