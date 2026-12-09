import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Check,
  Clock,
  Copy,
  Download,
  FileInput,
  Flame,
  KeyRound,
  Loader2,
  Mail,
  PlusCircle,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Unlock,
  UploadCloud,
  X,
} from 'lucide-react';
import type { OwnerFileRequestDetail, OwnerFileRequestSummary } from '../../shared/types';
import { FileRequestDetailModal } from '../components/FileRequestDetailModal';
import {
  fetchFileRequestDetail,
  fetchMyFileRequests,
  fetchMyShares,
  fetchShareDetail,
  patchShare,
  revokeFileRequest,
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
  initialSection?: 'shares' | 'requests';
  onNewShare: () => void;
  onNewRequest: () => void;
}

type ShareFilterTab = 'all' | 'active' | 'exhausted' | 'locked' | 'expired' | 'revoked';
type RequestFilterTab = 'all' | 'pending' | 'fulfilled' | 'burned' | 'expired' | 'revoked';

export function DashboardPage({
  maxExpiryDays,
  initialSection = 'shares',
  onNewShare,
  onNewRequest,
}: DashboardPageProps) {
  const [section, setSection] = useState<'shares' | 'requests'>(initialSection);
  const [shareFilter, setShareFilter] = useState<ShareFilterTab>('all');
  const [requestFilter, setRequestFilter] = useState<RequestFilterTab>('all');

  const [shares, setShares] = useState<OwnerShareSummary[]>([]);
  const [requests, setRequests] = useState<OwnerFileRequestSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [copiedRequestId, setCopiedRequestId] = useState<string | null>(null);

  const [shareDetail, setShareDetail] = useState<OwnerShareDetail | null>(null);
  const [shareDetailLoading, setShareDetailLoading] = useState(false);

  const [requestDetail, setRequestDetail] = useState<OwnerFileRequestDetail | null>(null);
  const [requestDetailLoading, setRequestDetailLoading] = useState(false);

  useEffect(() => {
    setSection(initialSection);
  }, [initialSection]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [shareList, requestList] = await Promise.all([
        fetchMyShares('all'),
        fetchMyFileRequests(),
      ]);
      setShares(shareList);
      setRequests(requestList);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard data');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (!shareDetail && !shareDetailLoading) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setShareDetail(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [shareDetail, shareDetailLoading]);

  const visibleShares =
    shareFilter === 'all' ? shares : shares.filter((s) => s.status === shareFilter);

  const visibleRequests =
    requestFilter === 'all'
      ? requests
      : requests.filter((r) =>
          requestFilter === 'pending'
            ? r.status === 'pending' || r.status === 'uploading'
            : r.status === requestFilter,
        );

  const fulfilledCount = requests.filter((r) => r.status === 'fulfilled').length;

  const handleRevokeShare = async (share: OwnerShareSummary) => {
    const label = share.senderLabel || share.id;
    const actionWord =
      share.status === 'uploading' ? 'abort and clean up' : 'permanently revoke and delete';
    if (!window.confirm(`Are you sure you want to ${actionWord} encrypted files for "${label}"?`)) {
      return;
    }
    setBusyId(share.id);
    try {
      await revokeShare(share.id);
      if (shareDetail?.share.id === share.id) setShareDetail(null);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revoke failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleUnlockShare = async (share: OwnerShareSummary) => {
    setBusyId(share.id);
    try {
      await patchShare(share.id, { unlock: true });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unlock failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleExtendShare = async (share: OwnerShareSummary) => {
    setBusyId(share.id);
    try {
      const hardMax = share.createdAt + maxExpiryDays * 86400;
      const nextExpiry = Math.min(hardMax, share.expiresAt + 7 * 86400);
      await patchShare(share.id, { expiresAt: nextExpiry });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to extend expiration');
    } finally {
      setBusyId(null);
    }
  };

  const openShareDetail = async (shareId: string) => {
    setShareDetailLoading(true);
    try {
      const data = await fetchShareDetail(shareId);
      setShareDetail(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load activity');
    } finally {
      setShareDetailLoading(false);
    }
  };

  const openRequestDetail = async (requestId: string) => {
    setRequestDetailLoading(true);
    try {
      const data = await fetchFileRequestDetail(requestId);
      setRequestDetail(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load file request details');
    } finally {
      setRequestDetailLoading(false);
    }
  };

  const refreshRequestDetail = async () => {
    await loadAll();
    if (requestDetail) {
      try {
        const updated = await fetchFileRequestDetail(requestDetail.request.id);
        setRequestDetail(updated);
      } catch {
        setRequestDetail(null);
      }
    }
  };

  const handleCopyRequestUrl = async (req: OwnerFileRequestSummary) => {
    try {
      await navigator.clipboard.writeText(req.requestUrl);
      setCopiedRequestId(req.id);
      setTimeout(() => setCopiedRequestId((cur) => (cur === req.id ? null : cur)), 2500);
    } catch {
      setError('Clipboard unavailable. Open Details to copy the link manually.');
    }
  };

  const handleRevokeRequest = async (req: OwnerFileRequestSummary) => {
    const actionWord =
      req.status === 'fulfilled'
        ? 'permanently delete received files and close'
        : 'permanently revoke';
    if (!window.confirm(`Are you sure you want to ${actionWord} request "${req.title}"?`)) {
      return;
    }
    setBusyId(req.id);
    try {
      await revokeFileRequest(req.id);
      if (requestDetail?.request.id === req.id) setRequestDetail(null);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke file request');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="bg-[var(--color-stone-bg)] py-8 sm:py-10">
      <div className="mx-auto max-w-5xl px-4 sm:px-6 lg:px-8">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-[var(--color-ink)] sm:text-3xl">
              My Shares &amp; Requests
            </h1>
            <p className="mt-1 text-sm text-[var(--color-ink-muted)]">
              Manage outgoing encrypted transfers and incoming 3rd-party file requests.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void loadAll()}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[var(--color-stone-border)] bg-white px-3.5 py-2 text-xs font-semibold text-[var(--color-ink)] hover:bg-[var(--color-stone-bg)]"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={onNewRequest}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[var(--color-stone-border)] bg-white px-3.5 py-2 text-xs font-semibold text-[var(--color-ink)] hover:bg-[var(--color-stone-bg)]"
            >
              <FileInput className="h-3.5 w-3.5 text-[var(--color-brand-dark)]" />
              <span>Request Files</span>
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

        {/* Section switcher: Sent Shares vs File Requests */}
        <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-b border-[var(--color-stone-border)] pb-3">
          <div className="inline-flex rounded-xl border border-[var(--color-stone-border)] bg-white p-1">
            <button
              type="button"
              onClick={() => setSection('shares')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold transition ${
                section === 'shares'
                  ? 'bg-[var(--color-ink)] text-white'
                  : 'text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]'
              }`}
            >
              <UploadCloud className="h-3.5 w-3.5" />
              <span>Sent Shares ({shares.length})</span>
            </button>
            <button
              type="button"
              onClick={() => setSection('requests')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold transition ${
                section === 'requests'
                  ? 'bg-[var(--color-ink)] text-white'
                  : 'text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]'
              }`}
            >
              <FileInput className="h-3.5 w-3.5" />
              <span>File Requests ({requests.length})</span>
              {fulfilledCount > 0 && (
                <span
                  className={`ml-1 rounded-full px-2 py-0.5 text-[10px] font-bold ${
                    section === 'requests'
                      ? 'bg-[var(--color-brand)] text-white'
                      : 'bg-emerald-100 text-emerald-800'
                  }`}
                >
                  {fulfilledCount} ready
                </span>
              )}
            </button>
          </div>

          {section === 'shares' ? (
            <div className="flex flex-wrap gap-1.5">
              {(['all', 'active', 'exhausted', 'locked', 'expired', 'revoked'] as const).map(
                (tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setShareFilter(tab)}
                    className={`rounded-lg px-3 py-1.5 text-xs font-semibold capitalize transition ${
                      shareFilter === tab
                        ? 'bg-[var(--color-ink)] text-white'
                        : 'border border-[var(--color-stone-border)] bg-white text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]'
                    }`}
                  >
                    {tab === 'exhausted' ? 'Burned' : tab}
                  </button>
                ),
              )}
            </div>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {(['all', 'pending', 'fulfilled', 'burned', 'expired', 'revoked'] as const).map(
                (tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setRequestFilter(tab)}
                    className={`rounded-lg px-3 py-1.5 text-xs font-semibold capitalize transition ${
                      requestFilter === tab
                        ? 'bg-[var(--color-ink)] text-white'
                        : 'border border-[var(--color-stone-border)] bg-white text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]'
                    }`}
                  >
                    {tab === 'pending' ? 'Awaiting' : tab === 'fulfilled' ? 'Ready' : tab}
                  </button>
                ),
              )}
            </div>
          )}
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
        ) : section === 'shares' ? (
          visibleShares.length === 0 ? (
            <div className="mt-8 rounded-2xl border border-[var(--color-stone-border)] bg-white p-12 text-center">
              <p className="text-sm text-[var(--color-ink-muted)]">
                No shares found for this filter.
              </p>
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
                        onClick={() => void openShareDetail(share.id)}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-1.5 text-xs font-medium text-[var(--color-ink)] hover:bg-white"
                      >
                        <Activity className="h-3.5 w-3.5" />
                        <span>Activity</span>
                      </button>

                      {share.status === 'locked' && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleUnlockShare(share)}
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
                          onClick={() => void handleExtendShare(share)}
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
                          onClick={() => void handleRevokeShare(share)}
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
          )
        ) : visibleRequests.length === 0 ? (
          <div className="mt-8 rounded-2xl border border-[var(--color-stone-border)] bg-white p-12 text-center">
            <p className="text-sm text-[var(--color-ink-muted)]">
              No file requests found for this filter.
            </p>
            <button
              type="button"
              onClick={onNewRequest}
              className="mt-4 rounded-xl bg-[var(--color-brand-dark)] px-4 py-2.5 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)]"
            >
              Create your first 3rd-party file request
            </button>
          </div>
        ) : (
          <div className="mt-4 space-y-3">
            {visibleRequests.map((req) => {
              const badge = statusBadgeStyle(req.status);
              const isBusy = busyId === req.id;
              const isCopied = copiedRequestId === req.id;

              return (
                <div
                  key={req.id}
                  className="flex flex-col justify-between gap-4 rounded-2xl border border-[var(--color-stone-border)] bg-white p-4 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-display font-bold text-[var(--color-ink)]">
                        {req.title}
                      </span>
                      <span
                        className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${badge.className}`}
                      >
                        {badge.label}
                      </span>
                      {req.encryptionMode === 'e2ee_passphrase' ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-2 py-0.5 text-[11px] font-medium text-[var(--color-ink)]">
                          <KeyRound className="h-3 w-3 text-[var(--color-brand-dark)]" /> E2EE
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50/60 px-2 py-0.5 text-[11px] font-medium text-emerald-800">
                          <ShieldCheck className="h-3 w-3" /> SSE-C
                        </span>
                      )}
                      {req.burnAfterDownload && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-[var(--color-brand)]/30 bg-[var(--color-brand-tint)] px-2 py-0.5 text-[11px] font-medium text-[var(--color-brand-deep)]">
                          <Flame className="h-3 w-3" /> Burn
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--color-ink-muted)]">
                      <span className="font-mono text-[11px]">{req.id}</span>
                      {req.submitterName && (
                        <span className="font-medium text-[var(--color-ink)]">
                          From: {req.submitterName}
                        </span>
                      )}
                      {req.recipientEmail && req.status === 'pending' && (
                        <span className="inline-flex items-center gap-1">
                          <Mail className="h-3 w-3" />
                          {req.recipientEmail}
                        </span>
                      )}
                      {req.fileCount > 0 && (
                        <span>
                          {req.fileCount} file{req.fileCount === 1 ? '' : 's'} (
                          {formatBytes(req.totalBytes)})
                        </span>
                      )}
                      <span className="inline-flex items-center gap-1">
                        <Clock className="h-3 w-3" />
                        {req.status === 'pending'
                          ? `Link: ${formatDurationRemaining(req.linkExpiresAt)}`
                          : req.status === 'fulfilled' && req.retentionExpiresAt
                            ? `Retained: ${formatDurationRemaining(req.retentionExpiresAt)}`
                            : formatDateTime(req.fulfilledAt ?? req.createdAt)}
                      </span>
                    </div>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    {req.status === 'pending' && (
                      <button
                        type="button"
                        onClick={() => void handleCopyRequestUrl(req)}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-1.5 text-xs font-medium text-[var(--color-ink)] hover:bg-white"
                      >
                        {isCopied ? (
                          <Check className="h-3.5 w-3.5 text-emerald-700" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                        <span>{isCopied ? 'Copied' : 'Copy Link'}</span>
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => void openRequestDetail(req.id)}
                      className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-semibold transition ${
                        req.status === 'fulfilled'
                          ? 'bg-[var(--color-brand-dark)] text-white hover:bg-[var(--color-brand-deep)]'
                          : 'border border-[var(--color-stone-border)] bg-white text-[var(--color-ink)] hover:bg-[var(--color-stone-bg)]'
                      }`}
                    >
                      {req.status === 'fulfilled' ? (
                        <>
                          <Download className="h-3.5 w-3.5" />
                          <span>View &amp; Download</span>
                        </>
                      ) : (
                        <>
                          <Activity className="h-3.5 w-3.5" />
                          <span>{req.status === 'pending' ? 'Link / Email' : 'Details'}</span>
                        </>
                      )}
                    </button>

                    {(req.status === 'pending' ||
                      req.status === 'uploading' ||
                      req.status === 'fulfilled') && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleRevokeRequest(req)}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-red-200 bg-red-50 px-3 py-1.5 text-xs font-semibold text-red-800 hover:bg-red-100 disabled:opacity-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>{req.status === 'fulfilled' ? 'Delete' : 'Revoke'}</span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Outgoing Share Activity Modal */}
      {(shareDetail || shareDetailLoading) && (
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
                Share Activity{' '}
                {shareDetail ? `• ${shareDetail.share.senderLabel || shareDetail.share.id}` : ''}
              </h2>
              <button
                type="button"
                aria-label="Close activity dialog"
                onClick={() => setShareDetail(null)}
                className="rounded-lg p-1 text-[var(--color-ink-muted)] hover:bg-[var(--color-stone-bg)] hover:text-[var(--color-ink)]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {shareDetailLoading ? (
              <div className="py-12 text-center">
                <Loader2 className="mx-auto h-6 w-6 animate-spin text-[var(--color-brand-dark)]" />
              </div>
            ) : (
              shareDetail && (
                <div className="mt-4 space-y-4">
                  {shareDetail.recipients.length > 0 && (
                    <div className="rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-3">
                      <div className="text-[11px] font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                        Authorized Recipients (Masked)
                      </div>
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {shareDetail.recipients.map((r, i) => (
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
                      {shareDetail.auditLogs.length === 0 ? (
                        <li className="text-xs text-[var(--color-ink-muted)]">
                          No events recorded yet.
                        </li>
                      ) : (
                        shareDetail.auditLogs.map((log) => (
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

      {/* Incoming 3rd-Party File Request Detail & Download Modal */}
      {(requestDetail || requestDetailLoading) && (
        <FileRequestDetailModal
          detail={requestDetail}
          loading={requestDetailLoading}
          onClose={() => setRequestDetail(null)}
          onChanged={refreshRequestDetail}
        />
      )}
    </div>
  );
}
