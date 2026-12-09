import { useEffect, useState } from 'react';
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileText,
  Flame,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  EncryptedManifestFile,
  EncryptedRequestManifest,
  FileRequestSubmissionMetadata,
  OwnerFileRequestDetail,
} from '../../shared/types';
import { downloadAndDecryptFile, sanitizeDownloadFilename } from '../crypto/downloader';
import type { DerivedShareKeys } from '../crypto/engine';
import { unlockRequestSubmission } from '../crypto/request-e2ee';
import { completeFileRequestDownload, sendFileRequestInvite } from '../lib/api';
import { formatBytes, formatDateTime, statusBadgeStyle } from '../lib/format';

interface FileRequestDetailModalProps {
  detail: OwnerFileRequestDetail | null;
  loading: boolean;
  onClose: () => void;
  onChanged: () => Promise<void> | void;
}

interface SaveFilePickerWindow extends Window {
  showSaveFilePicker?: (options?: {
    suggestedName?: string;
  }) => Promise<{
    createWritable(): Promise<WritableStream<Uint8Array>>;
  }>;
}

const DIRECT_BLOB_LIMIT = 50 * 1024 * 1024; // 50 MiB

export function FileRequestDetailModal({
  detail,
  loading,
  onClose,
  onChanged,
}: FileRequestDetailModalProps) {
  const [copiedLink, setCopiedLink] = useState(false);
  const [inviteEmail, setInviteEmail] = useState('');
  const [sendingInvite, setSendingInvite] = useState(false);
  const [inviteMessage, setInviteMessage] = useState<string | null>(null);
  const [inviteError, setInviteError] = useState<string | null>(null);

  // E2EE unlock state
  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [unlocking, setUnlocking] = useState(false);
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [unlockedKeys, setUnlockedKeys] = useState<DerivedShareKeys | null>(null);
  const [unlockedManifest, setUnlockedManifest] = useState<EncryptedRequestManifest | null>(null);

  // Download state
  const [downloadingFileId, setDownloadingFileId] = useState<string | null>(null);
  const [downloadProgressPct, setDownloadProgressPct] = useState<number>(0);
  const [downloadedIds, setDownloadedIds] = useState<Set<string>>(new Set());
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [burningNow, setBurningNow] = useState(false);
  const [needsManualBurnConfirm, setNeedsManualBurnConfirm] = useState(false);

  const requestId = detail?.request.id ?? null;

  // Reset per-request local state when opening a different request
  useEffect(() => {
    setCopiedLink(false);
    setInviteEmail(detail?.request.recipientEmail ?? '');
    setInviteMessage(null);
    setInviteError(null);
    setPassphrase('');
    setShowPassphrase(false);
    setUnlockError(null);
    setUnlockedKeys(null);
    setUnlockedManifest(null);
    setDownloadingFileId(null);
    setDownloadProgressPct(0);
    setDownloadedIds(new Set());
    setDownloadError(null);
    setBurningNow(false);
    setNeedsManualBurnConfirm(false);
  }, [requestId, detail?.request.recipientEmail]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !downloadingFileId && !burningNow) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose, downloadingFileId, burningNow]);

  const handleCopyLink = async () => {
    if (!detail) return;
    try {
      await navigator.clipboard.writeText(detail.request.requestUrl);
      setCopiedLink(true);
      setTimeout(() => setCopiedLink(false), 2500);
    } catch {
      setInviteError('Clipboard unavailable. Select and copy the link manually.');
    }
  };

  const handleSendInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail) return;
    const trimmed = inviteEmail.trim();
    if (!trimmed) {
      setInviteError('Enter a recipient email address.');
      return;
    }
    setSendingInvite(true);
    setInviteError(null);
    setInviteMessage(null);
    try {
      const res = await sendFileRequestInvite(detail.request.id, trimmed);
      setInviteMessage(`One-time upload link emailed to ${res.recipientEmail}.`);
      await onChanged();
    } catch (err) {
      setInviteError(err instanceof Error ? err.message : 'Failed to send invitation email.');
    } finally {
      setSendingInvite(false);
    }
  };

  const handleUnlockE2ee = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail?.request.e2ee) return;
    const e2ee = detail.request.e2ee;
    if (
      !e2ee.ephemeralPublicKeyJwk ||
      !e2ee.wrappedFileKeyB64 ||
      !e2ee.wrappedFileKeyIvB64 ||
      !e2ee.shareSaltB64 ||
      !e2ee.manifestIvB64 ||
      !e2ee.manifestCiphertextB64
    ) {
      setUnlockError('Encrypted submission metadata is incomplete.');
      return;
    }
    setUnlocking(true);
    setUnlockError(null);
    try {
      const res = await unlockRequestSubmission({
        passphrase,
        requestId: detail.request.id,
        wrappedPrivateKeyB64: e2ee.wrappedPrivateKeyB64,
        privateKeyIvB64: e2ee.privateKeyIvB64,
        passphraseSaltB64: e2ee.passphraseSaltB64,
        ephemeralPublicKeyJwk: e2ee.ephemeralPublicKeyJwk,
        wrappedFileKeyB64: e2ee.wrappedFileKeyB64,
        wrappedFileKeyIvB64: e2ee.wrappedFileKeyIvB64,
        shareSaltB64: e2ee.shareSaltB64,
        manifestIvB64: e2ee.manifestIvB64,
        manifestCiphertextB64: e2ee.manifestCiphertextB64,
      });

      // Reconcile untrusted 3rd-party manifest 1:1 against server-authoritative detail.files
      const readyServerFiles = detail.files.filter((sf) => sf.status === 'ready');
      const serverById = new Map(readyServerFiles.map((sf) => [sf.id, sf]));
      if (res.manifest.files.length !== readyServerFiles.length) {
        throw new Error('Encrypted manifest file count does not match server-verified upload.');
      }
      for (const mf of res.manifest.files) {
        const sf = serverById.get(mf.id);
        if (
          !sf ||
          sf.fileIndex !== mf.index ||
          sf.size !== mf.ciphertextSize ||
          sf.chunkCount !== mf.chunkCount
        ) {
          throw new Error('Encrypted manifest file metadata does not match server-verified upload.');
        }
      }

      setUnlockedKeys(res.keys);
      setUnlockedManifest(res.manifest);
    } catch (err) {
      setUnlockError(
        err instanceof Error ? err.message : 'Failed to decrypt with this passphrase.',
      );
    } finally {
      setUnlocking(false);
    }
  };

  const finalizeDownloadState = async (
    nextDownloaded: Set<string>,
    totalReadyFiles: number,
    usedNativeAnchor: boolean,
  ) => {
    if (!detail) return;
    if (!detail.request.burnAfterDownload) {
      // Non-burn request: record download receipt / counter without deleting files
      try {
        await completeFileRequestDownload(detail.request.id);
        await onChanged();
      } catch {
        // Non-fatal for audit counter
      }
      return;
    }

    if (usedNativeAnchor || needsManualBurnConfirm) {
      // Do not race a browser-managed streaming anchor download with immediate R2 deletion
      setNeedsManualBurnConfirm(true);
      return;
    }

    if (nextDownloaded.size >= totalReadyFiles) {
      setBurningNow(true);
      try {
        await completeFileRequestDownload(detail.request.id);
        await onChanged();
      } catch (err) {
        setDownloadError(
          err instanceof Error ? err.message : 'File saved, but burn confirmation failed.',
        );
      } finally {
        setBurningNow(false);
      }
    }
  };

  const handleBurnNow = async () => {
    if (!detail) return;
    setBurningNow(true);
    setDownloadError(null);
    try {
      await completeFileRequestDownload(detail.request.id);
      setNeedsManualBurnConfirm(false);
      await onChanged();
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : 'Failed to burn files.');
    } finally {
      setBurningNow(false);
    }
  };

  const handleDownloadSsecFile = async (file: OwnerFileRequestDetail['files'][number]) => {
    if (!detail) return;
    const readyCount = detail.files.filter((f) => f.status === 'ready').length;
    const streamUrl = `/api/requests/${encodeURIComponent(detail.request.id)}/files/${encodeURIComponent(file.id)}/stream`;
    const safeName = sanitizeDownloadFilename(file.fileName || `file-${file.fileIndex + 1}`);

    setDownloadingFileId(file.id);
    setDownloadProgressPct(0);
    setDownloadError(null);

    try {
      let usedNativeAnchor = false;
      const win = window as SaveFilePickerWindow;

      if (file.size > DIRECT_BLOB_LIMIT && typeof win.showSaveFilePicker === 'function') {
        let writable: WritableStream<Uint8Array> | null = null;
        try {
          const handle = await win.showSaveFilePicker({ suggestedName: safeName });
          writable = await handle.createWritable();
        } catch (err) {
          if (err instanceof DOMException && err.name === 'AbortError') {
            return;
          }
          writable = null;
        }
        if (writable) {
          const res = await fetch(streamUrl, { credentials: 'same-origin' });
          if (!res.ok || !res.body) {
            await writable.abort().catch(() => undefined);
            throw new Error(`Download failed (${res.status})`);
          }
          await res.body.pipeTo(writable);
          setDownloadProgressPct(100);
        } else {
          usedNativeAnchor = true;
          const anchor = document.createElement('a');
          anchor.href = streamUrl;
          anchor.download = safeName;
          anchor.rel = 'noopener';
          document.body.appendChild(anchor);
          anchor.click();
          anchor.remove();
        }
      } else if (file.size > DIRECT_BLOB_LIMIT) {
        // Large file without File System Access API: stream natively via browser download
        usedNativeAnchor = true;
        const anchor = document.createElement('a');
        anchor.href = streamUrl;
        anchor.download = safeName;
        anchor.rel = 'noopener';
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
      } else {
        const res = await fetch(streamUrl, { credentials: 'same-origin' });
        if (!res.ok) {
          throw new Error(`Download failed (${res.status})`);
        }
        const blob = await res.blob();
        setDownloadProgressPct(100);
        const blobUrl = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = blobUrl;
        anchor.download = safeName;
        anchor.rel = 'noopener';
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        setTimeout(() => URL.revokeObjectURL(blobUrl), 10_000);
      }

      const nextSet = new Set(downloadedIds);
      nextSet.add(file.id);
      setDownloadedIds(nextSet);
      await finalizeDownloadState(nextSet, readyCount, usedNativeAnchor);
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : 'Download failed.');
    } finally {
      setDownloadingFileId(null);
      setDownloadProgressPct(0);
    }
  };

  const handleDownloadE2eeFile = async (manifestFile: EncryptedManifestFile) => {
    if (!detail || !unlockedKeys || !unlockedManifest) return;
    const readyCount = detail.files.filter((f) => f.status === 'ready').length;
    const streamUrl = `/api/requests/${encodeURIComponent(detail.request.id)}/files/${encodeURIComponent(manifestFile.id)}/stream`;

    setDownloadingFileId(manifestFile.id);
    setDownloadProgressPct(0);
    setDownloadError(null);

    try {
      const fileKey = await unlockedKeys.deriveFileKey(manifestFile.index);
      await downloadAndDecryptFile({
        shareId: detail.request.id,
        file: manifestFile,
        fileKey,
        frameSize: unlockedManifest.frameSize,
        streamUrl,
        onProgress: (decryptedBytes) => {
          const pct =
            manifestFile.plaintextSize > 0
              ? Math.min(100, Math.round((decryptedBytes / manifestFile.plaintextSize) * 100))
              : 100;
          setDownloadProgressPct(pct);
        },
      });
      const nextSet = new Set(downloadedIds);
      nextSet.add(manifestFile.id);
      setDownloadedIds(nextSet);
      await finalizeDownloadState(nextSet, readyCount, false);
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : 'Decryption/download failed.');
    } finally {
      setDownloadingFileId(null);
      setDownloadProgressPct(0);
    }
  };

  const req = detail?.request ?? null;
  const badge = req ? statusBadgeStyle(req.status) : null;

  const isE2ee = req?.encryptionMode === 'e2ee_passphrase';
  const isFulfilled = req?.status === 'fulfilled';
  const showE2eeUnlockForm = Boolean(isFulfilled && isE2ee && !unlockedManifest);

  const effectiveSubmitterName = isE2ee
    ? unlockedManifest?.submitterName ?? req?.submitterName ?? null
    : req?.submitterName ?? null;
  const effectiveDescription = isE2ee
    ? unlockedManifest?.fileDescription ?? null
    : req?.fileDescription ?? null;
  const effectiveMetadata: FileRequestSubmissionMetadata | null = isE2ee
    ? unlockedManifest?.metadata ?? null
    : req?.metadata ?? null;

  const hasMetadataFields = Boolean(
    effectiveMetadata?.company ||
      effectiveMetadata?.projectRef ||
      effectiveMetadata?.notes ||
      (effectiveMetadata?.custom && effectiveMetadata.custom.length > 0),
  );

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="request-detail-dialog-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-[var(--color-ink)]/70 p-4 backdrop-blur-sm"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-[var(--color-stone-border)] bg-white p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2
                id="request-detail-dialog-title"
                className="font-display text-lg font-bold text-[var(--color-ink)]"
              >
                {req ? req.title : 'File Request Details'}
              </h2>
              {badge && (
                <span
                  className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${badge.className}`}
                >
                  {badge.label}
                </span>
              )}
            </div>
            {req && (
              <p className="mt-1 font-mono text-[11px] text-[var(--color-ink-muted)]">
                ID: {req.id} • Created {formatDateTime(req.createdAt)}
              </p>
            )}
          </div>
          <button
            type="button"
            aria-label="Close request details"
            disabled={Boolean(downloadingFileId) || burningNow}
            onClick={onClose}
            className="rounded-lg p-1 text-[var(--color-ink-muted)] hover:bg-[var(--color-stone-bg)] hover:text-[var(--color-ink)] disabled:opacity-40"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {loading || !detail || !req ? (
          <div className="py-12 text-center">
            <Loader2 className="mx-auto h-6 w-6 animate-spin text-[var(--color-brand-dark)]" />
          </div>
        ) : (
          <div className="mt-5 space-y-5">
            {/* Security & Retention summary pills */}
            <div className="flex flex-wrap gap-2 text-xs">
              <span className="inline-flex items-center gap-1 rounded-full border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-2.5 py-1 font-medium text-[var(--color-ink)]">
                {isE2ee ? (
                  <>
                    <KeyRound className="h-3 w-3 text-[var(--color-brand-dark)]" />
                    Zero-Knowledge E2EE
                  </>
                ) : (
                  <>
                    <ShieldCheck className="h-3 w-3 text-emerald-700" />
                    R2 SSE-C Encrypted
                  </>
                )}
              </span>
              {req.burnAfterDownload && (
                <span className="inline-flex items-center gap-1 rounded-full border border-[var(--color-brand)]/30 bg-[var(--color-brand-tint)] px-2.5 py-1 font-medium text-[var(--color-brand-deep)]">
                  <Flame className="h-3 w-3" />
                  Auto-delete after download
                </span>
              )}
              {req.retentionExpiresAt && req.status === 'fulfilled' && (
                <span className="inline-flex items-center rounded-full border border-[var(--color-stone-border)] bg-white px-2.5 py-1 text-[var(--color-ink-muted)]">
                  Auto-deletes {formatDateTime(req.retentionExpiresAt)}
                </span>
              )}
              {req.status === 'pending' && (
                <span className="inline-flex items-center rounded-full border border-[var(--color-stone-border)] bg-white px-2.5 py-1 text-[var(--color-ink-muted)]">
                  Link expires {formatDateTime(req.linkExpiresAt)}
                </span>
              )}
            </div>

            {/* Pending state: One-Time URL copy + Email Invite form */}
            {req.status === 'pending' && (
              <div className="space-y-3 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-4">
                <div className="text-[11px] font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                  One-Time Upload Link
                </div>
                <div className="flex gap-2">
                  <input
                    type="text"
                    readOnly
                    value={req.requestUrl}
                    aria-label="One-time upload URL"
                    onFocus={(e) => e.currentTarget.select()}
                    className="w-full rounded-lg border border-[var(--color-stone-border)] bg-white px-3 py-2 font-mono text-xs text-[var(--color-ink)]"
                  />
                  <button
                    type="button"
                    onClick={() => void handleCopyLink()}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-[var(--color-brand-dark)] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)]"
                  >
                    {copiedLink ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    <span>{copiedLink ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>

                <form onSubmit={(e) => void handleSendInvite(e)} className="pt-1">
                  <label
                    htmlFor="modal-invite-email"
                    className="block text-[11px] font-semibold text-[var(--color-ink-muted)]"
                  >
                    Email link directly to 3rd party
                  </label>
                  <div className="mt-1.5 flex gap-2">
                    <input
                      id="modal-invite-email"
                      type="email"
                      value={inviteEmail}
                      onChange={(e) => setInviteEmail(e.target.value)}
                      placeholder="vendor@company.com"
                      className="w-full rounded-lg border border-[var(--color-stone-border)] bg-white px-3 py-2 text-xs text-[var(--color-ink)] focus:border-[var(--color-brand-dark)] focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={sendingInvite}
                      className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-[var(--color-stone-border)] bg-white px-3.5 py-2 text-xs font-semibold text-[var(--color-ink)] hover:bg-[var(--color-stone-bg)] disabled:opacity-50"
                    >
                      {sendingInvite ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Mail className="h-3.5 w-3.5" />
                      )}
                      <span>Send Email</span>
                    </button>
                  </div>
                </form>

                {inviteMessage && (
                  <p className="text-xs font-medium text-emerald-800">{inviteMessage}</p>
                )}
                {inviteError && (
                  <p role="alert" className="text-xs text-red-800">
                    {inviteError}
                  </p>
                )}
              </div>
            )}

            {/* E2EE Passphrase unlock form */}
            {showE2eeUnlockForm && (
              <form
                onSubmit={(e) => void handleUnlockE2ee(e)}
                className="space-y-3 rounded-xl border border-amber-300 bg-amber-50/70 p-4"
              >
                <div className="flex items-start gap-2.5">
                  <Lock className="mt-0.5 h-4 w-4 shrink-0 text-amber-900" />
                  <div>
                    <div className="text-xs font-bold text-amber-950">
                      Zero-Knowledge Passphrase Required
                    </div>
                    <p className="mt-0.5 text-xs text-amber-900">
                      Enter the passphrase you set when creating this request to unwrap the key and
                      decrypt submission details and files locally in your browser.
                    </p>
                  </div>
                </div>
                <div className="flex gap-2">
                  <div className="relative flex-1">
                    <input
                      type={showPassphrase ? 'text' : 'password'}
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      placeholder="Enter your decryption passphrase"
                      required
                      className="w-full rounded-lg border border-amber-300 bg-white py-2 pl-3 pr-9 text-xs text-[var(--color-ink)] focus:border-[var(--color-brand-dark)] focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassphrase((v) => !v)}
                      aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]"
                    >
                      {showPassphrase ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                  <button
                    type="submit"
                    disabled={unlocking || !passphrase}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-[var(--color-brand-dark)] px-4 py-2 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)] disabled:opacity-50"
                  >
                    {unlocking ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <KeyRound className="h-3.5 w-3.5" />
                    )}
                    <span>Unlock</span>
                  </button>
                </div>
                {unlockError && (
                  <p role="alert" className="text-xs font-medium text-red-800">
                    {unlockError}
                  </p>
                )}
              </form>
            )}

            {/* Submitted metadata (shown immediately for r2_ssec, or after passphrase unlock for e2ee) */}
            {(effectiveSubmitterName || effectiveDescription || hasMetadataFields) && (
              <div className="space-y-3 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-4">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                    3rd-Party Submission Details
                  </span>
                  {req.fulfilledAt && (
                    <span className="text-[11px] text-[var(--color-ink-muted)]">
                      Uploaded {formatDateTime(req.fulfilledAt)}
                    </span>
                  )}
                </div>

                <dl className="grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-2">
                  {effectiveSubmitterName && (
                    <div>
                      <dt className="text-[11px] font-semibold text-[var(--color-ink-muted)]">
                        Submitted By
                      </dt>
                      <dd className="mt-0.5 font-medium text-[var(--color-ink)]">
                        {effectiveSubmitterName}
                      </dd>
                    </div>
                  )}
                  {effectiveMetadata?.company && (
                    <div>
                      <dt className="text-[11px] font-semibold text-[var(--color-ink-muted)]">
                        Company / Organization
                      </dt>
                      <dd className="mt-0.5 font-medium text-[var(--color-ink)]">
                        {effectiveMetadata.company}
                      </dd>
                    </div>
                  )}
                  {effectiveMetadata?.projectRef && (
                    <div>
                      <dt className="text-[11px] font-semibold text-[var(--color-ink-muted)]">
                        Project / Reference #
                      </dt>
                      <dd className="mt-0.5 font-medium text-[var(--color-ink)]">
                        {effectiveMetadata.projectRef}
                      </dd>
                    </div>
                  )}
                  {effectiveDescription && (
                    <div className="sm:col-span-2">
                      <dt className="text-[11px] font-semibold text-[var(--color-ink-muted)]">
                        File Description
                      </dt>
                      <dd className="mt-0.5 whitespace-pre-wrap text-[var(--color-ink)]">
                        {effectiveDescription}
                      </dd>
                    </div>
                  )}
                  {effectiveMetadata?.notes && (
                    <div className="sm:col-span-2">
                      <dt className="text-[11px] font-semibold text-[var(--color-ink-muted)]">
                        Additional Notes
                      </dt>
                      <dd className="mt-0.5 whitespace-pre-wrap text-[var(--color-ink)]">
                        {effectiveMetadata.notes}
                      </dd>
                    </div>
                  )}
                </dl>

                {effectiveMetadata?.custom && effectiveMetadata.custom.length > 0 && (
                  <div className="border-t border-[var(--color-stone-border)] pt-2.5">
                    <div className="text-[11px] font-semibold text-[var(--color-ink-muted)]">
                      Custom Metadata
                    </div>
                    <dl className="mt-1.5 grid grid-cols-1 gap-1.5 text-xs sm:grid-cols-2">
                      {effectiveMetadata.custom.map((item, idx) => (
                        <div
                          key={`${item.key}-${idx}`}
                          className="rounded-lg border border-[var(--color-stone-border)] bg-white px-2.5 py-1.5"
                        >
                          <dt className="text-[10px] font-bold uppercase tracking-wide text-[var(--color-ink-muted)]">
                            {item.key}
                          </dt>
                          <dd className="mt-0.5 break-words text-[var(--color-ink)]">
                            {item.value}
                          </dd>
                        </div>
                      ))}
                    </dl>
                  </div>
                )}
              </div>
            )}

            {/* Received Files & Download actions */}
            {isFulfilled && (!isE2ee || unlockedManifest) && (
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <div className="text-[11px] font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                    Received Files ({isE2ee ? unlockedManifest!.files.length : detail.files.length})
                  </div>
                  {req.burnAfterDownload && (
                    <span className="text-[11px] font-medium text-[var(--color-brand-deep)]">
                      Files will be permanently deleted once downloaded
                    </span>
                  )}
                </div>

                {req.burnAfterDownload &&
                  (isE2ee ? unlockedManifest!.files.length : detail.files.length) > 1 && (
                    <div className="rounded-xl border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950">
                      Auto-delete after download is enabled. Download each file below — files will
                      burn automatically after the last file finishes downloading.
                    </div>
                  )}

                {downloadError && (
                  <div
                    role="alert"
                    className="flex items-start gap-2 rounded-xl border border-red-200 bg-red-50 p-3 text-xs text-red-900"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                    <span>{downloadError}</span>
                  </div>
                )}

                <ul className="space-y-2">
                  {isE2ee && unlockedManifest
                    ? unlockedManifest.files.map((f) => {
                        const isDownloading = downloadingFileId === f.id;
                        const isDone = downloadedIds.has(f.id);
                        return (
                          <li
                            key={f.id}
                            className="flex items-center justify-between gap-3 rounded-xl border border-[var(--color-stone-border)] bg-white px-3.5 py-2.5"
                          >
                            <div className="flex min-w-0 items-center gap-2.5">
                              <FileText className="h-4 w-4 shrink-0 text-[var(--color-brand-dark)]" />
                              <div className="min-w-0">
                                <div className="truncate text-xs font-semibold text-[var(--color-ink)]">
                                  {f.name}
                                </div>
                                <div className="text-[11px] text-[var(--color-ink-muted)]">
                                  {formatBytes(f.plaintextSize)}
                                  {isDone && (
                                    <span className="ml-2 font-medium text-emerald-700">
                                      Saved
                                    </span>
                                  )}
                                </div>
                              </div>
                            </div>
                            <button
                              type="button"
                              disabled={Boolean(downloadingFileId) || burningNow}
                              onClick={() => void handleDownloadE2eeFile(f)}
                              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-[var(--color-brand-dark)] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)] disabled:opacity-50"
                            >
                              {isDownloading ? (
                                <>
                                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                                  <span>{downloadProgressPct}%</span>
                                </>
                              ) : (
                                <>
                                  <Download className="h-3.5 w-3.5" />
                                  <span>Decrypt &amp; Download</span>
                                </>
                              )}
                            </button>
                          </li>
                        );
                      })
                    : detail.files.map((f) => {
                        const isDownloading = downloadingFileId === f.id;
                        const isDone = downloadedIds.has(f.id);
                        return (
                          <li
                            key={f.id}
                            className="flex items-center justify-between gap-3 rounded-xl border border-[var(--color-stone-border)] bg-white px-3.5 py-2.5"
                          >
                            <div className="flex min-w-0 items-center gap-2.5">
                              <FileText className="h-4 w-4 shrink-0 text-[var(--color-brand-dark)]" />
                              <div className="min-w-0">
                                <div className="truncate text-xs font-semibold text-[var(--color-ink)]">
                                  {f.fileName || `file-${f.fileIndex + 1}`}
                                </div>
                                <div className="text-[11px] text-[var(--color-ink-muted)]">
                                  {formatBytes(f.size)}
                                  {isDone && (
                                    <span className="ml-2 font-medium text-emerald-700">
                                      Downloaded
                                    </span>
                                  )}
                                </div>
                              </div>
                            </div>
                            <button
                              type="button"
                              disabled={Boolean(downloadingFileId) || burningNow || f.status !== 'ready'}
                              onClick={() => void handleDownloadSsecFile(f)}
                              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-[var(--color-brand-dark)] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)] disabled:opacity-50"
                            >
                              {isDownloading ? (
                                <>
                                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                                  <span>Downloading</span>
                                </>
                              ) : (
                                <>
                                  <Download className="h-3.5 w-3.5" />
                                  <span>Download</span>
                                </>
                              )}
                            </button>
                          </li>
                        );
                      })}
                </ul>

                {req.burnAfterDownload && (needsManualBurnConfirm || downloadedIds.size > 0) && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--color-brand)]/30 bg-[var(--color-brand-tint)] px-3.5 py-2.5">
                    <span className="text-xs font-medium text-[var(--color-brand-deep)]">
                      {needsManualBurnConfirm
                        ? 'Wait until your browser finishes saving the file, then burn it from Cloudflare R2.'
                        : 'Done downloading? You can permanently burn the remaining files now.'}
                    </span>
                    <button
                      type="button"
                      disabled={burningNow}
                      onClick={() => void handleBurnNow()}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--color-brand-dark)] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)] disabled:opacity-50"
                    >
                      {burningNow ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Flame className="h-3.5 w-3.5" />
                      )}
                      <span>Burn Files Now</span>
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* Burned / Expired / Revoked notice */}
            {!isFulfilled && req.status !== 'pending' && req.status !== 'uploading' && (
              <div className="rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-3.5 text-xs text-[var(--color-ink-muted)]">
                {req.status === 'burned'
                  ? 'These files were downloaded and permanently burned from Cloudflare R2.'
                  : req.status === 'expired'
                    ? 'This file request has expired and any stored files have been purged.'
                    : 'This file request was revoked and any stored files have been deleted.'}
              </div>
            )}

            {/* Audit Events */}
            <div>
              <div className="text-[11px] font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                Audit Events
              </div>
              <ul className="mt-2 max-h-48 space-y-1.5 overflow-y-auto pr-1">
                {detail.auditLogs.length === 0 ? (
                  <li className="text-xs text-[var(--color-ink-muted)]">No events recorded yet.</li>
                ) : (
                  detail.auditLogs.map((log, i) => (
                    <li
                      key={`${log.event}-${log.createdAt}-${i}`}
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
        )}
      </div>
    </div>
  );
}
