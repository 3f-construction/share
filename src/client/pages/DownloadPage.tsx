import { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Download,
  Eye,
  EyeOff,
  File as FileIcon,
  Flame,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  ShieldCheck,
} from 'lucide-react';
import { fromBase64Url } from '../../shared/crypto-format';
import type { EncryptedManifest, PublicShareInfo } from '../../shared/types';
import {
  decryptManifest,
  deriveShareKeys,
  extractShareKeyFromHash,
  type DerivedShareKeys,
} from '../crypto/engine';
import { checkDownloadCapability, downloadAndDecryptFile } from '../crypto/downloader';
import {
  ApiError,
  fetchPublicShareInfo,
  markDownloadComplete,
  requestDownloadGrant,
  requestOtpCode,
  verifyOtpCode,
} from '../lib/api';
import { formatBytes, formatDateTime, formatDurationRemaining } from '../lib/format';
import { TurnstileWidget } from '../components/TurnstileWidget';

interface DownloadPageProps {
  shareId: string;
}

export function DownloadPage({ shareId }: DownloadPageProps) {
  const [urlKey] = useState<Uint8Array<ArrayBuffer> | null>(() =>
    extractShareKeyFromHash(window.location.hash),
  );
  const [info, setInfo] = useState<PublicShareInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [fatalError, setFatalError] = useState<string | null>(null);

  // Email OTP state
  const [email, setEmail] = useState('');
  const [otpSentMessage, setOtpSentMessage] = useState<string | null>(null);
  const [otpCode, setOtpCode] = useState('');
  const [emailVerified, setEmailVerified] = useState(false);
  const [otpBusy, setOtpBusy] = useState(false);

  // Password & Turnstile state
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);

  // Unlock & download state
  const [actionError, setActionError] = useState<string | null>(null);
  const [unlocking, setUnlocking] = useState(false);
  const [manifest, setManifest] = useState<EncryptedManifest | null>(null);
  const [derivedKeys, setDerivedKeys] = useState<DerivedShareKeys | null>(null);
  const [downloadingFileId, setDownloadingFileId] = useState<string | null>(null);
  const [decryptedBytes, setDecryptedBytes] = useState(0);
  const [downloadedIds, setDownloadedIds] = useState<Set<string>>(new Set());
  const [completedBurned, setCompletedBurned] = useState(false);

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      setFatalError(null);
      try {
        const data = await fetchPublicShareInfo(shareId);
        if (!active) return;
        setInfo(data);
        setEmailVerified(data.emailVerified);
      } catch (err) {
        if (!active) return;
        setFatalError(
          err instanceof ApiError ? err.message : 'Unable to load this encrypted share.',
        );
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [shareId]);

  const handleSendOtp = async () => {
    setActionError(null);
    setOtpBusy(true);
    try {
      const res = await requestOtpCode(shareId, email.trim(), turnstileToken ?? undefined);
      setOtpSentMessage(res.message);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to request code');
    } finally {
      setOtpBusy(false);
    }
  };

  const handleVerifyOtp = async () => {
    setActionError(null);
    setOtpBusy(true);
    try {
      await verifyOtpCode(shareId, email.trim(), otpCode.trim());
      setEmailVerified(true);
      setOtpSentMessage(null);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Invalid verification code');
    } finally {
      setOtpBusy(false);
    }
  };

  const downloadSingleFile = async (
    m: EncryptedManifest,
    keys: DerivedShareKeys,
    fileIndex: number,
  ) => {
    const file = m.files[fileIndex];
    if (!file) return;
    setDownloadingFileId(file.id);
    setDecryptedBytes(0);
    setActionError(null);
    try {
      const fileKey = await keys.deriveFileKey(file.index);
      await downloadAndDecryptFile({
        shareId,
        file,
        fileKey,
        frameSize: m.frameSize,
        streamUrl: `/api/public/shares/${encodeURIComponent(shareId)}/files/${encodeURIComponent(file.id)}/stream`,
        onProgress: setDecryptedBytes,
      });
      setDownloadedIds((prev) => new Set(prev).add(file.id));
    } finally {
      setDownloadingFileId(null);
    }
  };

  const handleUnlockAndDownload = async () => {
    if (!info || !urlKey) return;
    setActionError(null);

    if (info.requiresEmailOtp && !emailVerified) {
      setActionError('Please verify your email address first.');
      return;
    }
    if (info.requiresPassword && !password) {
      setActionError('Please enter the password to decrypt this transfer.');
      return;
    }

    // Pre-flight streaming capability check BEFORE spending a one-click download grant
    const cap = await checkDownloadCapability(info.totalCiphertextBytes);
    if (!cap.supported) {
      setActionError(cap.reason);
      return;
    }

    setUnlocking(true);
    try {
      const shareSalt = fromBase64Url(info.shareSaltB64);
      const keys = await deriveShareKeys({
        urlKey,
        shareSalt,
        password: info.requiresPassword ? password : undefined,
      });

      const grant = await requestDownloadGrant(shareId, {
        authKeyB64: info.requiresPassword ? keys.authKeyB64 : undefined,
        turnstileToken: turnstileToken ?? undefined,
      });

      const decManifest = await decryptManifest(
        keys.metaKey,
        shareId,
        grant.manifestIvB64,
        grant.manifestCiphertextB64,
      );
      setDerivedKeys(keys);
      setManifest(decManifest);
      setUnlocking(false);

      // For single-file shares (including One-Click multi-file ZIP bundles), start streaming immediately
      if (decManifest.files.length === 1) {
        await downloadSingleFile(decManifest, keys, 0);
        const doneRes = await markDownloadComplete(shareId);
        if (doneRes.burned) {
          setCompletedBurned(true);
        }
      }
    } catch (err) {
      setUnlocking(false);
      if (err instanceof ApiError) {
        setActionError(err.message);
      } else {
        setActionError(
          err instanceof Error
            ? err.message
            : 'Decryption failed — check that your link and password are correct.',
        );
      }
    }
  };

  const handleFinishMultiFile = async () => {
    try {
      const res = await markDownloadComplete(shareId);
      if (res.burned) setCompletedBurned(true);
    } catch {
      // ignore
    }
  };

  if (!urlKey) {
    return (
      <div className="mx-auto max-w-lg px-4 py-16">
        <div className="rounded-2xl border border-rose-500/30 bg-slate-900 p-8 text-center">
          <AlertCircle className="mx-auto h-10 w-10 text-rose-400" />
          <h1 className="mt-4 text-xl font-semibold text-white">Incomplete Encrypted Link</h1>
          <p className="mt-2 text-sm text-slate-400">
            The decryption key (<code>#...</code>) is missing from this URL. Ask the sender to copy
            and send the complete link.
          </p>
        </div>
      </div>
    );
  }

  if (loading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <Loader2 className="h-7 w-7 animate-spin text-amber-400" />
      </div>
    );
  }

  if (fatalError || !info) {
    return (
      <div className="mx-auto max-w-lg px-4 py-16">
        <div className="rounded-2xl border border-slate-800 bg-slate-900 p-8 text-center">
          <Lock className="mx-auto h-10 w-10 text-slate-500" />
          <h1 className="mt-4 text-xl font-semibold text-white">Transfer Unavailable</h1>
          <p className="mt-2 text-sm text-slate-400">
            {fatalError || 'This encrypted link has expired or no longer exists.'}
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-xl px-4 py-12 sm:px-6">
      <div className="rounded-3xl border border-slate-800 bg-slate-900/80 p-6 shadow-2xl sm:p-8">
        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-amber-500/15 ring-1 ring-amber-500/40">
            <ShieldCheck className="h-5 w-5 text-amber-400" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-white">
              {manifest?.title || 'End-to-End Encrypted Transfer'}
            </h1>
            <p className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span>
                {info.fileCount} file{info.fileCount === 1 ? '' : 's'} (
                {formatBytes(info.totalCiphertextBytes)})
              </span>
              <span>•</span>
              <span className="inline-flex items-center gap-1">
                <Clock className="h-3 w-3" />
                {formatDurationRemaining(info.expiresAt)}
              </span>
            </p>
          </div>
        </div>

        {info.isOneClick && !completedBurned && (
          <div className="mt-5 flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
            <Flame className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>
              <strong>One-Click Transfer:</strong> This file will be permanently deleted from our
              servers as soon as you download it.
            </span>
          </div>
        )}

        {/* Unlocked / Decrypted Manifest View */}
        {manifest && derivedKeys ? (
          <div className="mt-6 space-y-4">
            {manifest.note && (
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5 text-xs leading-relaxed text-slate-300">
                <div className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  Decrypted Note from Sender
                </div>
                {manifest.note}
              </div>
            )}

            <ul className="space-y-2">
              {manifest.files.map((file, idx) => {
                const isDownloading = downloadingFileId === file.id;
                const isDone = downloadedIds.has(file.id);
                const pct =
                  isDownloading && file.plaintextSize > 0
                    ? Math.min(100, Math.round((decryptedBytes / file.plaintextSize) * 100))
                    : 0;

                return (
                  <li
                    key={file.id}
                    className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5"
                  >
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <FileIcon className="h-4 w-4 shrink-0 text-amber-400" />
                        <div className="min-w-0">
                          <div className="truncate text-sm font-medium text-white">{file.name}</div>
                          <div className="text-xs text-slate-400">
                            {formatBytes(file.plaintextSize)}
                          </div>
                        </div>
                      </div>

                      {isDone ? (
                        <span className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-emerald-400">
                          <CheckCircle2 className="h-4 w-4" /> Verified
                        </span>
                      ) : (
                        <button
                          type="button"
                          disabled={downloadingFileId !== null || completedBurned}
                          onClick={() => void downloadSingleFile(manifest, derivedKeys, idx)}
                          className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
                        >
                          <Download className="h-3.5 w-3.5" />
                          <span>{isDownloading ? `${pct}%` : 'Download'}</span>
                        </button>
                      )}
                    </div>

                    {isDownloading && (
                      <div className="mt-2.5">
                        <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                          <div
                            className="h-full rounded-full bg-emerald-400 transition-all duration-150"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                        <div className="mt-1 text-[11px] text-slate-400">
                          Decrypting &amp; verifying AES-256-GCM integrity ({formatBytes(decryptedBytes)}{' '}
                          / {formatBytes(file.plaintextSize)})
                        </div>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>

            {manifest.files.length > 1 &&
              downloadedIds.size === manifest.files.length &&
              !completedBurned && (
                <button
                  type="button"
                  onClick={() => void handleFinishMultiFile()}
                  className="w-full rounded-xl border border-emerald-500/30 bg-emerald-500/10 py-2 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
                >
                  Confirm All Downloads Complete
                </button>
              )}

            {completedBurned && (
              <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-200">
                <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                <span>
                  File integrity verified via AES-256-GCM. This one-click transfer has been
                  permanently deleted from Cloudflare R2.
                </span>
              </div>
            )}
          </div>
        ) : (
          /* Pre-Unlock Access Gates */
          <div className="mt-6 space-y-5">
            {info.requiresEmailOtp && (
              <div className="rounded-2xl border border-slate-800 bg-slate-950/60 p-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 text-xs font-semibold text-white">
                    <Mail className="h-4 w-4 text-sky-400" />
                    <span>Step 1: Verify Your Email</span>
                  </div>
                  {emailVerified && (
                    <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400">
                      <CheckCircle2 className="h-3.5 w-3.5" /> Verified
                    </span>
                  )}
                </div>

                {!emailVerified && (
                  <div className="mt-3 space-y-3">
                    <div className="flex gap-2">
                      <input
                        type="email"
                        value={email}
                        disabled={otpBusy}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="Enter your authorized email address"
                        className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-amber-500 focus:outline-none"
                      />
                      <button
                        type="button"
                        disabled={otpBusy || !email.trim()}
                        onClick={() => void handleSendOtp()}
                        className="shrink-0 rounded-xl bg-slate-100 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-white disabled:opacity-40"
                      >
                        {otpBusy ? 'Sending...' : 'Send Code'}
                      </button>
                    </div>

                    {otpSentMessage && (
                      <div className="space-y-2.5">
                        <p className="text-xs text-sky-300">{otpSentMessage}</p>
                        <div className="flex gap-2">
                          <input
                            type="text"
                            inputMode="numeric"
                            maxLength={6}
                            value={otpCode}
                            disabled={otpBusy}
                            onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, ''))}
                            placeholder="6-digit code"
                            className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 font-mono text-sm tracking-[0.25em] text-white placeholder:tracking-normal placeholder:font-sans placeholder:text-xs placeholder:text-slate-500 focus:border-amber-500 focus:outline-none"
                          />
                          <button
                            type="button"
                            disabled={otpBusy || otpCode.length !== 6}
                            onClick={() => void handleVerifyOtp()}
                            className="shrink-0 rounded-xl bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-40"
                          >
                            Verify
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {info.requiresPassword && (
              <div className="rounded-2xl border border-slate-800 bg-slate-950/60 p-4">
                <label className="flex items-center gap-2 text-xs font-semibold text-white">
                  <KeyRound className="h-4 w-4 text-amber-400" />
                  <span>{info.requiresEmailOtp ? 'Step 2: Enter Password' : 'Enter Password'}</span>
                </label>
                <div className="relative mt-2.5">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void handleUnlockAndDownload();
                    }}
                    placeholder="Password provided by sender"
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 py-2.5 pl-3 pr-9 text-xs text-white placeholder:text-slate-500 focus:border-amber-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-2.5 top-2.5 text-slate-400 hover:text-white"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            )}

            <TurnstileWidget siteKey={info.turnstileSiteKey} onToken={setTurnstileToken} />

            {actionError && (
              <div className="flex items-start gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                <span>{actionError}</span>
              </div>
            )}

            <button
              type="button"
              disabled={
                unlocking ||
                (info.requiresEmailOtp && !emailVerified) ||
                (info.requiresPassword && !password)
              }
              onClick={() => void handleUnlockAndDownload()}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-amber-500 px-5 py-3 text-sm font-semibold text-slate-950 shadow-lg shadow-amber-500/20 transition hover:bg-amber-400 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {unlocking ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>Deriving keys &amp; unlocking...</span>
                </>
              ) : (
                <>
                  <Download className="h-4 w-4" />
                  <span>Decrypt &amp; Download</span>
                </>
              )}
            </button>

            <p className="text-center text-[11px] text-slate-500">
              Expires {formatDateTime(info.expiresAt)} • Decrypted locally in your browser
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
