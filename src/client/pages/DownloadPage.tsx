import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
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
  const [urlKey, setUrlKey] = useState<Uint8Array<ArrayBuffer> | null>(() =>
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

  // Password & single-use Turnstile state (fixes H1)
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileResetKey, setTurnstileResetKey] = useState(0);

  // Unlock & download state
  const unlockingRef = useRef(false); // Synchronous double-submit guard (fixes M4)
  const [actionError, setActionError] = useState<string | null>(null);
  const [unlocking, setUnlocking] = useState(false);
  const [manifest, setManifest] = useState<EncryptedManifest | null>(null);
  const [derivedKeys, setDerivedKeys] = useState<DerivedShareKeys | null>(null);
  const [downloadingFileId, setDownloadingFileId] = useState<string | null>(null);
  const [decryptedBytes, setDecryptedBytes] = useState(0);
  const [downloadedIds, setDownloadedIds] = useState<Set<string>>(new Set());
  const [completedBurned, setCompletedBurned] = useState(false);

  // React to pasted/updated URL #fragment keys (fixes L10)
  // React to pasted/updated URL #fragment keys (fixes L10)
  useEffect(() => {
    const onHashChange = () => {
      setUrlKey(extractShareKeyFromHash(window.location.hash));
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // Warn before reloading/closing while a one-click unlocked download hasn't finished (fixes L-4)
  useEffect(() => {
    if (!manifest || !info?.isOneClick || completedBurned) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [manifest, info?.isOneClick, completedBurned]);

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

  const consumeTurnstileToken = () => {
    if (info?.turnstileSiteKey) {
      setTurnstileToken(null);
      setTurnstileResetKey((k) => k + 1);
    }
  };

  const turnstileRequired = Boolean(info?.turnstileSiteKey);
  const turnstileReady = !turnstileRequired || Boolean(turnstileToken);

  const handleSendOtp = async () => {
    if (!turnstileReady) {
      setActionError('Please complete the human verification check first.');
      return;
    }
    setActionError(null);
    setOtpBusy(true);
    const tokenToSend = turnstileToken ?? undefined;
    try {
      const res = await requestOtpCode(shareId, email.trim(), tokenToSend);
      setOtpSentMessage(res.message);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to request code');
    } finally {
      consumeTurnstileToken();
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

      const nextSet = new Set(downloadedIds);
      nextSet.add(file.id);
      setDownloadedIds(nextSet);

      // Automatically complete & burn once all files in this manifest have downloaded (fixes M2)
      if (nextSet.size >= m.files.length && !completedBurned) {
        const doneRes = await markDownloadComplete(shareId).catch(() => ({ ok: false, burned: false }));
        if (doneRes.burned) {
          setCompletedBurned(true);
        }
      }
    } catch (err) {
      // Surface post-unlock errors clearly so the recipient can retry without reloading (fixes H2)
      setActionError(
        err instanceof Error
          ? err.message
          : 'Download or decryption interrupted. Click Download to retry — do not reload this page.',
      );
    } finally {
      setDownloadingFileId(null);
    }
  };

  const handleUnlockAndDownload = async () => {
    if (!info || !urlKey || unlockingRef.current) return;
    setActionError(null);

    if (info.requiresEmailOtp && !emailVerified) {
      setActionError('Please verify your email address first.');
      return;
    }
    if (info.requiresPassword && !password) {
      setActionError('Please enter the password to decrypt this transfer.');
      return;
    }
    if (!turnstileReady) {
      setActionError('Please complete the human verification check first.');
      return;
    }

    unlockingRef.current = true;
    setUnlocking(true);

    try {
      // Pre-flight check for single-file large transfers BEFORE spending a one-click grant
      if (info.fileCount === 1) {
        const cap = await checkDownloadCapability(info.totalCiphertextBytes);
        if (!cap.supported) {
          setActionError(cap.reason);
          return;
        }
      }

      const shareSalt = fromBase64Url(info.shareSaltB64);
      const keys = await deriveShareKeys({
        urlKey,
        shareSalt,
        password: info.requiresPassword ? password : undefined,
      });

      const tokenToSend = turnstileToken ?? undefined;
      let grant;
      try {
        grant = await requestDownloadGrant(shareId, {
          authKeyB64: info.requiresPassword ? keys.authKeyB64 : undefined,
          turnstileToken: tokenToSend,
        });
      } finally {
        consumeTurnstileToken();
      }

      const decManifest = await decryptManifest(
        keys.metaKey,
        shareId,
        grant.manifestIvB64,
        grant.manifestCiphertextB64,
      );
      setDerivedKeys(keys);
      setManifest(decManifest);
      setUnlocking(false);
      unlockingRef.current = false;

      if (decManifest.files.length === 1) {
        await downloadSingleFile(decManifest, keys, 0);
      }
    } catch (err) {
      if (err instanceof ApiError) {
        // If email verification expired or was clobbered, re-open the OTP gate cleanly (fixes M5)
        if (err.status === 401 && err.message.toLowerCase().includes('email verification')) {
          setEmailVerified(false);
        }
        setActionError(err.message);
      } else {
        setActionError(
          err instanceof Error
            ? err.message
            : 'Decryption failed — check that your link and password are correct.',
        );
      }
    } finally {
      unlockingRef.current = false;
      setUnlocking(false);
    }
  };

  if (!urlKey) {
    return (
      <div className="bg-[var(--color-stone-bg)] py-16">
        <div className="mx-auto max-w-lg px-4">
          <div className="rounded-2xl border border-red-200 bg-white p-8 text-center shadow-sm">
            <AlertCircle className="mx-auto h-10 w-10 text-red-700" />
            <h1 className="mt-4 font-display text-xl font-bold text-[var(--color-ink)]">
              Incomplete Encrypted Link
            </h1>
            <p className="mt-2 text-sm text-[var(--color-ink-muted)]">
              The decryption key (<code>#...</code>) is missing from this URL. Ask the sender to
              copy and send the complete link.
            </p>
          </div>
        </div>
      </div>
    );
  }

  if (loading) {
    return (
      <div className="flex min-h-[55vh] items-center justify-center bg-[var(--color-stone-bg)]">
        <Loader2 className="h-7 w-7 animate-spin text-[var(--color-brand-dark)]" />
      </div>
    );
  }

  if (fatalError || !info) {
    return (
      <div className="bg-[var(--color-stone-bg)] py-16">
        <div className="mx-auto max-w-lg px-4">
          <div className="rounded-2xl border border-[var(--color-stone-border)] bg-white p-8 text-center shadow-sm">
            <Lock className="mx-auto h-10 w-10 text-[var(--color-ink-muted)]" />
            <h1 className="mt-4 font-display text-xl font-bold text-[var(--color-ink)]">
              Transfer Unavailable
            </h1>
            <p className="mt-2 text-sm text-[var(--color-ink-muted)]">
              {fatalError || 'This encrypted link has expired or no longer exists.'}
            </p>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="bg-[var(--color-stone-bg)] py-10 sm:py-14">
      <div className="mx-auto max-w-xl px-4 sm:px-6">
        <div className="overflow-hidden rounded-2xl border border-[var(--color-stone-border)] bg-white shadow-sm">
          <div className="h-1 bg-[var(--color-brand)]" aria-hidden="true" />
          <div className="p-6 sm:p-8">
            <div className="flex items-center gap-3.5">
              <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-[var(--color-brand-tint)]">
                <ShieldCheck className="h-5 w-5 text-[var(--color-brand-dark)]" />
              </div>
              <div>
                <h1 className="font-display text-xl font-bold text-[var(--color-ink)]">
                  {manifest?.title || 'End-to-End Encrypted Transfer'}
                </h1>
                <p className="flex flex-wrap items-center gap-2 text-xs text-[var(--color-ink-muted)]">
                  <span>
                    {info.fileCount} file{info.fileCount === 1 ? '' : 's'} (
                    {formatBytes(info.totalCiphertextBytes)})
                  </span>
                  <span>&bull;</span>
                  <span className="inline-flex items-center gap-1">
                    <Clock className="h-3 w-3" />
                    {formatDurationRemaining(info.expiresAt)}
                  </span>
                </p>
              </div>
            </div>

            {info.isOneClick && !completedBurned && (
              <div className="mt-5 flex items-start gap-2.5 rounded-xl border border-[var(--color-brand)]/30 bg-[var(--color-brand-tint)] p-3 text-xs text-[var(--color-brand-deep)]">
                <Flame className="mt-0.5 h-4 w-4 shrink-0 text-[var(--color-brand-dark)]" />
                <span>
                  <strong>One-Click Transfer:</strong> This file will be permanently deleted from
                  our servers once your download finishes.
                </span>
              </div>
            )}

            {/* Unlocked / Decrypted Manifest View */}
            {manifest && derivedKeys ? (
              <div className="mt-6 space-y-4">
                {info.isOneClick && !completedBurned && (
                  <div className="flex items-start gap-2 rounded-xl border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
                    <span>
                      <strong>Do not refresh this page</strong> until your download completes. If a
                      transfer is interrupted, click <strong>Download</strong> again to retry within
                      your 60-minute download window.
                    </span>
                  </div>
                )}

                {manifest.note && (
                  <div className="rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-3.5 text-xs leading-relaxed text-[var(--color-ink)]">
                    <div className="mb-1 text-[11px] font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                      Decrypted Note from Sender
                    </div>
                    {manifest.note}
                  </div>
                )}

                {/* Always render errors in the unlocked view too (fixes H2) */}
                {actionError && (
                  <div
                    role="alert"
                    className="flex items-start gap-2 rounded-xl border border-red-200 bg-red-50 p-3 text-xs text-red-900"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" />
                    <span>{actionError}</span>
                  </div>
                )}

                <ul className="space-y-2.5">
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
                        className="rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-3.5"
                      >
                        <div className="flex items-center justify-between gap-3">
                          <div className="flex min-w-0 items-center gap-2.5">
                            <FileIcon className="h-4 w-4 shrink-0 text-[var(--color-brand-dark)]" />
                            <div className="min-w-0">
                              <div className="truncate text-sm font-semibold text-[var(--color-ink)]">
                                {file.name}
                              </div>
                              <div className="text-xs text-[var(--color-ink-muted)]">
                                {formatBytes(file.plaintextSize)}
                              </div>
                            </div>
                          </div>

                          {isDone ? (
                            <span className="inline-flex shrink-0 items-center gap-1 text-xs font-semibold text-emerald-700">
                              <CheckCircle2 className="h-4 w-4" /> Verified
                            </span>
                          ) : (
                            <button
                              type="button"
                              disabled={downloadingFileId !== null || completedBurned}
                              onClick={() => void downloadSingleFile(manifest, derivedKeys, idx)}
                              className="inline-flex min-h-[38px] shrink-0 items-center gap-1.5 rounded-lg bg-[var(--color-brand-dark)] px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)] disabled:opacity-50"
                            >
                              <Download className="h-3.5 w-3.5" />
                              <span>{isDownloading ? `${pct}%` : 'Download'}</span>
                            </button>
                          )}
                        </div>

                        {isDownloading && (
                          <div className="mt-2.5">
                            <div className="h-1.5 overflow-hidden rounded-full bg-neutral-200">
                              <div
                                className="h-full rounded-full bg-emerald-600 transition-all duration-150"
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                            <div className="mt-1 text-[11px] text-[var(--color-ink-muted)]">
                              Decrypting &amp; verifying AES-256-GCM integrity (
                              {formatBytes(decryptedBytes)} / {formatBytes(file.plaintextSize)})
                            </div>
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ul>

                {completedBurned && (
                  <div className="flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900">
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-700" />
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
                  <div className="rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-4">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2 text-xs font-semibold text-[var(--color-ink)]">
                        <Mail className="h-4 w-4 text-[var(--color-brand-dark)]" />
                        <span>Step 1: Verify Your Email</span>
                      </div>
                      {emailVerified && (
                        <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700">
                          <CheckCircle2 className="h-3.5 w-3.5" /> Verified
                        </span>
                      )}
                    </div>

                    {!emailVerified && (
                      <div className="mt-3 space-y-3">
                        <div className="flex gap-2">
                          <input
                            type="email"
                            aria-label="Authorized recipient email address"
                            value={email}
                            disabled={otpBusy}
                            onChange={(e) => setEmail(e.target.value)}
                            placeholder="Enter your authorized email address"
                            className="w-full rounded-xl border border-[var(--color-stone-border)] bg-white px-3 py-2 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:outline-none"
                          />
                          <button
                            type="button"
                            disabled={otpBusy || !email.trim() || !turnstileReady}
                            onClick={() => void handleSendOtp()}
                            className="shrink-0 rounded-xl bg-[var(--color-ink)] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[var(--color-ink-soft)] disabled:opacity-40"
                          >
                            {otpBusy ? 'Sending...' : 'Send Code'}
                          </button>
                        </div>

                        {otpSentMessage && (
                          <div className="space-y-2.5">
                            <p className="text-xs text-sky-900">{otpSentMessage}</p>
                            <div className="flex gap-2">
                              <input
                                type="text"
                                aria-label="6-digit verification code"
                                inputMode="numeric"
                                maxLength={6}
                                value={otpCode}
                                disabled={otpBusy}
                                onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, ''))}
                                placeholder="6-digit code"
                                className="w-full rounded-xl border border-[var(--color-stone-border)] bg-white px-3 py-2 font-mono text-sm tracking-[0.25em] text-[var(--color-ink)] placeholder:font-sans placeholder:text-xs placeholder:tracking-normal placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:outline-none"
                              />
                              <button
                                type="button"
                                disabled={otpBusy || otpCode.length !== 6}
                                onClick={() => void handleVerifyOtp()}
                                className="shrink-0 rounded-xl bg-[var(--color-brand-dark)] px-4 py-2 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)] disabled:opacity-40"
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
                  <div className="rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-4">
                    <label
                      htmlFor="recipient-password"
                      className="flex items-center gap-2 text-xs font-semibold text-[var(--color-ink)]"
                    >
                      <KeyRound className="h-4 w-4 text-[var(--color-brand-dark)]" />
                      <span>
                        {info.requiresEmailOtp ? 'Step 2: Enter Password' : 'Enter Password'}
                      </span>
                    </label>
                    <div className="relative mt-2.5">
                      <input
                        id="recipient-password"
                        type={showPassword ? 'text' : 'password'}
                        value={password}
                        disabled={unlocking}
                        onChange={(e) => setPassword(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' && !unlockingRef.current) {
                            void handleUnlockAndDownload();
                          }
                        }}
                        placeholder="Password provided by sender"
                        className="w-full rounded-xl border border-[var(--color-stone-border)] bg-white py-2.5 pl-3 pr-10 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:outline-none"
                      />
                      <button
                        type="button"
                        aria-label={showPassword ? 'Hide password' : 'Show password'}
                        onClick={() => setShowPassword((v) => !v)}
                        className="absolute right-2.5 top-2.5 text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]"
                      >
                        {showPassword ? (
                          <EyeOff className="h-4 w-4" />
                        ) : (
                          <Eye className="h-4 w-4" />
                        )}
                      </button>
                    </div>
                  </div>
                )}

                <TurnstileWidget
                  siteKey={info.turnstileSiteKey}
                  resetKey={turnstileResetKey}
                  onToken={setTurnstileToken}
                />

                {actionError && (
                  <div
                    role="alert"
                    className="flex items-start gap-2 rounded-xl border border-red-200 bg-red-50 p-3 text-xs text-red-900"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" />
                    <span>{actionError}</span>
                  </div>
                )}

                <button
                  type="button"
                  disabled={
                    unlocking ||
                    !turnstileReady ||
                    (info.requiresEmailOtp && !emailVerified) ||
                    (info.requiresPassword && !password)
                  }
                  onClick={() => void handleUnlockAndDownload()}
                  className="flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-[var(--color-brand-dark)] px-5 py-3 text-sm font-semibold text-white shadow-md transition hover:bg-[var(--color-brand-deep)] disabled:cursor-not-allowed disabled:opacity-45"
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

                <p className="text-center text-[11px] text-[var(--color-ink-muted)]">
                  Expires {formatDateTime(info.expiresAt)} &bull; Decrypted locally in your browser
                </p>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
