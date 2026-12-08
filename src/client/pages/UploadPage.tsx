import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  ChevronDown,
  Clock,
  Download,
  Eye,
  EyeOff,
  File as FileIcon,
  Flame,
  Globe,
  KeyRound,
  Lock,
  Mail,
  Plus,
  RefreshCw,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-react';
import { MAX_FILES_PER_SHARE, MAX_RECIPIENTS_PER_SHARE } from '../../shared/constants';
import { RecipientInputSchema, type AccessMode } from '../../shared/types';
import { generateStrongPassphrase } from '../crypto/engine';
import { formatBytes } from '../lib/format';
import {
  uploadEncryptedShare,
  type UploadProgress,
  type UploadShareResult,
} from '../lib/uploader';
import { ShareReadyModal } from '../components/ShareReadyModal';

interface UploadPageProps {
  maxShareBytes: number;
  maxExpiryDays: number;
  defaultOneClickExpiryDays: number;
  onGoDashboard: () => void;
}

const EXPIRY_PRESETS = [
  { label: '1 hour', seconds: 3600 },
  { label: '24 hours', seconds: 86400 },
  { label: '3 days', seconds: 3 * 86400 },
  { label: '7 days', seconds: 7 * 86400 },
  { label: '14 days', seconds: 14 * 86400 },
  { label: '30 days', seconds: 30 * 86400 },
];

export function UploadPage({
  maxShareBytes,
  maxExpiryDays,
  defaultOneClickExpiryDays,
  onGoDashboard,
}: UploadPageProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const availablePresets = EXPIRY_PRESETS.filter((p) => p.seconds <= maxExpiryDays * 86400);
  const defaultExpirySeconds =
    availablePresets.find((p) => p.seconds === 7 * 86400)?.seconds ??
    availablePresets[availablePresets.length - 1]?.seconds ??
    3600;

  const [files, setFiles] = useState<File[]>([]);
  const [dragging, setDragging] = useState(false);

  const [primaryMode, setPrimaryMode] = useState<'email_otp' | 'password' | 'unprotected'>(
    'email_otp',
  );
  const [stackPasswordWithEmail, setStackPasswordWithEmail] = useState(false);
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [recipientInput, setRecipientInput] = useState('');
  const [recipients, setRecipients] = useState<string[]>([]);
  const [recipientError, setRecipientError] = useState<string | null>(null);

  const [isOneClick, setIsOneClick] = useState(false);
  const [expiresInSeconds, setExpiresInSeconds] = useState(defaultExpirySeconds);
  const [maxDownloads, setMaxDownloads] = useState<number | null>(null);
  const [title, setTitle] = useState('');
  const [note, setNote] = useState('');
  const [senderLabel, setSenderLabel] = useState('');
  const [notifyOnDownload, setNotifyOnDownload] = useState(true);
  const [emailLinkDirectly, setEmailLinkDirectly] = useState(false);

  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState<UploadProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [readyResult, setReadyResult] = useState<UploadShareResult | null>(null);

  // Abort active upload if user navigates away mid-upload (fixes M3)
  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  // Warn before closing tab during an active upload
  useEffect(() => {
    if (!uploading) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [uploading]);

  const totalPlaintextBytes = files.reduce((sum, f) => sum + f.size, 0);
  const effectiveAccessMode: AccessMode =
    primaryMode === 'email_otp' && stackPasswordWithEmail ? 'email_otp_and_password' : primaryMode;
  const needsPassword =
    effectiveAccessMode === 'password' || effectiveAccessMode === 'email_otp_and_password';
  const needsEmail =
    effectiveAccessMode === 'email_otp' || effectiveAccessMode === 'email_otp_and_password';

  const exactEmails = recipients.filter((r) => !r.startsWith('@'));

  const addFiles = (incoming: FileList | File[]) => {
    setError(null);
    const list = Array.from(incoming);
    if (list.length === 0) return;

    setFiles((prev) => {
      const next = [...prev, ...list];
      if (next.length > MAX_FILES_PER_SHARE) {
        setError(`Maximum ${MAX_FILES_PER_SHARE} files per share.`);
        return prev;
      }
      const nextTotal = next.reduce((sum, f) => sum + f.size, 0);
      if (nextTotal > maxShareBytes) {
        setError(`Total size exceeds the ${formatBytes(maxShareBytes)} limit.`);
        return prev;
      }
      return next;
    });
  };

  const removeFile = (index: number) => {
    setFiles((prev) => prev.filter((_, idx) => idx !== index));
  };

  const addRecipient = (rawValue?: string) => {
    const raw = (rawValue ?? recipientInput).trim();
    if (!raw) return;
    setRecipientError(null);

    const parts = raw
      .split(/[\s,;]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

    const next = [...recipients];
    for (const part of parts) {
      const check = RecipientInputSchema.safeParse(part);
      if (!check.success) {
        setRecipientError(`Invalid email or @domain rule: "${part}"`);
        return;
      }
      if (!next.includes(check.data)) {
        if (next.length >= MAX_RECIPIENTS_PER_SHARE) {
          setRecipientError(`Maximum ${MAX_RECIPIENTS_PER_SHARE} recipients per share.`);
          return;
        }
        next.push(check.data);
      }
    }
    setRecipients(next);
    setRecipientInput('');
  };

  const removeRecipient = (rec: string) => {
    setRecipients((prev) => prev.filter((r) => r !== rec));
  };

  const handleToggleOneClick = (enabled: boolean) => {
    setIsOneClick(enabled);
    if (enabled) {
      setMaxDownloads(1);
      const target = Math.min(defaultOneClickExpiryDays, maxExpiryDays) * 86400;
      const closest =
        availablePresets.find((p) => p.seconds === target)?.seconds ?? defaultExpirySeconds;
      setExpiresInSeconds(closest);
    } else {
      setMaxDownloads(null);
    }
  };

  const handleUpload = async () => {
    setError(null);
    if (files.length === 0) {
      setError('Select at least one file to encrypt and share.');
      return;
    }
    if (totalPlaintextBytes > maxShareBytes) {
      setError(`Total size exceeds ${formatBytes(maxShareBytes)}.`);
      return;
    }

    let finalRecipients = recipients;
    if (needsEmail && recipientInput.trim()) {
      const candidate = recipientInput.trim().toLowerCase();
      const check = RecipientInputSchema.safeParse(candidate);
      if (!check.success) {
        setError(`Invalid recipient "${candidate}". Use email@domain.com or @domain.com.`);
        return;
      }
      if (!finalRecipients.includes(check.data)) {
        finalRecipients = [...finalRecipients, check.data];
        setRecipients(finalRecipients);
        setRecipientInput('');
      }
    }

    if (needsEmail && finalRecipients.length === 0) {
      setError('Add at least one authorized recipient email or @domain.com rule.');
      return;
    }
    if (needsPassword && password.length < 6) {
      setError(
        'Please enter a password of at least 6 characters (or generate a strong passphrase).',
      );
      return;
    }

    const controller = new AbortController();
    abortRef.current = controller;
    setUploading(true);
    setProgress(null);

    try {
      const finalExactEmails = finalRecipients.filter((r) => !r.startsWith('@'));
      const result = await uploadEncryptedShare({
        files,
        accessMode: effectiveAccessMode,
        password: needsPassword ? password : undefined,
        recipients: needsEmail ? finalRecipients : undefined,
        expiresInSeconds,
        maxDownloads: isOneClick ? 1 : maxDownloads,
        title: title.trim() || undefined,
        note: note.trim() || undefined,
        senderLabel: senderLabel.trim() || undefined,
        notifyOnDownload,
        emailLinkDirectly: needsEmail && emailLinkDirectly && finalExactEmails.length > 0,
        directNotifyEmails:
          needsEmail && emailLinkDirectly && finalExactEmails.length > 0
            ? finalExactEmails
            : undefined,
        onProgress: setProgress,
        signal: controller.signal,
      });

      setReadyResult(result);
      setFiles([]);
      setTitle('');
      setNote('');
      setSenderLabel('');
      setPassword('');
    } catch (err) {
      if (err instanceof Error && err.message === 'Upload cancelled') {
        setError('Upload cancelled and cleaned up.');
      } else {
        setError(err instanceof Error ? err.message : 'Upload failed');
      }
    } finally {
      abortRef.current = null;
      setUploading(false);
      setProgress(null);
    }
  };

  const progressPct =
    progress && progress.totalBytes > 0
      ? Math.min(100, Math.round((progress.uploadedBytes / progress.totalBytes) * 100))
      : 0;

  return (
    <div className="bg-[var(--color-stone-bg)] py-8 sm:py-10">
      <div className="mx-auto max-w-5xl px-4 sm:px-6 lg:px-8">
        <div className="mb-6">
          <h1 className="font-display text-2xl font-bold tracking-tight text-[var(--color-ink)] sm:text-3xl">
            Send Encrypted Files
          </h1>
          <p className="mt-1 text-sm text-[var(--color-ink-muted)]">
            Files are encrypted locally with AES-256-GCM before upload. Up to{' '}
            {formatBytes(maxShareBytes)} per transfer.
          </p>
        </div>

        <div className="grid gap-6 lg:grid-cols-5">
          {/* Left column: File Dropzone + Encrypted Note */}
          <div className="space-y-5 lg:col-span-3">
            <div
              role="button"
              tabIndex={uploading ? -1 : 0}
              aria-label="Select or drop files to encrypt and upload"
              onKeyDown={(e) => {
                if (!uploading && (e.key === 'Enter' || e.key === ' ')) {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                if (!uploading) addFiles(e.dataTransfer.files);
              }}
              onClick={() => !uploading && fileInputRef.current?.click()}
              className={`cursor-pointer rounded-2xl border-2 border-dashed bg-white p-8 text-center transition ${
                dragging
                  ? 'border-[var(--color-brand)] bg-[var(--color-brand-tint)]'
                  : 'border-[var(--color-stone-border)] hover:border-[var(--color-brand-dark)]'
              } ${uploading ? 'pointer-events-none opacity-60' : ''}`}
            >
              <input
                ref={fileInputRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => {
                  if (e.target.files) addFiles(e.target.files);
                  e.target.value = '';
                }}
              />
              <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-[var(--color-brand-tint)]">
                <UploadCloud className="h-6 w-6 text-[var(--color-brand-dark)]" />
              </div>
              <p className="mt-3 font-display text-base font-bold text-[var(--color-ink)]">
                Drop files here or click to browse
              </p>
              <p className="mt-1 text-xs text-[var(--color-ink-muted)]">
                Single or multiple files up to {formatBytes(maxShareBytes)} &bull; Encrypted in
                browser before upload
              </p>
            </div>

            {files.length > 0 && (
              <div className="rounded-2xl border border-[var(--color-stone-border)] bg-white p-4">
                <div className="mb-3 flex items-center justify-between text-xs">
                  <span className="font-semibold text-[var(--color-ink)]">
                    {files.length} file{files.length === 1 ? '' : 's'} selected (
                    {formatBytes(totalPlaintextBytes)})
                  </span>
                  {!uploading && (
                    <button
                      type="button"
                      onClick={() => setFiles([])}
                      className="font-medium text-[var(--color-ink-muted)] hover:text-red-700"
                    >
                      Clear all
                    </button>
                  )}
                </div>
                <ul className="max-h-56 space-y-2 overflow-y-auto pr-1">
                  {files.map((f, idx) => (
                    <li
                      key={`${f.name}-${f.size}-${idx}`}
                      className="flex items-center justify-between gap-3 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2 text-xs"
                    >
                      <div className="flex min-w-0 items-center gap-2.5">
                        <FileIcon className="h-4 w-4 shrink-0 text-[var(--color-brand-dark)]" />
                        <span className="truncate font-medium text-[var(--color-ink)]">
                          {f.name}
                        </span>
                      </div>
                      <div className="flex shrink-0 items-center gap-3">
                        <span className="text-[var(--color-ink-muted)]">{formatBytes(f.size)}</span>
                        {!uploading && (
                          <button
                            type="button"
                            onClick={() => removeFile(idx)}
                            aria-label={`Remove ${f.name}`}
                            className="text-[var(--color-ink-muted)] hover:text-red-700"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
                {isOneClick && files.length > 1 && (
                  <p className="mt-3 rounded-lg border border-[var(--color-brand)]/25 bg-[var(--color-brand-tint)] px-3 py-2 text-[11px] text-[var(--color-brand-deep)]">
                    Multiple files with One-Click enabled automatically stream into a single
                    encrypted <code>.zip</code> archive so 1 click delivers all files before burning.
                  </p>
                )}
              </div>
            )}

            <div className="space-y-3 rounded-2xl border border-[var(--color-stone-border)] bg-white p-5">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-xs font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                  Encrypted Message (Optional)
                </h2>
                <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-700">
                  <Lock className="h-3 w-3" /> End-to-End Encrypted
                </span>
              </div>
              <input
                type="text"
                aria-label="Transfer title"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                disabled={uploading}
                maxLength={120}
                placeholder="Transfer title (e.g., Oakridge Structural Rev 3)"
                className="w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2.5 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
              />
              <textarea
                rows={2}
                aria-label="Encrypted note to recipient"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                disabled={uploading}
                maxLength={1000}
                placeholder="Optional note visible only to the recipient after decryption..."
                className="w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2.5 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
              />
              <div className="border-t border-[var(--color-stone-border)] pt-3">
                <label
                  htmlFor="sender-label-input"
                  className="block text-[11px] font-medium text-[var(--color-ink-muted)]"
                >
                  Dashboard reference label (optional, stored unencrypted for your My Shares list)
                </label>
                <input
                  id="sender-label-input"
                  type="text"
                  value={senderLabel}
                  onChange={(e) => setSenderLabel(e.target.value)}
                  disabled={uploading}
                  maxLength={120}
                  placeholder="e.g., Permit set for Bob"
                  className="mt-1.5 w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                />
              </div>
            </div>
          </div>

          {/* Right column: Access Control & Expiration */}
          <div className="space-y-5 lg:col-span-2">
            <div className="rounded-2xl border border-[var(--color-stone-border)] bg-white p-5">
              <h2 className="font-display text-xs font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                Access Protection
              </h2>

              <div className="mt-3 grid grid-cols-3 gap-1.5 rounded-xl bg-[var(--color-stone-bg)] p-1">
                {[
                  { id: 'email_otp' as const, label: 'Email', icon: Mail },
                  { id: 'password' as const, label: 'Password', icon: KeyRound },
                  { id: 'unprotected' as const, label: 'Open Link', icon: Globe },
                ].map((opt) => {
                  const Icon = opt.icon;
                  const active = primaryMode === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      aria-pressed={active}
                      disabled={uploading}
                      onClick={() => setPrimaryMode(opt.id)}
                      className={`flex min-h-[48px] flex-col items-center justify-center gap-1 rounded-lg px-2 py-2 text-[11px] font-semibold transition ${
                        active
                          ? 'bg-[var(--color-ink)] text-white shadow-sm'
                          : 'text-[var(--color-ink-muted)] hover:bg-white hover:text-[var(--color-ink)]'
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5" />
                      <span>{opt.label}</span>
                    </button>
                  );
                })}
              </div>

              {primaryMode === 'email_otp' && (
                <div className="mt-4 space-y-3">
                  <div>
                    <label
                      htmlFor="recipient-email-input"
                      className="text-xs font-semibold text-[var(--color-ink)]"
                    >
                      Allowed recipient email(s) or @domain
                    </label>
                    <div className="mt-1.5 flex gap-1.5">
                      <input
                        id="recipient-email-input"
                        type="text"
                        value={recipientInput}
                        disabled={uploading}
                        onChange={(e) => {
                          setRecipientInput(e.target.value);
                          setRecipientError(null);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ',') {
                            e.preventDefault();
                            addRecipient();
                          }
                        }}
                        placeholder="client@partner.com"
                        className="w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                      />
                      <button
                        type="button"
                        disabled={uploading}
                        aria-label="Add recipient"
                        onClick={() => addRecipient()}
                        className="flex shrink-0 items-center justify-center rounded-xl bg-[var(--color-ink)] px-3 text-white hover:bg-[var(--color-ink-soft)]"
                      >
                        <Plus className="h-4 w-4" />
                      </button>
                    </div>
                    {recipientError && (
                      <p className="mt-1 text-[11px] text-red-700">{recipientError}</p>
                    )}
                    {recipients.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {recipients.map((rec) => (
                          <span
                            key={rec}
                            className="inline-flex items-center gap-1 rounded-full border border-[var(--color-brand)]/30 bg-[var(--color-brand-tint)] px-2.5 py-1 text-[11px] font-medium text-[var(--color-brand-deep)]"
                          >
                            <span>{rec}</span>
                            {!uploading && (
                              <button
                                type="button"
                                aria-label={`Remove ${rec}`}
                                onClick={() => removeRecipient(rec)}
                                className="text-[var(--color-brand-dark)] hover:text-[var(--color-ink)]"
                              >
                                <X className="h-3 w-3" />
                              </button>
                            )}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  <label className="flex items-start gap-2 text-xs text-[var(--color-ink)]">
                    <input
                      type="checkbox"
                      checked={stackPasswordWithEmail}
                      disabled={uploading}
                      onChange={(e) => setStackPasswordWithEmail(e.target.checked)}
                      className="mt-0.5 rounded accent-[var(--color-brand-dark)]"
                    />
                    <span>Also require a password (two-factor unlock)</span>
                  </label>

                  {exactEmails.length > 0 && (
                    <label className="flex items-start gap-2 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-3 text-xs text-[var(--color-ink)]">
                      <input
                        type="checkbox"
                        checked={emailLinkDirectly}
                        disabled={uploading}
                        onChange={(e) => setEmailLinkDirectly(e.target.checked)}
                        className="mt-0.5 rounded accent-[var(--color-brand-dark)]"
                      />
                      <span>
                        <span className="font-medium">
                          Email share link via Cloudflare Email Service
                        </span>
                        <span className="mt-0.5 block text-[11px] text-[var(--color-ink-muted)]">
                          Convenience option: link briefly passes through Cloudflare Email (never
                          stored or logged). Leave unchecked for strict zero-knowledge copy-link.
                        </span>
                      </span>
                    </label>
                  )}
                </div>
              )}

              {needsPassword && (
                <div className="mt-4">
                  <div className="flex items-center justify-between">
                    <label
                      htmlFor="share-password-input"
                      className="text-xs font-semibold text-[var(--color-ink)]"
                    >
                      Encryption Password
                    </label>
                    <button
                      type="button"
                      disabled={uploading}
                      onClick={() => {
                        setPassword(generateStrongPassphrase());
                        setShowPassword(true);
                      }}
                      className="inline-flex items-center gap-1 text-[11px] font-semibold text-[var(--color-brand-dark)] hover:text-[var(--color-brand-deep)]"
                    >
                      <RefreshCw className="h-3 w-3" />
                      <span>Generate strong</span>
                    </button>
                  </div>
                  <div className="relative mt-1.5">
                    <input
                      id="share-password-input"
                      type={showPassword ? 'text' : 'password'}
                      value={password}
                      disabled={uploading}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter a strong password"
                      className="w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] py-2.5 pl-3 pr-10 font-mono text-xs text-[var(--color-ink)] placeholder:font-sans placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                    />
                    <button
                      type="button"
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-2.5 top-2.5 text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>
              )}

              {primaryMode === 'unprotected' && (
                <p className="mt-3 text-xs leading-relaxed text-[var(--color-ink-muted)]">
                  Anyone with the full encrypted link can decrypt and download until expiration.
                  Files remain end-to-end encrypted in transit and at rest.
                </p>
              )}
            </div>

            {/* Expiration & Limits */}
            <div className="space-y-4 rounded-2xl border border-[var(--color-stone-border)] bg-white p-5">
              <h2 className="font-display text-xs font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                Expiration &amp; Limits
              </h2>

              <button
                type="button"
                disabled={uploading}
                onClick={() => handleToggleOneClick(!isOneClick)}
                aria-pressed={isOneClick}
                className={`flex w-full items-center justify-between rounded-xl border p-3 text-left transition ${
                  isOneClick
                    ? 'border-[var(--color-brand)] bg-[var(--color-brand-tint)]'
                    : 'border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] hover:border-[var(--color-ink-muted)]'
                }`}
              >
                <div className="flex items-center gap-2.5">
                  <Flame
                    className={`h-4 w-4 ${isOneClick ? 'text-[var(--color-brand-dark)]' : 'text-[var(--color-ink-muted)]'}`}
                  />
                  <div>
                    <div className="text-xs font-semibold text-[var(--color-ink)]">
                      One-Click (Burn After Reading)
                    </div>
                    <div className="text-[11px] text-[var(--color-ink-muted)]">
                      Permanently deleted after 1 download
                    </div>
                  </div>
                </div>
                <div
                  className={`h-5 w-9 rounded-full p-0.5 transition ${
                    isOneClick ? 'bg-[var(--color-brand-dark)]' : 'bg-neutral-300'
                  }`}
                >
                  <div
                    className={`h-4 w-4 rounded-full bg-white shadow-sm transition ${
                      isOneClick ? 'translate-x-4' : 'translate-x-0'
                    }`}
                  />
                </div>
              </button>

              <div className={`grid gap-3 ${isOneClick ? 'grid-cols-1' : 'grid-cols-2'}`}>
                <div>
                  <label
                    htmlFor="expiry-select"
                    className="flex items-center gap-1.5 text-xs font-semibold leading-4 text-[var(--color-ink)]"
                  >
                    <Clock className="h-3.5 w-3.5 shrink-0 text-[var(--color-ink-muted)]" />
                    <span>{isOneClick ? 'Safety expiry' : 'Expires after'}</span>
                  </label>
                  <div className="relative mt-1.5">
                    <select
                      id="expiry-select"
                      value={expiresInSeconds}
                      disabled={uploading}
                      onChange={(e) => setExpiresInSeconds(Number(e.target.value))}
                      className="h-9 w-full cursor-pointer appearance-none rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] pl-3 pr-9 text-xs font-medium text-[var(--color-ink)] transition hover:border-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none disabled:cursor-not-allowed disabled:opacity-60"
                    >
                      {availablePresets.map((p) => (
                        <option key={p.seconds} value={p.seconds}>
                          {p.label}
                        </option>
                      ))}
                    </select>
                    <ChevronDown
                      aria-hidden="true"
                      className="pointer-events-none absolute right-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--color-ink-muted)]"
                    />
                  </div>
                </div>

                {!isOneClick && (
                  <div>
                    <label
                      htmlFor="max-downloads-select"
                      className="flex items-center gap-1.5 text-xs font-semibold leading-4 text-[var(--color-ink)]"
                    >
                      <Download className="h-3.5 w-3.5 shrink-0 text-[var(--color-ink-muted)]" />
                      <span>Max downloads</span>
                    </label>
                    <div className="relative mt-1.5">
                      <select
                        id="max-downloads-select"
                        value={maxDownloads === null ? 'unlimited' : String(maxDownloads)}
                        disabled={uploading}
                        onChange={(e) =>
                          setMaxDownloads(
                            e.target.value === 'unlimited' ? null : Number(e.target.value),
                          )
                        }
                        className="h-9 w-full cursor-pointer appearance-none rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] pl-3 pr-9 text-xs font-medium text-[var(--color-ink)] transition hover:border-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none disabled:cursor-not-allowed disabled:opacity-60"
                      >
                        <option value="unlimited">Unlimited</option>
                        <option value="5">5 downloads</option>
                        <option value="10">10 downloads</option>
                        <option value="25">25 downloads</option>
                      </select>
                      <ChevronDown
                        aria-hidden="true"
                        className="pointer-events-none absolute right-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--color-ink-muted)]"
                      />
                    </div>
                  </div>
                )}
              </div>

              <label className="flex items-center gap-2 text-xs text-[var(--color-ink)]">
                <input
                  type="checkbox"
                  checked={notifyOnDownload}
                  disabled={uploading}
                  onChange={(e) => setNotifyOnDownload(e.target.checked)}
                  className="rounded accent-[var(--color-brand-dark)]"
                />
                <span>Email me a receipt when downloaded</span>
              </label>
            </div>

            {error && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-xl border border-red-200 bg-red-50 p-3 text-xs text-red-900"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" />
                <span>{error}</span>
              </div>
            )}

            {uploading && progress ? (
              <div className="rounded-2xl border border-[var(--color-brand)]/40 bg-white p-4 shadow-sm">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-[var(--color-ink)]">
                    {progress.phase === 'preparing'
                      ? 'Deriving encryption keys...'
                      : progress.phase === 'finalizing'
                        ? 'Finalizing encrypted transfer...'
                        : `Encrypting & uploading (${progressPct}%)`}
                  </span>
                  <span className="text-[var(--color-ink-muted)]">
                    {progress.speedBytesPerSec > 0
                      ? `${formatBytes(progress.speedBytesPerSec)}/s`
                      : ''}
                  </span>
                </div>
                <div className="mt-2 h-2 overflow-hidden rounded-full bg-[var(--color-stone-bg)]">
                  <div
                    className="h-full rounded-full bg-[var(--color-brand)] transition-all duration-150"
                    style={{ width: `${progressPct}%` }}
                  />
                </div>
                <div className="mt-2 flex items-center justify-between text-[11px] text-[var(--color-ink-muted)]">
                  <span className="truncate pr-2">
                    {formatBytes(progress.uploadedBytes)} / {formatBytes(progress.totalBytes)}
                  </span>
                  <button
                    type="button"
                    onClick={() => abortRef.current?.abort()}
                    className="shrink-0 font-semibold text-red-700 hover:text-red-900"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => void handleUpload()}
                disabled={uploading || files.length === 0}
                className="flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-[var(--color-brand-dark)] px-5 py-3 text-sm font-semibold text-white shadow-md transition hover:bg-[var(--color-brand-deep)] disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Lock className="h-4 w-4" />
                <span>Encrypt &amp; Create Secure Link</span>
              </button>
            )}
          </div>
        </div>
      </div>

      {readyResult && (
        <ShareReadyModal
          result={readyResult}
          onClose={() => setReadyResult(null)}
          onGoDashboard={() => {
            setReadyResult(null);
            onGoDashboard();
          }}
        />
      )}
    </div>
  );
}
