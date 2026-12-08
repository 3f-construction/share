import { useRef, useState } from 'react';
import {
  AlertCircle,
  Clock,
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

  const [files, setFiles] = useState<File[]>([]);
  const [dragging, setDragging] = useState(false);

  // Access mode state
  const [primaryMode, setPrimaryMode] = useState<'email_otp' | 'password' | 'unprotected'>(
    'email_otp',
  );
  const [stackPasswordWithEmail, setStackPasswordWithEmail] = useState(false);
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [recipientInput, setRecipientInput] = useState('');
  const [recipients, setRecipients] = useState<string[]>([]);
  const [recipientError, setRecipientError] = useState<string | null>(null);

  // Expiration & options
  const [isOneClick, setIsOneClick] = useState(false);
  const [expiresInSeconds, setExpiresInSeconds] = useState(7 * 86400);
  const [maxDownloads, setMaxDownloads] = useState<number | null>(null);
  const [title, setTitle] = useState('');
  const [note, setNote] = useState('');
  const [senderLabel, setSenderLabel] = useState('');
  const [notifyOnDownload, setNotifyOnDownload] = useState(true);
  const [emailLinkDirectly, setEmailLinkDirectly] = useState(false);

  // Upload status
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState<UploadProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [readyResult, setReadyResult] = useState<UploadShareResult | null>(null);

  const totalPlaintextBytes = files.reduce((sum, f) => sum + f.size, 0);
  const effectiveAccessMode: AccessMode =
    primaryMode === 'email_otp' && stackPasswordWithEmail ? 'email_otp_and_password' : primaryMode;
  const needsPassword =
    effectiveAccessMode === 'password' || effectiveAccessMode === 'email_otp_and_password';
  const needsEmail =
    effectiveAccessMode === 'email_otp' || effectiveAccessMode === 'email_otp_and_password';

  const exactEmails = recipients.filter((r) => !r.startsWith('@'));
  const availablePresets = EXPIRY_PRESETS.filter((p) => p.seconds <= maxExpiryDays * 86400);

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
      setExpiresInSeconds(Math.min(defaultOneClickExpiryDays, maxExpiryDays) * 86400);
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

    // Flush any typed recipient still sitting in the input box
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
      setError('Please enter a password of at least 6 characters (or generate a strong passphrase).');
      return;
    }

    const controller = new AbortController();
    abortRef.current = controller;
    setUploading(true);
    setProgress(null);

    try {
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
        emailLinkDirectly: needsEmail && emailLinkDirectly && exactEmails.length > 0,
        directNotifyEmails:
          needsEmail && emailLinkDirectly
            ? finalRecipients.filter((r) => !r.startsWith('@'))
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

  const handleCancelUpload = () => {
    abortRef.current?.abort();
  };

  const progressPct =
    progress && progress.totalBytes > 0
      ? Math.min(100, Math.round((progress.uploadedBytes / progress.totalBytes) * 100))
      : 0;

  return (
    <div className="mx-auto max-w-4xl px-4 py-8 sm:px-6">
      <div className="mb-6">
        <h1 className="text-2xl font-bold tracking-tight text-white">Send Encrypted Files</h1>
        <p className="mt-1 text-sm text-slate-400">
          Files are encrypted in your browser with AES-256-GCM before upload. Up to{' '}
          {formatBytes(maxShareBytes)} per transfer.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-5">
        {/* Left column: Files + Encrypted Note */}
        <div className="space-y-5 lg:col-span-3">
          <div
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
            className={`cursor-pointer rounded-2xl border-2 border-dashed p-8 text-center transition ${
              dragging
                ? 'border-amber-400 bg-amber-500/10'
                : 'border-slate-800 bg-slate-900/60 hover:border-slate-700 hover:bg-slate-900'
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
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-amber-500/15 ring-1 ring-amber-500/30">
              <UploadCloud className="h-6 w-6 text-amber-400" />
            </div>
            <p className="mt-3 text-sm font-medium text-white">
              Drop files here or click to browse
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Single or multiple files up to {formatBytes(maxShareBytes)} • Encrypted locally before
              upload
            </p>
          </div>

          {files.length > 0 && (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
              <div className="mb-3 flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-200">
                  {files.length} file{files.length === 1 ? '' : 's'} selected (
                  {formatBytes(totalPlaintextBytes)})
                </span>
                {!uploading && (
                  <button
                    type="button"
                    onClick={() => setFiles([])}
                    className="text-slate-400 hover:text-rose-400"
                  >
                    Clear all
                  </button>
                )}
              </div>
              <ul className="max-h-56 space-y-2 overflow-y-auto pr-1">
                {files.map((f, idx) => (
                  <li
                    key={`${f.name}-${f.size}-${idx}`}
                    className="flex items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <FileIcon className="h-4 w-4 shrink-0 text-amber-400" />
                      <span className="truncate text-slate-200">{f.name}</span>
                    </div>
                    <div className="flex shrink-0 items-center gap-3">
                      <span className="text-slate-400">{formatBytes(f.size)}</span>
                      {!uploading && (
                        <button
                          type="button"
                          onClick={() => removeFile(idx)}
                          aria-label={`Remove ${f.name}`}
                          className="text-slate-500 hover:text-rose-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
              {isOneClick && files.length > 1 && (
                <p className="mt-3 rounded-lg bg-slate-950/80 px-3 py-2 text-[11px] text-amber-300">
                  Multiple files with One-Click enabled will be streamed into a single encrypted{' '}
                  <code>.zip</code> archive so 1 download delivers all files before burning.
                </p>
              )}
            </div>
          )}

          {/* Optional encrypted title / message + optional dashboard label */}
          <div className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Encrypted Message (Optional)
              </h2>
              <span className="inline-flex items-center gap-1 text-[11px] text-emerald-400">
                <Lock className="h-3 w-3" /> End-to-End Encrypted
              </span>
            </div>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              disabled={uploading}
              maxLength={120}
              placeholder="Transfer title (e.g., Oakridge Structural Rev 3)"
              className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-amber-500 focus:outline-none"
            />
            <textarea
              rows={2}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              disabled={uploading}
              maxLength={1000}
              placeholder="Optional note visible only to the recipient after decryption..."
              className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-amber-500 focus:outline-none"
            />
            <div className="border-t border-slate-800 pt-3">
              <label className="block text-[11px] text-slate-400">
                Dashboard reference label (optional, stored unencrypted for your My Shares list)
              </label>
              <input
                type="text"
                value={senderLabel}
                onChange={(e) => setSenderLabel(e.target.value)}
                disabled={uploading}
                maxLength={120}
                placeholder="e.g., Permit set for Bob"
                className="mt-1.5 w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-amber-500 focus:outline-none"
              />
            </div>
          </div>
        </div>

        {/* Right column: Access Control & Expiration */}
        <div className="space-y-5 lg:col-span-2">
          {/* Access Mode */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Access Protection
            </h2>

            <div className="mt-3 grid grid-cols-3 gap-1.5 rounded-xl bg-slate-950 p-1">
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
                    disabled={uploading}
                    onClick={() => setPrimaryMode(opt.id)}
                    className={`flex flex-col items-center gap-1 rounded-lg px-2 py-2 text-[11px] font-medium transition ${
                      active
                        ? 'bg-amber-500 text-slate-950'
                        : 'text-slate-400 hover:bg-slate-900 hover:text-white'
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
                  <label className="text-xs font-medium text-slate-300">
                    Allowed recipient email(s) or @domain
                  </label>
                  <div className="mt-1.5 flex gap-1.5">
                    <input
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
                      className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-amber-500 focus:outline-none"
                    />
                    <button
                      type="button"
                      disabled={uploading}
                      onClick={() => addRecipient()}
                      className="flex shrink-0 items-center justify-center rounded-xl border border-slate-700 bg-slate-800 px-3 text-slate-200 hover:bg-slate-700"
                    >
                      <Plus className="h-4 w-4" />
                    </button>
                  </div>
                  {recipientError && (
                    <p className="mt-1 text-[11px] text-rose-400">{recipientError}</p>
                  )}
                  {recipients.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {recipients.map((rec) => (
                        <span
                          key={rec}
                          className="inline-flex items-center gap-1 rounded-full border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-[11px] text-sky-200"
                        >
                          <span>{rec}</span>
                          {!uploading && (
                            <button
                              type="button"
                              onClick={() => removeRecipient(rec)}
                              className="text-sky-300 hover:text-white"
                            >
                              <X className="h-3 w-3" />
                            </button>
                          )}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <label className="flex items-start gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={stackPasswordWithEmail}
                    disabled={uploading}
                    onChange={(e) => setStackPasswordWithEmail(e.target.checked)}
                    className="mt-0.5 rounded border-slate-700 bg-slate-950 accent-amber-500"
                  />
                  <span>Also require a password (two-factor unlock)</span>
                </label>

                {exactEmails.length > 0 && (
                  <label className="flex items-start gap-2 rounded-xl border border-slate-800 bg-slate-950/60 p-2.5 text-xs text-slate-300">
                    <input
                      type="checkbox"
                      checked={emailLinkDirectly}
                      disabled={uploading}
                      onChange={(e) => setEmailLinkDirectly(e.target.checked)}
                      className="mt-0.5 rounded border-slate-700 bg-slate-950 accent-amber-500"
                    />
                    <span>
                      Email share link to recipient(s) via Cloudflare Email Service
                      <span className="mt-0.5 block text-[11px] text-slate-400">
                        Convenience mode: the link briefly passes through Cloudflare Email (never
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
                  <label className="text-xs font-medium text-slate-300">Encryption Password</label>
                  <button
                    type="button"
                    disabled={uploading}
                    onClick={() => {
                      setPassword(generateStrongPassphrase());
                      setShowPassword(true);
                    }}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-amber-400 hover:text-amber-300"
                  >
                    <RefreshCw className="h-3 w-3" />
                    <span>Generate strong</span>
                  </button>
                </div>
                <div className="relative mt-1.5">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    disabled={uploading}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter a strong password"
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 py-2 pl-3 pr-9 font-mono text-xs text-white placeholder:font-sans placeholder:text-slate-500 focus:border-amber-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-2.5 top-2 text-slate-400 hover:text-white"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            )}

            {primaryMode === 'unprotected' && (
              <p className="mt-3 text-xs leading-relaxed text-slate-400">
                Anyone with the full link can decrypt and download until expiration. Files remain
                end-to-end encrypted in transit and at rest.
              </p>
            )}
          </div>

          {/* Expiration & Burn Rules */}
          <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Expiration &amp; Limits
            </h2>

            <button
              type="button"
              disabled={uploading}
              onClick={() => handleToggleOneClick(!isOneClick)}
              className={`flex w-full items-center justify-between rounded-xl border p-3 text-left transition ${
                isOneClick
                  ? 'border-rose-500/50 bg-rose-500/10'
                  : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <Flame
                  className={`h-4 w-4 ${isOneClick ? 'text-rose-400' : 'text-slate-400'}`}
                />
                <div>
                  <div className="text-xs font-semibold text-white">
                    One-Click (Burn After Reading)
                  </div>
                  <div className="text-[11px] text-slate-400">
                    Permanently deleted after 1 download
                  </div>
                </div>
              </div>
              <div
                className={`h-5 w-9 rounded-full p-0.5 transition ${
                  isOneClick ? 'bg-rose-500' : 'bg-slate-700'
                }`}
              >
                <div
                  className={`h-4 w-4 rounded-full bg-white transition ${
                    isOneClick ? 'translate-x-4' : 'translate-x-0'
                  }`}
                />
              </div>
            </button>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="flex items-center gap-1 text-xs font-medium text-slate-300">
                  <Clock className="h-3.5 w-3.5 text-slate-400" />
                  <span>{isOneClick ? 'Safety expiry' : 'Expires after'}</span>
                </label>
                <select
                  value={expiresInSeconds}
                  disabled={uploading}
                  onChange={(e) => setExpiresInSeconds(Number(e.target.value))}
                  className="mt-1.5 w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white focus:border-amber-500 focus:outline-none"
                >
                  {availablePresets.map((p) => (
                    <option key={p.seconds} value={p.seconds}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </div>

              {!isOneClick && (
                <div>
                  <label className="text-xs font-medium text-slate-300">Max downloads</label>
                  <select
                    value={maxDownloads === null ? 'unlimited' : String(maxDownloads)}
                    disabled={uploading}
                    onChange={(e) =>
                      setMaxDownloads(e.target.value === 'unlimited' ? null : Number(e.target.value))
                    }
                    className="mt-1.5 w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white focus:border-amber-500 focus:outline-none"
                  >
                    <option value="unlimited">Unlimited</option>
                    <option value="5">5 downloads</option>
                    <option value="10">10 downloads</option>
                    <option value="25">25 downloads</option>
                  </select>
                </div>
              )}
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={notifyOnDownload}
                disabled={uploading}
                onChange={(e) => setNotifyOnDownload(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 accent-amber-500"
              />
              <span>Email me a receipt when downloaded</span>
            </label>
          </div>

          {error && (
            <div className="flex items-start gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {uploading && progress ? (
            <div className="rounded-2xl border border-amber-500/30 bg-slate-900 p-4">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-white">
                  {progress.phase === 'preparing'
                    ? 'Deriving encryption keys...'
                    : progress.phase === 'finalizing'
                      ? 'Finalizing encrypted transfer...'
                      : `Encrypting & uploading (${progressPct}%)`}
                </span>
                <span className="text-slate-400">
                  {progress.speedBytesPerSec > 0
                    ? `${formatBytes(progress.speedBytesPerSec)}/s`
                    : ''}
                </span>
              </div>
              <div className="mt-2 h-2 overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full rounded-full bg-amber-500 transition-all duration-150"
                  style={{ width: `${progressPct}%` }}
                />
              </div>
              <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                <span className="truncate pr-2">
                  {formatBytes(progress.uploadedBytes)} / {formatBytes(progress.totalBytes)}
                </span>
                <button
                  type="button"
                  onClick={handleCancelUpload}
                  className="shrink-0 font-medium text-rose-400 hover:text-rose-300"
                >
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <button
              type="button"
              onClick={handleUpload}
              disabled={uploading || files.length === 0}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-amber-500 px-5 py-3 text-sm font-semibold text-slate-950 shadow-lg shadow-amber-500/20 transition hover:bg-amber-400 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Lock className="h-4 w-4" />
              <span>Encrypt &amp; Create Secure Link</span>
            </button>
          )}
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
