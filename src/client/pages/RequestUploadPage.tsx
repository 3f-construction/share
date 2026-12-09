import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  File as FileIcon,
  Loader2,
  Lock,
  Plus,
  ShieldCheck,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-react';
import { MAX_FILES_PER_SHARE } from '../../shared/constants';
import type { PublicFileRequestInfo } from '../../shared/types';
import { TurnstileWidget } from '../components/TurnstileWidget';
import { ApiError, fetchPublicFileRequestInfo } from '../lib/api';
import { formatBytes, formatDateTime } from '../lib/format';
import {
  uploadFilesToRequest,
  type RequestUploadProgress,
} from '../lib/request-uploader';

interface RequestUploadPageProps {
  requestId: string;
}

interface CustomMetaRow {
  id: number;
  key: string;
  value: string;
}

export function RequestUploadPage({ requestId }: RequestUploadPageProps) {
  const [info, setInfo] = useState<PublicFileRequestInfo | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const [submitterName, setSubmitterName] = useState('');
  const [fileDescription, setFileDescription] = useState('');
  const [company, setCompany] = useState('');
  const [projectRef, setProjectRef] = useState('');
  const [notes, setNotes] = useState('');
  const [customFields, setCustomFields] = useState<CustomMetaRow[]>([]);
  const nextMetaId = useRef(1);

  const [files, setFiles] = useState<File[]>([]);
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileResetKey, setTurnstileResetKey] = useState(0);

  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState<RequestUploadProgress | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [completed, setCompleted] = useState<{ fileCount: number; totalBytes: number } | null>(
    null,
  );
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setLoadError(null);
    void fetchPublicFileRequestInfo(requestId)
      .then((data) => {
        if (active) setInfo(data);
      })
      .catch((err) => {
        if (!active) return;
        if (err instanceof ApiError) {
          setLoadError(err.message);
        } else {
          setLoadError('Unable to load this file request link.');
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [requestId]);

  useEffect(() => {
    if (!uploading) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [uploading]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const maxShareBytes = info?.maxShareBytes ?? 1024 * 1024 * 1024;
  const totalPlaintextBytes = files.reduce((sum, f) => sum + f.size, 0);

  const addFiles = (incoming: FileList | File[]) => {
    const arr = Array.from(incoming);
    setFiles((prev) => {
      const merged = [...prev, ...arr].slice(0, MAX_FILES_PER_SHARE);
      const total = merged.reduce((sum, f) => sum + f.size, 0);
      if (total > maxShareBytes) {
        setSubmitError(`Total size exceeds the ${formatBytes(maxShareBytes)} transfer limit.`);
        return prev;
      }
      setSubmitError(null);
      return merged;
    });
  };

  const addCustomField = () => {
    if (customFields.length >= 15) return;
    setCustomFields((prev) => [...prev, { id: nextMetaId.current++, key: '', value: '' }]);
  };

  const updateCustomField = (id: number, field: 'key' | 'value', val: string) => {
    setCustomFields((prev) => prev.map((row) => (row.id === id ? { ...row, [field]: val } : row)));
  };

  const removeCustomField = (id: number) => {
    setCustomFields((prev) => prev.filter((row) => row.id !== id));
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!info) return;
    setSubmitError(null);

    if (!submitterName.trim()) {
      setSubmitError('Please enter your name.');
      return;
    }
    if (!fileDescription.trim()) {
      setSubmitError('Please enter a brief description of the file(s).');
      return;
    }
    if (files.length === 0) {
      setSubmitError('Please select at least one file to upload.');
      return;
    }
    if (info.turnstileSiteKey && !turnstileToken) {
      setSubmitError('Please complete the human verification check first.');
      return;
    }

    const cleanedCustom = customFields
      .map((c) => ({ key: c.key.trim(), value: c.value.trim() }))
      .filter((c) => c.key.length > 0 && c.value.length > 0);

    const hasMetadata =
      company.trim() || projectRef.trim() || notes.trim() || cleanedCustom.length > 0;

    const controller = new AbortController();
    abortRef.current = controller;
    setUploading(true);

    const tokenToUse = turnstileToken ?? undefined;
    if (info.turnstileSiteKey) {
      setTurnstileToken(null);
      setTurnstileResetKey((k) => k + 1);
    }

    try {
      const result = await uploadFilesToRequest({
        requestId: info.id,
        encryptionMode: info.encryptionMode,
        publicKeyJwk: info.publicKeyJwk,
        files,
        submitterName: submitterName.trim(),
        fileDescription: fileDescription.trim(),
        metadata: hasMetadata
          ? {
              company: company.trim() || undefined,
              projectRef: projectRef.trim() || undefined,
              notes: notes.trim() || undefined,
              custom: cleanedCustom.length > 0 ? cleanedCustom : undefined,
            }
          : undefined,
        turnstileToken: tokenToUse,
        onProgress: setProgress,
        signal: controller.signal,
      });
      setCompleted(result);
    } catch (err) {
      if (err instanceof Error && err.message === 'Upload cancelled') {
        setSubmitError('Upload cancelled. You can retry with this one-time link.');
      } else {
        setSubmitError(err instanceof Error ? err.message : 'Upload failed. Please try again.');
      }
    } finally {
      abortRef.current = null;
      setUploading(false);
      setProgress(null);
    }
  };

  if (loading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center bg-[var(--color-stone-bg)]">
        <Loader2 className="h-7 w-7 animate-spin text-[var(--color-brand-dark)]" />
      </div>
    );
  }

  if (loadError || !info) {
    return (
      <div className="bg-[var(--color-stone-bg)] py-16">
        <div className="mx-auto max-w-md px-4 text-center">
          <div className="rounded-2xl border border-[var(--color-stone-border)] bg-white p-8 shadow-sm">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-neutral-100 text-[var(--color-ink-muted)]">
              <AlertCircle className="h-6 w-6" />
            </div>
            <h1 className="mt-4 font-display text-xl font-bold text-[var(--color-ink)]">
              Upload Link Unavailable
            </h1>
            <p className="mt-2 text-sm text-[var(--color-ink-muted)]">
              {loadError || 'This one-time file request link is no longer valid.'}
            </p>
            <p className="mt-4 text-xs text-[var(--color-ink-muted)]">
              Need to send another file? Contact your 3F Construction representative for a new
              one-time request link.
            </p>
          </div>
        </div>
      </div>
    );
  }

  if (completed) {
    return (
      <div className="bg-[var(--color-stone-bg)] py-16">
        <div className="mx-auto max-w-lg px-4 text-center">
          <div className="rounded-2xl border border-[var(--color-stone-border)] bg-white p-8 shadow-sm">
            <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-full bg-emerald-100 text-emerald-700">
              <CheckCircle2 className="h-7 w-7" />
            </div>
            <h1 className="mt-4 font-display text-2xl font-bold text-[var(--color-ink)]">
              Files Received Securely
            </h1>
            <p className="mt-2 text-sm text-[var(--color-ink-muted)]">
              Thank you, <strong>{submitterName}</strong>. Your{' '}
              <strong>
                {completed.fileCount} file{completed.fileCount === 1 ? '' : 's'}
              </strong>{' '}
              ({formatBytes(completed.totalBytes)}) have been delivered to{' '}
              <strong>{info.requesterName}</strong>.
            </p>
            <div className="mt-5 rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900">
              This unique one-time upload link is now permanently closed and cannot be reused. You
              may safely close this window.
            </div>
          </div>
        </div>
      </div>
    );
  }

  const progressPct =
    progress && progress.totalBytes > 0
      ? Math.min(100, Math.round((progress.uploadedBytes / progress.totalBytes) * 100))
      : 0;

  return (
    <div className="bg-[var(--color-stone-bg)] py-8 sm:py-10">
      <div className="mx-auto max-w-5xl px-4 sm:px-6 lg:px-8">
        {/* Request Banner */}
        <div className="mb-6 rounded-2xl border border-[var(--color-stone-border)] bg-white p-5 shadow-sm sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-[var(--color-brand-tint)] px-3 py-1 text-[11px] font-semibold text-[var(--color-brand-deep)]">
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>One-Time Secure File Request</span>
            </span>
            <span className="inline-flex items-center gap-1 text-xs text-[var(--color-ink-muted)]">
              <Clock className="h-3.5 w-3.5" />
              <span>Expires {formatDateTime(info.linkExpiresAt)}</span>
            </span>
          </div>

          <h1 className="mt-3 font-display text-2xl font-bold tracking-tight text-[var(--color-ink)]">
            {info.title}
          </h1>
          <p className="mt-1 text-sm text-[var(--color-ink-muted)]">
            Requested by <strong className="text-[var(--color-ink)]">{info.requesterName}</strong>
          </p>
          {info.instructions && (
            <div className="mt-3 whitespace-pre-wrap rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-3.5 text-xs leading-relaxed text-[var(--color-ink)]">
              {info.instructions}
            </div>
          )}
          <div className="mt-3 flex items-center gap-1.5 text-[11px] font-medium text-emerald-700">
            <Lock className="h-3.5 w-3.5" />
            <span>
              {info.encryptionMode === 'e2ee_passphrase'
                ? 'End-to-End Encrypted in your browser (Zero-Knowledge ECDH + AES-256-GCM)'
                : 'Encrypted in transit (TLS 1.3) and encrypted at rest with per-request R2 SSE-C'}
            </span>
          </div>
        </div>

        <form onSubmit={(e) => void handleUpload(e)} className="grid gap-6 lg:grid-cols-5">
          {/* Left column: Files Dropzone */}
          <div className="space-y-5 lg:col-span-3">
            <div
              role="button"
              tabIndex={uploading ? -1 : 0}
              aria-label="Select or drop files to upload"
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
                Single or multiple files up to {formatBytes(maxShareBytes)}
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
                            aria-label={`Remove ${f.name}`}
                            onClick={() => setFiles((prev) => prev.filter((_, i) => i !== idx))}
                            className="text-[var(--color-ink-muted)] hover:text-red-700"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* Additional Optional Metadata & Custom Fields */}
            <div className="space-y-4 rounded-2xl border border-[var(--color-stone-border)] bg-white p-5">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-xs font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                  Additional Metadata (Optional)
                </h2>
                <button
                  type="button"
                  disabled={uploading || customFields.length >= 15}
                  onClick={addCustomField}
                  className="inline-flex items-center gap-1 rounded-lg border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-2.5 py-1 text-[11px] font-semibold text-[var(--color-ink)] hover:border-[var(--color-brand-dark)] disabled:opacity-50"
                >
                  <Plus className="h-3 w-3" />
                  <span>Add Custom Field</span>
                </button>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="meta-company"
                    className="block text-xs font-semibold text-[var(--color-ink)]"
                  >
                    Company / Organization
                  </label>
                  <input
                    id="meta-company"
                    type="text"
                    maxLength={120}
                    disabled={uploading}
                    value={company}
                    onChange={(e) => setCompany(e.target.value)}
                    placeholder="e.g., Acme Structural Engineering"
                    className="mt-1.5 w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="meta-project"
                    className="block text-xs font-semibold text-[var(--color-ink)]"
                  >
                    Project / Reference #
                  </label>
                  <input
                    id="meta-project"
                    type="text"
                    maxLength={120}
                    disabled={uploading}
                    value={projectRef}
                    onChange={(e) => setProjectRef(e.target.value)}
                    placeholder="e.g., PO-2026-441 or Rev 3"
                    className="mt-1.5 w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="meta-notes"
                  className="block text-xs font-semibold text-[var(--color-ink)]"
                >
                  Notes
                </label>
                <textarea
                  id="meta-notes"
                  rows={2}
                  maxLength={2000}
                  disabled={uploading}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Any additional notes or context for the requester..."
                  className="mt-1.5 w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                />
              </div>

              {customFields.length > 0 && (
                <div className="space-y-2 border-t border-[var(--color-stone-border)] pt-3">
                  <div className="text-[11px] font-semibold text-[var(--color-ink-muted)]">
                    Custom Metadata Fields
                  </div>
                  {customFields.map((row) => (
                    <div key={row.id} className="flex items-center gap-2">
                      <input
                        type="text"
                        aria-label="Metadata field name"
                        maxLength={60}
                        disabled={uploading}
                        value={row.key}
                        onChange={(e) => updateCustomField(row.id, 'key', e.target.value)}
                        placeholder="Field name (e.g., Policy #)"
                        className="w-2/5 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                      />
                      <input
                        type="text"
                        aria-label="Metadata field value"
                        maxLength={300}
                        disabled={uploading}
                        value={row.value}
                        onChange={(e) => updateCustomField(row.id, 'value', e.target.value)}
                        placeholder="Value"
                        className="w-3/5 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                      />
                      <button
                        type="button"
                        aria-label="Remove custom metadata field"
                        disabled={uploading}
                        onClick={() => removeCustomField(row.id)}
                        className="rounded-lg p-1.5 text-[var(--color-ink-muted)] hover:text-red-700"
                      >
                        <X className="h-4 w-4" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Right column: Required Submitter Info + Turnstile + Submit */}
          <div className="space-y-5 lg:col-span-2">
            <div className="space-y-4 rounded-2xl border border-[var(--color-stone-border)] bg-white p-5">
              <h2 className="font-display text-xs font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                Your Details
              </h2>

              <div>
                <label
                  htmlFor="submitter-name"
                  className="block text-xs font-semibold text-[var(--color-ink)]"
                >
                  Your Name <span className="text-[var(--color-brand-dark)]">*</span>
                </label>
                <input
                  id="submitter-name"
                  type="text"
                  required
                  maxLength={120}
                  disabled={uploading}
                  value={submitterName}
                  onChange={(e) => setSubmitterName(e.target.value)}
                  placeholder="Full name"
                  className="mt-1.5 w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2.5 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="file-description"
                  className="block text-xs font-semibold text-[var(--color-ink)]"
                >
                  File Description <span className="text-[var(--color-brand-dark)]">*</span>
                </label>
                <textarea
                  id="file-description"
                  rows={3}
                  required
                  maxLength={1000}
                  disabled={uploading}
                  value={fileDescription}
                  onChange={(e) => setFileDescription(e.target.value)}
                  placeholder="Describe the file(s) you are uploading..."
                  className="mt-1.5 w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2.5 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                />
              </div>

              {info.turnstileSiteKey && (
                <div className="pt-1">
                  <TurnstileWidget
                    siteKey={info.turnstileSiteKey}
                    resetKey={turnstileResetKey}
                    onToken={setTurnstileToken}
                  />
                </div>
              )}
            </div>

            {submitError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-xl border border-red-200 bg-red-50 p-3 text-xs text-red-900"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" />
                <span>{submitError}</span>
              </div>
            )}

            {uploading && progress ? (
              <div className="rounded-2xl border border-[var(--color-stone-border)] bg-white p-5">
                <div className="flex items-center justify-between text-xs font-semibold text-[var(--color-ink)]">
                  <span>
                    {progress.phase === 'preparing'
                      ? 'Preparing upload...'
                      : progress.phase === 'finalizing'
                        ? 'Finalizing transfer...'
                        : info.encryptionMode === 'e2ee_passphrase'
                          ? 'Encrypting & uploading...'
                          : 'Uploading securely...'}
                  </span>
                  <span>{progressPct}%</span>
                </div>
                <div className="mt-2 h-2 overflow-hidden rounded-full bg-[var(--color-stone-bg)]">
                  <div
                    className="h-full rounded-full bg-[var(--color-brand)] transition-all duration-200"
                    style={{ width: `${progressPct}%` }}
                  />
                </div>
                <div className="mt-2 flex items-center justify-between text-[11px] text-[var(--color-ink-muted)]">
                  <span className="truncate pr-2">{progress.activeFileName}</span>
                  <span className="shrink-0">
                    {progress.speedBytesPerSec > 0
                      ? `${formatBytes(progress.speedBytesPerSec)}/s`
                      : ''}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => abortRef.current?.abort()}
                  className="mt-3 w-full rounded-xl border border-[var(--color-stone-border)] py-2 text-xs font-semibold text-[var(--color-ink-muted)] hover:border-red-300 hover:text-red-700"
                >
                  Cancel Upload
                </button>
              </div>
            ) : (
              <button
                type="submit"
                disabled={
                  uploading ||
                  files.length === 0 ||
                  Boolean(info.turnstileSiteKey && !turnstileToken)
                }
                className="flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-[var(--color-brand-dark)] px-5 py-3 text-sm font-semibold text-white shadow-sm transition hover:bg-[var(--color-brand-deep)] disabled:cursor-not-allowed disabled:opacity-60"
              >
                <UploadCloud className="h-4 w-4" />
                <span>
                  {info.encryptionMode === 'e2ee_passphrase'
                    ? 'Encrypt & Submit Files'
                    : 'Submit Files Securely'}
                </span>
              </button>
            )}
          </div>
        </form>
      </div>
    </div>
  );
}
