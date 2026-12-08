import { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { AlertTriangle, Check, Copy, KeyRound, MailCheck, ShieldCheck, X } from 'lucide-react';
import type { UploadShareResult } from '../lib/uploader';
import { formatDateTime } from '../lib/format';

interface ShareReadyModalProps {
  result: UploadShareResult;
  onClose: () => void;
  onGoDashboard: () => void;
}

export function ShareReadyModal({ result, onClose, onGoDashboard }: ShareReadyModalProps) {
  const [copiedLink, setCopiedLink] = useState(false);
  const [hasCopiedLink, setHasCopiedLink] = useState(false);
  const [copiedPwd, setCopiedPwd] = useState(false);
  const [clipboardError, setClipboardError] = useState<string | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);

  // Only allow Escape to dismiss after the user has copied the link (sticky flag prevents accidental key loss)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && hasCopiedLink) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [hasCopiedLink, onClose]);

  useEffect(() => {
    void QRCode.toDataURL(result.shareUrl, {
      width: 176,
      margin: 2,
      color: { dark: '#0f1115', light: '#ffffff' },
    })
      .then(setQrDataUrl)
      .catch(() => setQrDataUrl(null));
  }, [result.shareUrl]);

  const copyText = async (text: string, onSuccess: () => void) => {
    setClipboardError(null);
    try {
      await navigator.clipboard.writeText(text);
      onSuccess();
    } catch {
      setClipboardError('Clipboard access was blocked — please select and copy the text manually.');
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="share-ready-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-[var(--color-ink)]/70 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-xl rounded-2xl border border-[var(--color-stone-border)] bg-white p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-50 ring-1 ring-emerald-200">
              <ShieldCheck className="h-5 w-5 text-emerald-700" />
            </div>
            <div>
              <h2 id="share-ready-title" className="font-display text-lg font-bold text-[var(--color-ink)]">
                Encrypted Link Ready
              </h2>
              <p className="text-xs text-[var(--color-ink-muted)]">
                Expires {formatDateTime(result.expiresAt)}
                {result.bundledAsZip ? ' • Bundled as encrypted .zip' : ''}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="rounded-lg p-1.5 text-[var(--color-ink-muted)] hover:bg-[var(--color-stone-bg)] hover:text-[var(--color-ink)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 rounded-xl border border-[var(--color-brand)]/30 bg-[var(--color-brand-tint)] p-3 text-xs leading-relaxed text-[var(--color-brand-deep)]">
          <strong>Save this link now.</strong> The decryption key exists only in the{' '}
          <code>#</code> fragment of this URL and is never stored in our database.
        </div>

        {result.notifiedCount > 0 && (
          <div className="mt-3 flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">
            <MailCheck className="h-4 w-4 shrink-0 text-emerald-700" />
            <span>
              Sent notification email to {result.notifiedCount} recipient
              {result.notifiedCount === 1 ? '' : 's'} via Cloudflare Email Service.
            </span>
          </div>
        )}

        {result.notifyFailedCount > 0 && (
          <div className="mt-3 flex items-center gap-2 rounded-xl border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
            <span>
              {result.notifyFailedCount} notification email
              {result.notifyFailedCount === 1 ? ' could not be delivered' : 's could not be delivered'}.
              Please copy and send the link below directly.
            </span>
          </div>
        )}

        <div className="mt-4">
          <label htmlFor="share-ready-url" className="text-xs font-semibold text-[var(--color-ink)]">
            Encrypted Share Link
          </label>
          <div className="mt-1.5 flex gap-2">
            <input
              id="share-ready-url"
              type="text"
              readOnly
              value={result.shareUrl}
              onFocus={(e) => e.currentTarget.select()}
              className="w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2.5 font-mono text-xs text-[var(--color-ink)] focus:border-[var(--color-brand-dark)] focus:outline-none"
            />
            <button
              type="button"
              onClick={() =>
                void copyText(result.shareUrl, () => {
                  setHasCopiedLink(true);
                  setCopiedLink(true);
                  setTimeout(() => setCopiedLink(false), 2500);
                })
              }
              className="flex shrink-0 items-center gap-1.5 rounded-xl bg-[var(--color-brand-dark)] px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-[var(--color-brand-deep)]"
            >
              {copiedLink ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
              <span>{copiedLink ? 'Copied' : 'Copy Link'}</span>
            </button>
          </div>
          {clipboardError && <p className="mt-1.5 text-xs text-red-700">{clipboardError}</p>}
        </div>

        {result.password && (
          <div className="mt-3 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs text-[var(--color-ink)]">
                <KeyRound className="h-3.5 w-3.5 text-[var(--color-brand-dark)]" />
                <span>Password:</span>
                <code className="rounded border border-[var(--color-stone-border)] bg-white px-2 py-0.5 font-mono text-[var(--color-brand-deep)]">
                  {result.password}
                </code>
              </div>
              <button
                type="button"
                onClick={() =>
                  void copyText(result.password!, () => {
                    setCopiedPwd(true);
                    setTimeout(() => setCopiedPwd(false), 2500);
                  })
                }
                className="text-xs font-semibold text-[var(--color-brand-dark)] hover:text-[var(--color-brand-deep)]"
              >
                {copiedPwd ? 'Password copied!' : 'Copy Password'}
              </button>
            </div>
            <p className="mt-1.5 text-[11px] text-[var(--color-ink-muted)]">
              Security best practice: send the link and password through separate channels (e.g., email + SMS/Teams).
            </p>
          </div>
        )}

        {qrDataUrl && (
          <div className="mt-4 flex items-center gap-4 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-3">
            <img
              src={qrDataUrl}
              alt="Share link QR code"
              width={96}
              height={96}
              className="h-24 w-24 rounded-lg border border-[var(--color-stone-border)] bg-white p-1"
            />
            <div className="text-xs text-[var(--color-ink-muted)]">
              <div className="font-semibold text-[var(--color-ink)]">Quick Mobile Handoff</div>
              <p className="mt-1">
                Scan this locally generated QR code on a phone or tablet to open the encrypted
                transfer directly.
              </p>
            </div>
          </div>
        )}

        <div className="mt-6 flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onGoDashboard}
            className="rounded-xl border border-[var(--color-stone-border)] px-4 py-2 text-xs font-semibold text-[var(--color-ink)] hover:bg-[var(--color-stone-bg)]"
          >
            View My Shares
          </button>
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl bg-[var(--color-ink)] px-4 py-2 text-xs font-semibold text-white hover:bg-[var(--color-ink-soft)]"
          >
            Send Another File
          </button>
        </div>
      </div>
    </div>
  );
}
