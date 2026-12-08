import { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { Check, Copy, KeyRound, MailCheck, ShieldCheck, X } from 'lucide-react';
import type { UploadShareResult } from '../lib/uploader';
import { formatDateTime } from '../lib/format';

interface ShareReadyModalProps {
  result: UploadShareResult;
  onClose: () => void;
  onGoDashboard: () => void;
}

export function ShareReadyModal({ result, onClose, onGoDashboard }: ShareReadyModalProps) {
  const [copiedLink, setCopiedLink] = useState(false);
  const [copiedBoth, setCopiedBoth] = useState(false);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);

  useEffect(() => {
    void QRCode.toDataURL(result.shareUrl, {
      width: 176,
      margin: 2,
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then(setQrDataUrl)
      .catch(() => setQrDataUrl(null));
  }, [result.shareUrl]);

  const copyLink = async () => {
    await navigator.clipboard.writeText(result.shareUrl);
    setCopiedLink(true);
    setTimeout(() => setCopiedLink(false), 2500);
  };

  const copyLinkAndPassword = async () => {
    const text = result.password
      ? `Encrypted transfer link:\n${result.shareUrl}\n\nPassword (share securely):\n${result.password}`
      : result.shareUrl;
    await navigator.clipboard.writeText(text);
    setCopiedBoth(true);
    setTimeout(() => setCopiedBoth(false), 2500);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
      <div className="w-full max-w-xl rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 ring-1 ring-emerald-500/40">
              <ShieldCheck className="h-5 w-5 text-emerald-400" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-white">Encrypted Link Ready</h2>
              <p className="text-xs text-slate-400">
                Expires {formatDateTime(result.expiresAt)}
                {result.bundledAsZip ? ' • Bundled as encrypted .zip' : ''}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs leading-relaxed text-amber-200">
          <strong>Save this link now.</strong> For true zero-knowledge security, the decryption key
          lives only in the <code>#</code> fragment of this URL and is never stored on our servers.
        </div>

        {result.notifiedCount > 0 && (
          <div className="mt-3 flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
            <MailCheck className="h-4 w-4 shrink-0 text-emerald-400" />
            <span>
              Sent notification email to {result.notifiedCount} recipient
              {result.notifiedCount === 1 ? '' : 's'} via Cloudflare Email Service.
            </span>
          </div>
        )}

        <div className="mt-4">
          <label className="text-xs font-medium text-slate-300">Share Link</label>
          <div className="mt-1.5 flex gap-2">
            <input
              type="text"
              readOnly
              value={result.shareUrl}
              onFocus={(e) => e.currentTarget.select()}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 font-mono text-xs text-slate-100 focus:border-amber-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={copyLink}
              className="flex shrink-0 items-center gap-1.5 rounded-xl bg-amber-500 px-4 py-2.5 text-xs font-semibold text-slate-950 transition hover:bg-amber-400"
            >
              {copiedLink ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
              <span>{copiedLink ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        </div>

        {result.password && (
          <div className="mt-3 rounded-xl border border-slate-800 bg-slate-950/70 p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs text-slate-300">
                <KeyRound className="h-3.5 w-3.5 text-amber-400" />
                <span>Password:</span>
                <code className="rounded bg-slate-900 px-2 py-0.5 font-mono text-amber-300">
                  {result.password}
                </code>
              </div>
              <button
                type="button"
                onClick={copyLinkAndPassword}
                className="text-xs font-medium text-amber-400 hover:text-amber-300"
              >
                {copiedBoth ? 'Copied both!' : 'Copy link + password'}
              </button>
            </div>
            <p className="mt-1.5 text-[11px] text-slate-400">
              Best practice: send the link and password through separate channels (e.g., email + SMS/Teams).
            </p>
          </div>
        )}

        {qrDataUrl && (
          <div className="mt-4 flex items-center gap-4 rounded-xl border border-slate-800 bg-slate-950/60 p-3">
            <img
              src={qrDataUrl}
              alt="Share link QR code"
              className="h-24 w-24 rounded-lg bg-white p-1"
            />
            <div className="text-xs text-slate-400">
              <div className="font-medium text-slate-200">Quick Mobile Transfer</div>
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
            className="rounded-xl border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            View My Shares
          </button>
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl bg-slate-100 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-white"
          >
            Send Another File
          </button>
        </div>
      </div>
    </div>
  );
}
