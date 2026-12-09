import { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  AlertCircle,
  Check,
  ChevronDown,
  Clock,
  Copy,
  Eye,
  EyeOff,
  FileInput,
  Flame,
  KeyRound,
  Loader2,
  Mail,
  QrCode,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import type { OwnerFileRequestSummary } from '../../shared/types';
import { generateStrongPassphrase } from '../crypto/engine';
import { createPassphraseWrappedKeypair } from '../crypto/request-e2ee';
import { createFileRequest, sendFileRequestInvite } from '../lib/api';
import { formatDateTime } from '../lib/format';

interface RequestFilesPageProps {
  maxExpiryDays: number;
  onGoDashboard: () => void;
}

const LINK_EXPIRY_PRESETS = [
  { label: '24 hours', seconds: 86400 },
  { label: '3 days', seconds: 3 * 86400 },
  { label: '7 days', seconds: 7 * 86400 },
  { label: '14 days', seconds: 14 * 86400 },
  { label: '30 days', seconds: 30 * 86400 },
];

const RETENTION_PRESETS = [
  { label: '7 days', days: 7 },
  { label: '14 days', days: 14 },
  { label: '30 days', days: 30 },
];

interface CreatedRequestState {
  request: OwnerFileRequestSummary;
  inviteSent: boolean;
  inviteFailed: boolean;
  passphrase?: string;
}

export function RequestFilesPage({ maxExpiryDays, onGoDashboard }: RequestFilesPageProps) {
  const availableLinkPresets = LINK_EXPIRY_PRESETS.filter(
    (p) => p.seconds <= maxExpiryDays * 86400,
  );
  const defaultLinkExpiry =
    availableLinkPresets.find((p) => p.seconds === 7 * 86400)?.seconds ??
    availableLinkPresets[availableLinkPresets.length - 1]?.seconds ??
    86400;

  const [title, setTitle] = useState('');
  const [instructions, setInstructions] = useState('');
  const [recipientEmail, setRecipientEmail] = useState('');
  const [sendInviteEmail, setSendInviteEmail] = useState(false);
  const [linkExpiresInSeconds, setLinkExpiresInSeconds] = useState(defaultLinkExpiry);
  const [retentionDays, setRetentionDays] = useState(14);
  const [burnAfterDownload, setBurnAfterDownload] = useState(false);
  const [notifyOnUpload, setNotifyOnUpload] = useState(true);
  const [zeroKnowledge, setZeroKnowledge] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<CreatedRequestState | null>(null);

  // Ready panel state
  const [copiedLink, setCopiedLink] = useState(false);
  const [copiedPass, setCopiedPass] = useState(false);
  const [showQr, setShowQr] = useState(false);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [followUpEmail, setFollowUpEmail] = useState('');
  const [sendingFollowUp, setSendingFollowUp] = useState(false);
  const [followUpStatus, setFollowUpStatus] = useState<{ ok: boolean; msg: string } | null>(null);

  useEffect(() => {
    if (!showQr || !created) return;
    let active = true;
    void QRCode.toDataURL(created.request.requestUrl, { width: 200, margin: 2 })
      .then((url) => {
        if (active) setQrDataUrl(url);
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [showQr, created]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!title.trim()) {
      setError('Please enter a title describing the files you are requesting.');
      return;
    }
    if (sendInviteEmail && !recipientEmail.trim()) {
      setError('Enter the 3rd-party recipient email to send the link from the UI.');
      return;
    }
    if (zeroKnowledge && passphrase.trim().length < 8) {
      setError('Please enter a passphrase of at least 8 characters (or generate a strong one).');
      return;
    }

    setSubmitting(true);
    try {
      let e2eeParams:
        | {
            publicKeyJwk: string;
            wrappedPrivateKeyB64: string;
            privateKeyIvB64: string;
            passphraseSaltB64: string;
          }
        | undefined;

      if (zeroKnowledge) {
        e2eeParams = await createPassphraseWrappedKeypair(passphrase);
      }

      const res = await createFileRequest({
        title: title.trim(),
        instructions: instructions.trim() || undefined,
        recipientEmail: recipientEmail.trim() || undefined,
        sendInviteEmail: Boolean(sendInviteEmail && recipientEmail.trim()),
        linkExpiresInSeconds,
        retentionDays,
        burnAfterDownload,
        notifyOnUpload,
        encryptionMode: zeroKnowledge ? 'e2ee_passphrase' : 'r2_ssec',
        ...e2eeParams,
      });

      setCreated({
        request: res.request,
        inviteSent: res.inviteSent,
        inviteFailed: res.inviteFailed,
        passphrase: zeroKnowledge ? passphrase : undefined,
      });
      setFollowUpEmail(recipientEmail.trim());
      setTitle('');
      setInstructions('');
      setRecipientEmail('');
      setSendInviteEmail(false);
      setPassphrase('');
      setShowQr(false);
      setQrDataUrl(null);
      setFollowUpStatus(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create file request');
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopy = async (text: string, which: 'link' | 'pass') => {
    try {
      await navigator.clipboard.writeText(text);
      if (which === 'link') {
        setCopiedLink(true);
        setTimeout(() => setCopiedLink(false), 2500);
      } else {
        setCopiedPass(true);
        setTimeout(() => setCopiedPass(false), 2500);
      }
    } catch {
      setError('Clipboard access was blocked. Please copy the text manually.');
    }
  };

  const handleSendFollowUp = async () => {
    if (!created || !followUpEmail.trim()) return;
    setSendingFollowUp(true);
    setFollowUpStatus(null);
    try {
      const res = await sendFileRequestInvite(created.request.id, followUpEmail.trim());
      setFollowUpStatus({
        ok: true,
        msg: `One-time upload link emailed to ${res.recipientEmail}.`,
      });
    } catch (err) {
      setFollowUpStatus({
        ok: false,
        msg: err instanceof Error ? err.message : 'Failed to send email',
      });
    } finally {
      setSendingFollowUp(false);
    }
  };

  return (
    <div className="bg-[var(--color-stone-bg)] py-8 sm:py-10">
      <div className="mx-auto max-w-5xl px-4 sm:px-6 lg:px-8">
        <div className="mb-6">
          <h1 className="font-display text-2xl font-bold tracking-tight text-[var(--color-ink)] sm:text-3xl">
            Request Files from a 3rd Party
          </h1>
          <p className="mt-1 text-sm text-[var(--color-ink-muted)]">
            Generate a unique, one-time upload link for an external partner, vendor, or client. No
            account required on their side.
          </p>
        </div>

        {created ? (
          <div className="mx-auto max-w-2xl rounded-2xl border border-[var(--color-stone-border)] bg-white p-6 shadow-sm sm:p-8">
            <div className="flex items-start gap-3">
              <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-emerald-100 text-emerald-700">
                <Check className="h-6 w-6" />
              </div>
              <div>
                <h2 className="font-display text-xl font-bold text-[var(--color-ink)]">
                  One-Time Request Link Ready
                </h2>
                <p className="mt-1 text-xs text-[var(--color-ink-muted)]">
                  <strong>{created.request.title}</strong> &bull; Link expires{' '}
                  {formatDateTime(created.request.linkExpiresAt)}
                </p>
              </div>
            </div>

            {created.inviteSent && (
              <div className="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900">
                Invitation email sent to{' '}
                <strong>{created.request.recipientEmail}</strong> with this one-time upload link.
              </div>
            )}
            {created.inviteFailed && (
              <div className="mt-4 rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
                The link was created, but the invitation email could not be delivered. Copy the link
                below and send it directly.
              </div>
            )}

            <div className="mt-5">
              <label className="text-xs font-semibold text-[var(--color-ink)]">
                Unique One-Time Upload Link
              </label>
              <div className="mt-1.5 flex gap-2">
                <input
                  type="text"
                  readOnly
                  value={created.request.requestUrl}
                  onFocus={(e) => e.currentTarget.select()}
                  className="w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2.5 font-mono text-xs text-[var(--color-ink)]"
                />
                <button
                  type="button"
                  onClick={() => void handleCopy(created.request.requestUrl, 'link')}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-[var(--color-brand-dark)] px-4 py-2.5 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)]"
                >
                  {copiedLink ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
                  <span>{copiedLink ? 'Copied' : 'Copy Link'}</span>
                </button>
              </div>
              <p className="mt-1.5 text-[11px] text-[var(--color-ink-muted)]">
                Once the 3rd party submits their files, this link automatically closes and cannot be
                reused.
              </p>
            </div>

            {created.passphrase && (
              <div className="mt-4 rounded-xl border border-amber-300 bg-amber-50 p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold text-amber-950">
                    Save Your Zero-Knowledge Decryption Passphrase
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopy(created.passphrase!, 'pass')}
                    className="inline-flex items-center gap-1 rounded-lg bg-amber-900 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-amber-800"
                  >
                    {copiedPass ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                    <span>{copiedPass ? 'Copied' : 'Copy Passphrase'}</span>
                  </button>
                </div>
                <p className="mt-1.5 break-all rounded-lg bg-white/80 px-3 py-2 font-mono text-xs font-semibold text-[var(--color-ink)]">
                  {created.passphrase}
                </p>
                <p className="mt-1.5 text-[11px] text-amber-900">
                  Cloudflare never stores this passphrase. You will need it to decrypt the files
                  once the 3rd party uploads them (do not share this passphrase with the 3rd party).
                </p>
              </div>
            )}

            {/* Send / Resend Link Directly From UI */}
            <div className="mt-5 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-4">
              <label
                htmlFor="followup-email"
                className="flex items-center gap-1.5 text-xs font-semibold text-[var(--color-ink)]"
              >
                <Mail className="h-3.5 w-3.5 text-[var(--color-brand-dark)]" />
                <span>Send link directly from 3F Secure Share</span>
              </label>
              <div className="mt-2 flex gap-2">
                <input
                  id="followup-email"
                  type="email"
                  value={followUpEmail}
                  onChange={(e) => setFollowUpEmail(e.target.value)}
                  placeholder="vendor@company.com"
                  className="w-full rounded-xl border border-[var(--color-stone-border)] bg-white px-3 py-2 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:outline-none"
                />
                <button
                  type="button"
                  disabled={sendingFollowUp || !followUpEmail.trim()}
                  onClick={() => void handleSendFollowUp()}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-[var(--color-ink)] px-4 py-2 text-xs font-semibold text-white hover:bg-[var(--color-ink-soft)] disabled:opacity-50"
                >
                  {sendingFollowUp ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Mail className="h-3.5 w-3.5" />
                  )}
                  <span>{created.inviteSent ? 'Send Again' : 'Email Link'}</span>
                </button>
              </div>
              {followUpStatus && (
                <p
                  className={`mt-2 text-[11px] font-medium ${
                    followUpStatus.ok ? 'text-emerald-700' : 'text-red-700'
                  }`}
                >
                  {followUpStatus.msg}
                </p>
              )}
            </div>

            <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--color-stone-border)] pt-5">
              <button
                type="button"
                onClick={() => setShowQr((v) => !v)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--color-stone-border)] px-3.5 py-2 text-xs font-semibold text-[var(--color-ink)] hover:bg-[var(--color-stone-bg)]"
              >
                <QrCode className="h-4 w-4" />
                <span>{showQr ? 'Hide QR' : 'Show QR'}</span>
              </button>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setCreated(null)}
                  className="rounded-xl border border-[var(--color-stone-border)] px-4 py-2 text-xs font-semibold text-[var(--color-ink)] hover:bg-[var(--color-stone-bg)]"
                >
                  Create Another Request
                </button>
                <button
                  type="button"
                  onClick={onGoDashboard}
                  className="rounded-xl bg-[var(--color-ink)] px-4 py-2 text-xs font-semibold text-white hover:bg-[var(--color-ink-soft)]"
                >
                  View in My Shares
                </button>
              </div>
            </div>

            {showQr && qrDataUrl && (
              <div className="mt-4 flex justify-center rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-4">
                <img
                  src={qrDataUrl}
                  alt="QR code for one-time file request link"
                  width={200}
                  height={200}
                  className="rounded-lg bg-white p-2 shadow-sm"
                />
              </div>
            )}
          </div>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="grid gap-6 lg:grid-cols-5">
            {/* Left column: Request Details & 3rd-Party Email */}
            <div className="space-y-5 lg:col-span-3">
              <div className="space-y-4 rounded-2xl border border-[var(--color-stone-border)] bg-white p-5">
                <h2 className="font-display text-xs font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                  Request Details
                </h2>

                <div>
                  <label
                    htmlFor="req-title"
                    className="block text-xs font-semibold text-[var(--color-ink)]"
                  >
                    What files are you requesting? <span className="text-[var(--color-brand-dark)]">*</span>
                  </label>
                  <input
                    id="req-title"
                    type="text"
                    required
                    maxLength={140}
                    disabled={submitting}
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="e.g., W-9 & Certificate of Insurance — 120 W. Illinois"
                    className="mt-1.5 w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2.5 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="req-instructions"
                    className="block text-xs font-semibold text-[var(--color-ink)]"
                  >
                    Instructions for 3rd party (optional)
                  </label>
                  <textarea
                    id="req-instructions"
                    rows={4}
                    maxLength={2000}
                    disabled={submitting}
                    value={instructions}
                    onChange={(e) => setInstructions(e.target.value)}
                    placeholder="Optional notes, required file formats, or project reference instructions shown on the upload page..."
                    className="mt-1.5 w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2.5 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                  />
                </div>
              </div>

              <div className="space-y-3 rounded-2xl border border-[var(--color-stone-border)] bg-white p-5">
                <h2 className="font-display text-xs font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                  Delivery to 3rd Party (Optional)
                </h2>
                <p className="text-xs text-[var(--color-ink-muted)]">
                  Leave blank to copy the unique one-time URL yourself, or enter an email to send
                  the link directly from 3F Secure Share.
                </p>

                <div>
                  <label
                    htmlFor="req-recipient-email"
                    className="block text-xs font-semibold text-[var(--color-ink)]"
                  >
                    3rd-party email address
                  </label>
                  <input
                    id="req-recipient-email"
                    type="email"
                    disabled={submitting}
                    value={recipientEmail}
                    onChange={(e) => {
                      setRecipientEmail(e.target.value);
                      if (e.target.value.trim() && !sendInviteEmail) {
                        setSendInviteEmail(true);
                      }
                    }}
                    placeholder="subcontractor@partner.com"
                    className="mt-1.5 w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] px-3 py-2.5 text-xs text-[var(--color-ink)] placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                  />
                </div>

                {recipientEmail.trim().length > 0 && (
                  <label className="flex items-start gap-2 rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-3 text-xs text-[var(--color-ink)]">
                    <input
                      type="checkbox"
                      checked={sendInviteEmail}
                      disabled={submitting}
                      onChange={(e) => setSendInviteEmail(e.target.checked)}
                      className="mt-0.5 rounded accent-[var(--color-brand-dark)]"
                    />
                    <span>
                      <span className="font-semibold">Email the one-time upload link now</span>
                      <span className="mt-0.5 block text-[11px] text-[var(--color-ink-muted)]">
                        Sends an invitation email from noreply@share.3fconstruction.net with your
                        title, instructions, and one-time upload link.
                      </span>
                    </span>
                  </label>
                )}
              </div>
            </div>

            {/* Right column: Security, Expiration & Retention */}
            <div className="space-y-5 lg:col-span-2">
              <div className="space-y-4 rounded-2xl border border-[var(--color-stone-border)] bg-white p-5">
                <h2 className="font-display text-xs font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                  Expiration &amp; Retention
                </h2>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="req-link-expiry"
                      className="flex items-center gap-1.5 text-xs font-semibold leading-4 text-[var(--color-ink)]"
                    >
                      <Clock className="h-3.5 w-3.5 shrink-0 text-[var(--color-ink-muted)]" />
                      <span>Link expires</span>
                    </label>
                    <div className="relative mt-1.5">
                      <select
                        id="req-link-expiry"
                        value={linkExpiresInSeconds}
                        disabled={submitting}
                        onChange={(e) => setLinkExpiresInSeconds(Number(e.target.value))}
                        className="h-9 w-full cursor-pointer appearance-none rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] pl-3 pr-9 text-xs font-medium text-[var(--color-ink)] transition hover:border-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                      >
                        {availableLinkPresets.map((p) => (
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

                  <div>
                    <label
                      htmlFor="req-retention"
                      className="flex items-center gap-1.5 text-xs font-semibold leading-4 text-[var(--color-ink)]"
                    >
                      <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[var(--color-ink-muted)]" />
                      <span>Keep files</span>
                    </label>
                    <div className="relative mt-1.5">
                      <select
                        id="req-retention"
                        value={retentionDays}
                        disabled={submitting}
                        onChange={(e) => setRetentionDays(Number(e.target.value))}
                        className="h-9 w-full cursor-pointer appearance-none rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] pl-3 pr-9 text-xs font-medium text-[var(--color-ink)] transition hover:border-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                      >
                        {RETENTION_PRESETS.map((p) => (
                          <option key={p.days} value={p.days}>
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
                </div>

                <button
                  type="button"
                  disabled={submitting}
                  onClick={() => setBurnAfterDownload((v) => !v)}
                  aria-pressed={burnAfterDownload}
                  className={`flex w-full items-center justify-between rounded-xl border p-3 text-left transition ${
                    burnAfterDownload
                      ? 'border-[var(--color-brand)] bg-[var(--color-brand-tint)]'
                      : 'border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] hover:border-[var(--color-ink-muted)]'
                  }`}
                >
                  <div className="flex items-center gap-2.5">
                    <Flame
                      className={`h-4 w-4 ${burnAfterDownload ? 'text-[var(--color-brand-dark)]' : 'text-[var(--color-ink-muted)]'}`}
                    />
                    <div>
                      <div className="text-xs font-semibold text-[var(--color-ink)]">
                        Auto-delete after download
                      </div>
                      <div className="text-[11px] text-[var(--color-ink-muted)]">
                        Burn received files as soon as you download them
                      </div>
                    </div>
                  </div>
                  <div
                    className={`h-5 w-9 shrink-0 rounded-full p-0.5 transition ${
                      burnAfterDownload ? 'bg-[var(--color-brand-dark)]' : 'bg-neutral-300'
                    }`}
                  >
                    <div
                      className={`h-4 w-4 rounded-full bg-white shadow-sm transition ${
                        burnAfterDownload ? 'translate-x-4' : 'translate-x-0'
                      }`}
                    />
                  </div>
                </button>

                <label className="flex items-center gap-2 text-xs text-[var(--color-ink)]">
                  <input
                    type="checkbox"
                    checked={notifyOnUpload}
                    disabled={submitting}
                    onChange={(e) => setNotifyOnUpload(e.target.checked)}
                    className="rounded accent-[var(--color-brand-dark)]"
                  />
                  <span>Email me when files are uploaded</span>
                </label>
              </div>

              <div className="space-y-3 rounded-2xl border border-[var(--color-stone-border)] bg-white p-5">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="font-display text-xs font-bold uppercase tracking-wider text-[var(--color-ink-muted)]">
                    Encryption
                  </h2>
                  <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-800">
                    <ShieldCheck className="h-3 w-3" />
                    Always On
                  </span>
                </div>

                <div
                  role="radiogroup"
                  aria-label="Encryption mode"
                  className="grid grid-cols-2 gap-1.5 rounded-xl bg-[var(--color-stone-bg)] p-1"
                >
                  <button
                    type="button"
                    role="radio"
                    aria-checked={!zeroKnowledge}
                    disabled={submitting}
                    onClick={() => setZeroKnowledge(false)}
                    className={`flex flex-col items-center justify-center gap-1 rounded-lg px-3 py-2 text-xs font-semibold transition ${
                      !zeroKnowledge
                        ? 'bg-[var(--color-ink)] text-white shadow-sm'
                        : 'text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]'
                    }`}
                  >
                    <ShieldCheck className="h-4 w-4" />
                    <span>Standard</span>
                  </button>
                  <button
                    type="button"
                    role="radio"
                    aria-checked={zeroKnowledge}
                    disabled={submitting}
                    onClick={() => setZeroKnowledge(true)}
                    className={`flex flex-col items-center justify-center gap-1 rounded-lg px-3 py-2 text-xs font-semibold transition ${
                      zeroKnowledge
                        ? 'bg-[var(--color-ink)] text-white shadow-sm'
                        : 'text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]'
                    }`}
                  >
                    <KeyRound className="h-4 w-4" />
                    <span>Zero-Knowledge</span>
                  </button>
                </div>

                <p className="text-xs leading-relaxed text-[var(--color-ink-muted)]">
                  {zeroKnowledge
                    ? 'End-to-end encrypted in the uploader’s browser with your public key. Requires your passphrase to decrypt — even our servers cannot read the files.'
                    : 'Encrypted in transit and at rest with a unique per-request AES-256 key (R2 SSE-C). Ready for instant 1-click download from your dashboard.'}
                </p>

                {zeroKnowledge && (
                  <div className="pt-1">
                    <div className="flex items-center justify-between">
                      <label
                        htmlFor="req-passphrase"
                        className="text-xs font-semibold text-[var(--color-ink)]"
                      >
                        Your Decryption Passphrase
                      </label>
                      <button
                        type="button"
                        disabled={submitting}
                        onClick={() => {
                          setPassphrase(generateStrongPassphrase());
                          setShowPassphrase(true);
                        }}
                        className="inline-flex items-center gap-1 text-[11px] font-semibold text-[var(--color-brand-dark)] hover:text-[var(--color-brand-deep)]"
                      >
                        <RefreshCw className="h-3 w-3" />
                        <span>Generate strong</span>
                      </button>
                    </div>
                    <div className="relative mt-1.5">
                      <input
                        id="req-passphrase"
                        type={showPassphrase ? 'text' : 'password'}
                        value={passphrase}
                        disabled={submitting}
                        onChange={(e) => setPassphrase(e.target.value)}
                        placeholder="Only you need this to decrypt received files"
                        className="w-full rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] py-2.5 pl-3 pr-10 font-mono text-xs text-[var(--color-ink)] placeholder:font-sans placeholder:text-[var(--color-ink-muted)] focus:border-[var(--color-brand-dark)] focus:bg-white focus:outline-none"
                      />
                      <button
                        type="button"
                        aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                        onClick={() => setShowPassphrase((v) => !v)}
                        className="absolute right-2.5 top-2.5 text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]"
                      >
                        {showPassphrase ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </div>
                    <p className="mt-1.5 text-[11px] text-[var(--color-ink-muted)]">
                      The 3rd party never needs this passphrase — their browser encrypts to your
                      public key automatically.
                    </p>
                  </div>
                )}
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

              <button
                type="submit"
                disabled={submitting}
                className="flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-[var(--color-brand-dark)] px-5 py-3 text-sm font-semibold text-white shadow-sm transition hover:bg-[var(--color-brand-deep)] disabled:cursor-not-allowed disabled:opacity-60"
              >
                {submitting ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    <span>{zeroKnowledge ? 'Generating ECDH Keypair...' : 'Creating Request...'}</span>
                  </>
                ) : (
                  <>
                    <FileInput className="h-4 w-4" />
                    <span>
                      {sendInviteEmail && recipientEmail.trim()
                        ? 'Generate & Email One-Time Link'
                        : 'Generate One-Time Request Link'}
                    </span>
                  </>
                )}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
