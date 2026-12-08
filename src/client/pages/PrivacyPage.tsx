import { ArrowLeft, Shield } from 'lucide-react';

interface PrivacyPageProps {
  appName: string;
  onBack: () => void;
}

export function PrivacyPage({ appName, onBack }: PrivacyPageProps) {
  return (
    <div className="mx-auto max-w-3xl px-4 py-12 sm:px-6">
      <button
        type="button"
        onClick={onBack}
        className="mb-6 inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-white"
      >
        <ArrowLeft className="h-3.5 w-3.5" />
        <span>Back</span>
      </button>

      <div className="rounded-3xl border border-slate-800 bg-slate-900/70 p-8">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/15 ring-1 ring-amber-500/30">
            <Shield className="h-5 w-5 text-amber-400" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-white">Security &amp; Privacy</h1>
            <p className="text-xs text-slate-400">{appName} — Zero-Knowledge File Transfer</p>
          </div>
        </div>

        <div className="mt-6 space-y-5 text-sm leading-relaxed text-slate-300">
          <section>
            <h2 className="font-semibold text-white">1. End-to-End Encryption (Zero-Knowledge)</h2>
            <p className="mt-1 text-slate-400">
              All files, filenames, MIME types, and optional recipient notes are encrypted locally in
              the sender&apos;s browser using Web Crypto AES-256-GCM (STREAM AEAD) prior to upload.
              The root decryption key is placed only in the URL fragment (<code>#</code>), which
              browsers do not send in HTTP requests. Our servers never receive or store decryption
              keys.
            </p>
          </section>

          <section>
            <h2 className="font-semibold text-white">2. Encryption at Rest</h2>
            <p className="mt-1 text-slate-400">
              Encrypted blobs are stored in Cloudflare R2 with per-share Server-Side Encryption with
              Customer-Provided Keys (SSE-C) derived via HKDF-SHA256 on top of R2&apos;s native
              AES-256 storage encryption.
            </p>
          </section>

          <section>
            <h2 className="font-semibold text-white">3. Automatic Data Deletion</h2>
            <p className="mt-1 text-slate-400">
              One-click shares are deleted from R2 immediately upon download completion. Time-limited
              shares are automatically purged by scheduled Cloudflare Workers Cron Jobs and bucket
              lifecycle policies. We collect no third-party analytics, tracking cookies, or
              advertising telemetry.
            </p>
          </section>

          <section>
            <h2 className="font-semibold text-white">4. Operational Metadata &amp; Audit Logs</h2>
            <p className="mt-1 text-slate-400">
              To enforce organizational access controls and prevent abuse, we store sender WorkOS
              identity, share expiration settings, download counters, HMAC-hashed recipient email
              allowlists, and truncated HMAC-hashed IP addresses for 90 days.
            </p>
          </section>
        </div>
      </div>
    </div>
  );
}
