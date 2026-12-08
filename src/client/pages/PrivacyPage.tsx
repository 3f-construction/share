import { ArrowLeft, Shield } from 'lucide-react';

interface PrivacyPageProps {
  appName: string;
  onBack: () => void;
}

export function PrivacyPage({ appName, onBack }: PrivacyPageProps) {
  return (
    <div className="bg-[var(--color-stone-bg)] py-10 sm:py-14">
      <div className="mx-auto max-w-3xl px-4 sm:px-6">
        <button
          type="button"
          onClick={onBack}
          className="mb-6 inline-flex min-h-[40px] items-center gap-1.5 text-xs font-semibold text-[var(--color-ink-muted)] hover:text-[var(--color-ink)]"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>Back to {appName}</span>
        </button>

        <article className="overflow-hidden rounded-2xl border border-[var(--color-stone-border)] bg-white shadow-sm">
          <div className="h-1 bg-[var(--color-brand)]" aria-hidden="true" />
          <div className="p-6 sm:p-8">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[var(--color-brand-tint)]">
                <Shield className="h-5 w-5 text-[var(--color-brand-dark)]" />
              </div>
              <div>
                <h1 className="font-display text-2xl font-bold text-[var(--color-ink)]">
                  Security &amp; Privacy
                </h1>
                <p className="text-xs text-[var(--color-ink-muted)]">
                  {appName} — Operated by 3F Construction &amp; Monroe Residential
                </p>
              </div>
            </div>

            <div className="mt-6 space-y-5 text-sm leading-relaxed text-[var(--color-ink-muted)]">
              <section>
                <h2 className="font-display text-base font-bold text-[var(--color-ink)]">
                  1. End-to-End Encryption (Zero-Knowledge Default)
                </h2>
                <p className="mt-1">
                  All files, filenames, MIME types, and optional recipient notes are encrypted
                  locally in the sender&apos;s browser using Web Crypto AES-256-GCM (STREAM AEAD)
                  prior to upload. The root decryption key is placed in the URL fragment (
                  <code>#</code>), which browsers never transmit in HTTP requests. In default
                  copy-link mode, our servers never receive or store decryption keys. If a sender
                  explicitly opts into the optional &ldquo;Email share link via Cloudflare Email
                  Service&rdquo; convenience toggle, the link briefly passes through the Worker in
                  memory solely to dispatch the email and is never written to any database, storage
                  bucket, or log.
                </p>
              </section>

              <section>
                <h2 className="font-display text-base font-bold text-[var(--color-ink)]">
                  2. Triple-Layer Encryption at Rest
                </h2>
                <p className="mt-1">
                  Encrypted blobs are stored in Cloudflare R2 with per-share Server-Side Encryption
                  with Customer-Provided Keys (SSE-C) derived via HKDF-SHA256 on top of R2&apos;s
                  native AES-256 disk encryption and client-side E2EE ciphertext.
                </p>
              </section>

              <section>
                <h2 className="font-display text-base font-bold text-[var(--color-ink)]">
                  3. Automatic Data Deletion
                </h2>
                <p className="mt-1">
                  One-click shares are deleted from Cloudflare R2 immediately upon download
                  completion. Time-limited shares are automatically purged by scheduled Cloudflare
                  Workers Cron Triggers and bucket lifecycle rules. We use no third-party analytics,
                  tracking cookies, or advertising telemetry.
                </p>
              </section>

              <section>
                <h2 className="font-display text-base font-bold text-[var(--color-ink)]">
                  4. Operational Metadata &amp; Audit Trail
                </h2>
                <p className="mt-1">
                  To enforce organizational access controls and prevent abuse, we store sender
                  WorkOS identity, share expiration settings, download counters, HMAC-hashed
                  recipient email allowlists, and truncated HMAC-hashed IP addresses for 90 days.
                </p>
              </section>
            </div>
          </div>
        </article>
      </div>
    </div>
  );
}
