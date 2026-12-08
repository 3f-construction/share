import { ArrowRight, Flame, HardDrive, Lock, MailCheck, ShieldCheck } from 'lucide-react';

interface LoginPageProps {
  appName: string;
  allowedDomains: string[];
}

export function LoginPage({ appName, allowedDomains }: LoginPageProps) {
  return (
    <div>
      {/* Architectural dark hero band matching 3fconstruction.net */}
      <section className="relative overflow-hidden bg-[var(--color-ink)] text-white">
        <div
          className="pointer-events-none absolute inset-x-0 top-0 h-1 bg-[var(--color-brand)]"
          aria-hidden="true"
        />
        <div className="mx-auto max-w-6xl px-4 py-16 sm:px-6 sm:py-24 lg:px-8">
          <div className="max-w-3xl">
            <div className="inline-flex items-center gap-2 rounded-full border border-white/15 bg-white/5 px-3.5 py-1.5 text-xs font-semibold tracking-wide text-white/90">
              <ShieldCheck className="h-3.5 w-3.5 text-[var(--color-brand)]" aria-hidden="true" />
              <span>ZERO-KNOWLEDGE E2EE &bull; HOSTED 100% ON CLOUDFLARE</span>
            </div>

            <h1 className="mt-6 font-display text-4xl font-bold tracking-tight text-white sm:text-5xl">
              {appName}
            </h1>
            <p className="mt-4 text-base leading-relaxed text-white/80 sm:text-lg">
              Securely deliver architectural drawings, permit packages, contracts, inspection
              videos, and project files up to <strong className="text-white">1 GB</strong> with
              browser-side AES-256-GCM encryption, triple-layer encryption at rest, email OTP
              verification, and one-click burn links.
            </p>

            <div className="mt-8 flex flex-col items-start gap-4 sm:flex-row sm:items-center">
              <a
                href="/api/auth/login"
                className="inline-flex min-h-[48px] items-center gap-2 rounded-lg bg-[var(--color-brand-dark)] px-6 py-3 text-sm font-semibold text-white shadow-lg transition hover:bg-[var(--color-brand-deep)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white"
              >
                <span>Sign in with WorkOS</span>
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </a>
              <p className="text-xs text-white/70">
                Authorized sender domains:{' '}
                <strong className="text-white">
                  {allowedDomains.length > 0 ? allowedDomains.join(', ') : 'Configured org domains'}
                </strong>
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Capabilities grid on crisp white & warm stone surface */}
      <section className="bg-[var(--color-stone-bg)] py-14 sm:py-16">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8">
          <div className="max-w-2xl">
            <h2 className="font-display text-2xl font-bold tracking-tight text-[var(--color-ink)] sm:text-3xl">
              Built for Institutional Real Estate &amp; Construction Security
            </h2>
            <p className="mt-2 text-sm leading-relaxed text-[var(--color-ink-muted)]">
              Engineered for 3F Construction and Monroe Residential project teams exchanging
              sensitive bids, plans, and owner documents with external partners.
            </p>
          </div>

          <div className="mt-8 grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
            <article className="rounded-xl border border-[var(--color-stone-border)] bg-white p-6">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-[var(--color-brand-tint)]">
                <Lock className="h-5 w-5 text-[var(--color-brand-dark)]" aria-hidden="true" />
              </div>
              <h3 className="mt-4 font-display text-base font-bold text-[var(--color-ink)]">
                Zero-Knowledge E2EE
              </h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[var(--color-ink-muted)]">
                Files and filenames are encrypted in your browser with STREAM AES-256-GCM before
                leaving your device.
              </p>
            </article>

            <article className="rounded-xl border border-[var(--color-stone-border)] bg-white p-6">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-[var(--color-brand-tint)]">
                <HardDrive className="h-5 w-5 text-[var(--color-brand-dark)]" aria-hidden="true" />
              </div>
              <h3 className="mt-4 font-display text-base font-bold text-[var(--color-ink)]">
                Up to 1 GB Streamed
              </h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[var(--color-ink-muted)]">
                Fast 16 MB multipart uploads to Cloudflare R2 with per-share SSE-C encryption at
                rest and zero egress fees.
              </p>
            </article>

            <article className="rounded-xl border border-[var(--color-stone-border)] bg-white p-6">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-[var(--color-brand-tint)]">
                <MailCheck className="h-5 w-5 text-[var(--color-brand-dark)]" aria-hidden="true" />
              </div>
              <h3 className="mt-4 font-display text-base font-bold text-[var(--color-ink)]">
                Email OTP or Password
              </h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[var(--color-ink-muted)]">
                Lock transfers to specific recipient emails via Cloudflare Email Service OTPs, a
                password, or both.
              </p>
            </article>

            <article className="rounded-xl border border-[var(--color-stone-border)] bg-white p-6">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-[var(--color-brand-tint)]">
                <Flame className="h-5 w-5 text-[var(--color-brand-dark)]" aria-hidden="true" />
              </div>
              <h3 className="mt-4 font-display text-base font-bold text-[var(--color-ink)]">
                One-Click Burn &amp; Expiry
              </h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[var(--color-ink-muted)]">
                Auto-delete immediately after a single download (Safe-Links safe) or expire on a
                custom schedule.
              </p>
            </article>
          </div>
        </div>
      </section>

      {/* External recipient FAQ section (high-value UX + SEO + LLM friendly) */}
      <section className="bg-white py-14">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8">
          <h2 className="font-display text-2xl font-bold tracking-tight text-[var(--color-ink)]">
            Receiving a File from 3F Construction or Monroe Residential?
          </h2>
          <div className="mt-6 grid gap-6 md:grid-cols-3">
            <div className="rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-5">
              <h3 className="font-display text-sm font-bold text-[var(--color-ink)]">
                No Account Required
              </h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[var(--color-ink-muted)]">
                Open the encrypted link you received directly in Chrome, Edge, Safari, or Firefox.
                External recipients never need to sign up or install software.
              </p>
            </div>
            <div className="rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-5">
              <h3 className="font-display text-sm font-bold text-[var(--color-ink)]">
                Browser-Side Decryption
              </h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[var(--color-ink-muted)]">
                Files stream directly to your disk and verify AES-256-GCM cryptographic integrity
                locally so large 1 GB drawing sets download smoothly.
              </p>
            </div>
            <div className="rounded-xl border border-[var(--color-stone-border)] bg-[var(--color-stone-bg)] p-5">
              <h3 className="font-display text-sm font-bold text-[var(--color-ink)]">
                Need Assistance?
              </h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[var(--color-ink-muted)]">
                If your transfer link expired or burned after download, contact your 3F Construction
                or Monroe Residential project representative for a fresh link.
              </p>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
