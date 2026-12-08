import { ArrowRight, Flame, HardDrive, Lock, MailCheck, ShieldCheck } from 'lucide-react';

interface LoginPageProps {
  appName: string;
  allowedDomains: string[];
}

export function LoginPage({ appName, allowedDomains }: LoginPageProps) {
  return (
    <div className="mx-auto max-w-4xl px-4 py-12 sm:px-6 sm:py-20">
      <div className="rounded-3xl border border-slate-800 bg-slate-900/70 p-8 shadow-2xl sm:p-12">
        <div className="inline-flex items-center gap-2 rounded-full border border-amber-500/30 bg-amber-500/10 px-3 py-1 text-xs font-medium text-amber-300">
          <ShieldCheck className="h-3.5 w-3.5" />
          <span>End-to-End Encrypted • Hosted 100% on Cloudflare</span>
        </div>

        <h1 className="mt-5 text-3xl font-bold tracking-tight text-white sm:text-4xl">
          {appName}
        </h1>
        <p className="mt-3 max-w-2xl text-base leading-relaxed text-slate-300">
          Securely send drawings, contracts, site photos, and large project files up to{' '}
          <strong className="text-white">1 GB</strong> with zero-knowledge browser encryption,
          triple-layer encryption at rest, email OTP verification, and one-click burn links.
        </p>

        <div className="mt-8 flex flex-wrap items-center gap-4">
          <a
            href="/api/auth/login"
            className="inline-flex items-center gap-2 rounded-xl bg-amber-500 px-6 py-3 text-sm font-semibold text-slate-950 shadow-lg shadow-amber-500/20 transition hover:bg-amber-400"
          >
            <span>Sign in with WorkOS</span>
            <ArrowRight className="h-4 w-4" />
          </a>
          <div className="text-xs text-slate-400">
            Authorized sender domains:{' '}
            <span className="font-medium text-slate-200">
              {allowedDomains.length > 0 ? allowedDomains.join(', ') : 'Configured org domains'}
            </span>
          </div>
        </div>

        <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-2xl border border-slate-800 bg-slate-950/60 p-4">
            <Lock className="h-5 w-5 text-amber-400" />
            <h3 className="mt-3 text-sm font-semibold text-white">Zero-Knowledge E2EE</h3>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              Files and filenames are encrypted with AES-256-GCM in your browser before upload.
            </p>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-950/60 p-4">
            <HardDrive className="h-5 w-5 text-emerald-400" />
            <h3 className="mt-3 text-sm font-semibold text-white">Up to 1 GB Fast</h3>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              Streamed 16 MB multipart uploads to Cloudflare R2 with per-share SSE-C at rest.
            </p>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-950/60 p-4">
            <MailCheck className="h-5 w-5 text-sky-400" />
            <h3 className="mt-3 text-sm font-semibold text-white">Email or Password Lock</h3>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              Restrict access to specific recipient emails via Cloudflare Email OTP or a password.
            </p>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-950/60 p-4">
            <Flame className="h-5 w-5 text-rose-400" />
            <h3 className="mt-3 text-sm font-semibold text-white">One-Click Burn</h3>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              Auto-destruct after 1 download or set time-limited expiration with instant kill switch.
            </p>
          </div>
        </div>

        <p className="mt-8 border-t border-slate-800 pt-5 text-xs text-slate-400">
          Received a file share link from someone at 3F Construction or Monroe Residential? Open the
          link directly in your browser — external recipients never need an account.
        </p>
      </div>
    </div>
  );
}
