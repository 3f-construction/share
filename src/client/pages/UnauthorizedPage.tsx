import { ShieldAlert } from 'lucide-react';

interface UnauthorizedPageProps {
  reason: string | null;
  allowedDomains: string[];
  onGoHome: () => void;
}

const REASON_MESSAGES: Record<string, { title: string; detail: string }> = {
  domain_not_allowed: {
    title: 'Organization Access Required',
    detail:
      'Your email domain is not authorized to create shares on this service. Please sign in with an approved company email address.',
  },
  email_unverified: {
    title: 'Email Verification Required',
    detail:
      'Your WorkOS account email must be verified before you can sign in to create encrypted shares.',
  },
  oauth_cancelled: {
    title: 'Sign-In Cancelled',
    detail: 'The sign-in flow was cancelled before completion.',
  },
  invalid_state: {
    title: 'Sign-In Session Expired',
    detail: 'Your sign-in state cookie expired or was invalid. Please start sign-in again.',
  },
  auth_failed: {
    title: 'Authentication Failed',
    detail: 'We could not complete sign-in with WorkOS. Please try again in a moment.',
  },
};

export function UnauthorizedPage({ reason, allowedDomains, onGoHome }: UnauthorizedPageProps) {
  const info = (reason && REASON_MESSAGES[reason]) || {
    title: 'Access Denied',
    detail: 'You do not have permission to sign in to this service.',
  };

  return (
    <div className="mx-auto max-w-lg px-4 py-20">
      <div className="rounded-2xl border border-rose-500/30 bg-slate-900/90 p-8 text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-rose-500/15 ring-1 ring-rose-500/30">
          <ShieldAlert className="h-6 w-6 text-rose-400" />
        </div>
        <h1 className="mt-4 text-xl font-semibold text-white">{info.title}</h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-300">{info.detail}</p>
        {allowedDomains.length > 0 && (
          <p className="mt-3 text-xs text-slate-400">
            Allowed sender domains: <strong className="text-slate-200">{allowedDomains.join(', ')}</strong>
          </p>
        )}
        <div className="mt-6 flex justify-center gap-3">
          <button
            type="button"
            onClick={onGoHome}
            className="rounded-xl border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            Back to Home
          </button>
          <a
            href="/api/auth/login"
            className="rounded-xl bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400"
          >
            Try Again
          </a>
        </div>
      </div>
    </div>
  );
}
