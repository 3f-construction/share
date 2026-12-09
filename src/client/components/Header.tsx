import { FileInput, LayoutDashboard, LogOut, ShieldCheck, UploadCloud } from 'lucide-react';
import type { AuthUser } from '../../shared/types';

interface HeaderProps {
  appName: string;
  user: AuthUser | null;
  currentPath: string;
  onNavigate: (path: string) => void;
  onLogout: () => void;
}

export function Header({ appName, user, currentPath, onNavigate, onLogout }: HeaderProps) {
  return (
    <header className="sticky top-0 z-40 border-b border-white/10 bg-[var(--color-ink)] text-white">
      <div className="mx-auto flex h-20 max-w-6xl items-center justify-between gap-3 px-4 sm:h-24 sm:px-6 lg:px-8">
        <a
          href="/"
          onClick={(e) => {
            if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
            e.preventDefault();
            onNavigate('/');
          }}
          aria-label={`${appName} Home`}
          className="inline-flex min-h-[48px] shrink-0 items-center gap-2.5 text-left focus-visible:rounded focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--color-brand)] sm:gap-3.5"
        >
          <img
            src="/logo-white.svg"
            alt="3F Construction"
            width={400}
            height={93}
            fetchPriority="high"
            decoding="async"
            className="h-9 w-auto sm:h-11 lg:h-12"
          />
          <span className="hidden h-6 w-px bg-white/25 sm:inline-block sm:h-7" aria-hidden="true" />
          <span className="hidden items-center gap-1.5 font-display text-sm font-semibold tracking-wide text-white/90 sm:inline-flex">
            <ShieldCheck className="h-4 w-4 text-[var(--color-brand)]" aria-hidden="true" />
            <span>SECURE SHARE</span>
          </span>
        </a>

        {user ? (
          <div className="flex items-center gap-2 sm:gap-3">
            <nav
              aria-label="Primary"
              className="flex items-center rounded-lg border border-white/15 bg-white/5 p-1"
            >
              <button
                type="button"
                onClick={() => onNavigate('/')}
                className={`inline-flex min-h-[36px] items-center gap-1.5 rounded-md px-3 text-xs font-semibold transition ${
                  currentPath === '/'
                    ? 'bg-[var(--color-brand-dark)] text-white'
                    : 'text-white/80 hover:text-white'
                }`}
              >
                <UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Send</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('/request')}
                className={`inline-flex min-h-[36px] items-center gap-1.5 rounded-md px-3 text-xs font-semibold transition ${
                  currentPath === '/request'
                    ? 'bg-[var(--color-brand-dark)] text-white'
                    : 'text-white/80 hover:text-white'
                }`}
              >
                <FileInput className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Request</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('/dashboard')}
                className={`inline-flex min-h-[36px] items-center gap-1.5 rounded-md px-3 text-xs font-semibold transition ${
                  currentPath === '/dashboard'
                    ? 'bg-[var(--color-brand-dark)] text-white'
                    : 'text-white/80 hover:text-white'
                }`}
              >
                <LayoutDashboard className="h-3.5 w-3.5" aria-hidden="true" />
                <span>My Shares</span>
              </button>
            </nav>

            <div className="hidden items-center gap-2 rounded-lg border border-white/15 bg-white/5 px-3 py-1.5 text-xs text-white/85 md:flex">
              <span className="h-2 w-2 rounded-full bg-emerald-400" aria-hidden="true" />
              <span className="max-w-[180px] truncate">{user.email}</span>
            </div>

            <button
              type="button"
              onClick={onLogout}
              aria-label="Sign out"
              className="inline-flex min-h-[38px] items-center gap-1.5 rounded-lg border border-white/15 px-3 text-xs font-medium text-white/85 transition hover:border-white/30 hover:bg-white/10 hover:text-white"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">Sign out</span>
            </button>
          </div>
        ) : (
          <nav aria-label="Utility" className="flex items-center gap-4 text-xs font-medium">
            <a
              href="https://3fconstruction.net/"
              target="_blank"
              rel="noopener noreferrer"
              className="hidden text-white/75 transition hover:text-white sm:inline"
            >
              3fconstruction.net
            </a>
            <a
              href="/privacy"
              onClick={(e) => {
                if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
                e.preventDefault();
                onNavigate('/privacy');
              }}
              className="inline-flex min-h-[44px] items-center px-1 text-white/85 transition hover:text-white"
            >
              Security &amp; Privacy
            </a>
          </nav>
        )}
      </div>
    </header>
  );
}
