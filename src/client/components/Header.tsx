import { Lock, LogOut, LayoutDashboard, UploadCloud } from 'lucide-react';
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
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
      <div className="mx-auto flex max-w-5xl items-center justify-between px-4 py-3 sm:px-6">
        <button
          type="button"
          onClick={() => onNavigate('/')}
          className="flex items-center gap-2.5 text-left focus:outline-none"
        >
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-amber-500/15 ring-1 ring-amber-500/40">
            <Lock className="h-4 w-4 text-amber-400" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-white">{appName}</div>
            <div className="text-[11px] text-slate-400">Zero-Knowledge E2EE Transfer</div>
          </div>
        </button>

        {user ? (
          <div className="flex items-center gap-2 sm:gap-3">
            <nav className="flex items-center rounded-lg border border-slate-800 bg-slate-900/80 p-1">
              <button
                type="button"
                onClick={() => onNavigate('/')}
                className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
                  currentPath === '/'
                    ? 'bg-amber-500 text-slate-950'
                    : 'text-slate-300 hover:text-white'
                }`}
              >
                <UploadCloud className="h-3.5 w-3.5" />
                <span>Send</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('/dashboard')}
                className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
                  currentPath === '/dashboard'
                    ? 'bg-amber-500 text-slate-950'
                    : 'text-slate-300 hover:text-white'
                }`}
              >
                <LayoutDashboard className="h-3.5 w-3.5" />
                <span>My Shares</span>
              </button>
            </nav>

            <div className="hidden items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-1.5 text-xs text-slate-300 md:flex">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              <span className="max-w-[180px] truncate">{user.email}</span>
            </div>

            <button
              type="button"
              onClick={onLogout}
              title="Sign out"
              className="flex items-center gap-1.5 rounded-lg border border-slate-800 px-2.5 py-1.5 text-xs text-slate-300 transition hover:border-slate-700 hover:bg-slate-900 hover:text-white"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Sign out</span>
            </button>
          </div>
        ) : (
          <div className="flex items-center gap-3 text-xs text-slate-400">
            <span className="hidden sm:inline">Hosted on Cloudflare</span>
            <button
              type="button"
              onClick={() => onNavigate('/privacy')}
              className="text-slate-300 hover:text-white"
            >
              Privacy
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
