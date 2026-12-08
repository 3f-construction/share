import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import { Loader2 } from 'lucide-react';
import type { AuthMeResponse } from '../shared/types';
import { fetchAuthMe, postLogout } from './lib/api';
import { Header } from './components/Header';
import { Footer } from './components/Footer';
import { LoginPage } from './pages/LoginPage';

// Route-level code splitting for fast initial LCP / Lighthouse ~100 score
const UploadPage = lazy(() =>
  import('./pages/UploadPage').then((m) => ({ default: m.UploadPage })),
);
const DashboardPage = lazy(() =>
  import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })),
);
const DownloadPage = lazy(() =>
  import('./pages/DownloadPage').then((m) => ({ default: m.DownloadPage })),
);
const PrivacyPage = lazy(() =>
  import('./pages/PrivacyPage').then((m) => ({ default: m.PrivacyPage })),
);
const UnauthorizedPage = lazy(() =>
  import('./pages/UnauthorizedPage').then((m) => ({ default: m.UnauthorizedPage })),
);

function parseRoute(pathname: string):
  | { view: 'share'; shareId: string }
  | { view: 'dashboard' }
  | { view: 'unauthorized' }
  | { view: 'privacy' }
  | { view: 'home' } {
  const shareMatch = /^\/s\/([A-Za-z0-9_-]{8,64})\/?$/.exec(pathname);
  if (shareMatch?.[1]) {
    return { view: 'share', shareId: shareMatch[1] };
  }
  if (pathname === '/dashboard') return { view: 'dashboard' };
  if (pathname === '/unauthorized') return { view: 'unauthorized' };
  if (pathname === '/privacy') return { view: 'privacy' };
  return { view: 'home' };
}

function PageFallback() {
  return (
    <div className="flex min-h-[55vh] items-center justify-center bg-[var(--color-stone-bg)]">
      <Loader2 className="h-7 w-7 animate-spin text-[var(--color-brand-dark)]" />
    </div>
  );
}

export function App() {
  const [pathname, setPathname] = useState(() => window.location.pathname);
  const [auth, setAuth] = useState<AuthMeResponse | null>(null);
  const [loadingAuth, setLoadingAuth] = useState(true);

  const navigate = useCallback((nextPath: string) => {
    if (nextPath !== window.location.pathname) {
      window.history.pushState({}, '', nextPath);
      setPathname(nextPath);
      window.scrollTo({ top: 0 });
    }
  }, []);

  useEffect(() => {
    const onPopState = () => setPathname(window.location.pathname);
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const route = parseRoute(pathname);

  useEffect(() => {
    if (route.view === 'share') {
      setLoadingAuth(false);
      return;
    }
    let active = true;
    void fetchAuthMe()
      .then((res) => {
        if (active) setAuth(res);
      })
      .catch(() => {
        if (active) setAuth(null);
      })
      .finally(() => {
        if (active) setLoadingAuth(false);
      });
    return () => {
      active = false;
    };
  }, [route.view]);

  const handleLogout = async () => {
    try {
      await postLogout();
    } catch {
      // ignore
    }
    setAuth((prev) => (prev ? { ...prev, authenticated: false, user: null } : null));
    navigate('/');
  };

  const appName = auth?.config.appName || '3F Secure Share';
  const allowedDomains = auth?.config.allowedDomains || [
    '3fconstruction.net',
    'monroeresidential.com',
  ];

  return (
    <div className="flex min-h-screen flex-col bg-white text-[var(--color-ink)]">
      <Header
        appName={appName}
        user={route.view === 'share' ? null : auth?.user ?? null}
        currentPath={pathname}
        onNavigate={navigate}
        onLogout={() => void handleLogout()}
      />

      <main id="main-content" className="flex-1">
        <Suspense fallback={<PageFallback />}>
          {route.view === 'share' ? (
            <DownloadPage shareId={route.shareId} />
          ) : route.view === 'privacy' ? (
            <PrivacyPage appName={appName} onBack={() => navigate('/')} />
          ) : route.view === 'unauthorized' ? (
            <UnauthorizedPage
              reason={new URLSearchParams(window.location.search).get('reason')}
              allowedDomains={allowedDomains}
              onGoHome={() => navigate('/')}
            />
          ) : loadingAuth ? (
            <LoginPage appName={appName} allowedDomains={allowedDomains} />
          ) : !auth?.authenticated || !auth.user ? (
            <LoginPage appName={appName} allowedDomains={allowedDomains} />
          ) : route.view === 'dashboard' ? (
            <DashboardPage
              maxExpiryDays={auth.config.maxExpiryDays}
              onNewShare={() => navigate('/')}
            />
          ) : (
            <UploadPage
              maxShareBytes={auth.config.maxShareBytes}
              maxExpiryDays={auth.config.maxExpiryDays}
              defaultOneClickExpiryDays={auth.config.defaultOneClickExpiryDays}
              onGoDashboard={() => navigate('/dashboard')}
            />
          )}
        </Suspense>
      </main>

      <Footer onNavigate={navigate} />
    </div>
  );
}
