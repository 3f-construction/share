import { useCallback, useEffect, useState } from 'react';
import { Loader2 } from 'lucide-react';
import type { AuthMeResponse } from '../shared/types';
import { fetchAuthMe, postLogout } from './lib/api';
import { Header } from './components/Header';
import { LoginPage } from './pages/LoginPage';
import { UnauthorizedPage } from './pages/UnauthorizedPage';
import { PrivacyPage } from './pages/PrivacyPage';
import { UploadPage } from './pages/UploadPage';
import { DashboardPage } from './pages/DashboardPage';
import { DownloadPage } from './pages/DownloadPage';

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

export function App() {
  const [pathname, setPathname] = useState(() => window.location.pathname);
  const [auth, setAuth] = useState<AuthMeResponse | null>(null);
  const [loadingAuth, setLoadingAuth] = useState(true);

  const navigate = useCallback((nextPath: string) => {
    if (nextPath !== window.location.pathname) {
      window.history.pushState({}, '', nextPath);
      setPathname(nextPath);
    }
  }, []);

  useEffect(() => {
    const onPopState = () => setPathname(window.location.pathname);
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const route = parseRoute(pathname);

  useEffect(() => {
    // Public share download routes do not require loading sender auth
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
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <Header
        appName={appName}
        user={route.view === 'share' ? null : auth?.user ?? null}
        currentPath={pathname}
        onNavigate={navigate}
        onLogout={() => void handleLogout()}
      />

      <main>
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
          <div className="flex min-h-[60vh] items-center justify-center">
            <Loader2 className="h-7 w-7 animate-spin text-amber-400" />
          </div>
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
      </main>
    </div>
  );
}
