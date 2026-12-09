import { Component, lazy, Suspense, useCallback, useEffect, useState, type ReactNode } from 'react';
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
const RequestFilesPage = lazy(() =>
  import('./pages/RequestFilesPage').then((m) => ({ default: m.RequestFilesPage })),
);
const RequestUploadPage = lazy(() =>
  import('./pages/RequestUploadPage').then((m) => ({ default: m.RequestUploadPage })),
);
const PrivacyPage = lazy(() =>
  import('./pages/PrivacyPage').then((m) => ({ default: m.PrivacyPage })),
);
const UnauthorizedPage = lazy(() =>
  import('./pages/UnauthorizedPage').then((m) => ({ default: m.UnauthorizedPage })),
);

class RouteErrorBoundary extends Component<
  { children: ReactNode },
  { hasError: boolean }
> {
  state = { hasError: false };

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  componentDidCatch(error: Error) {
    console.error('Route render error:', error.message);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="bg-[var(--color-stone-bg)] py-16">
          <div className="mx-auto max-w-md px-4 text-center">
            <div className="rounded-2xl border border-[var(--color-stone-border)] bg-white p-8 shadow-sm">
              <h1 className="font-display text-lg font-bold text-[var(--color-ink)]">
                Unable to render this view
              </h1>
              <p className="mt-2 text-sm text-[var(--color-ink-muted)]">
                A newer version may have been deployed or an unexpected error occurred. Reload to
                continue.
              </p>
              <button
                type="button"
                onClick={() => window.location.reload()}
                className="mt-5 rounded-xl bg-[var(--color-brand-dark)] px-5 py-2.5 text-xs font-semibold text-white hover:bg-[var(--color-brand-deep)]"
              >
                Reload Page
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

function parseRoute(pathname: string):
  | { view: 'share'; shareId: string }
  | { view: 'request-upload'; requestId: string }
  | { view: 'request-create' }
  | { view: 'dashboard' }
  | { view: 'unauthorized' }
  | { view: 'privacy' }
  | { view: 'home' } {
  const shareMatch = /^\/s\/([A-Za-z0-9_-]{8,64})\/?$/.exec(pathname);
  if (shareMatch?.[1]) {
    return { view: 'share', shareId: shareMatch[1] };
  }
  const reqMatch = /^\/r\/([A-Za-z0-9_-]{8,64})\/?$/.exec(pathname);
  if (reqMatch?.[1]) {
    return { view: 'request-upload', requestId: reqMatch[1] };
  }
  if (pathname === '/request' || pathname === '/request/') return { view: 'request-create' };
  if (pathname === '/dashboard' || pathname === '/dashboard/') return { view: 'dashboard' };
  if (pathname === '/unauthorized') return { view: 'unauthorized' };
  if (pathname === '/privacy') return { view: 'privacy' };
  return { view: 'home' };
}

function updateRouteHead(view: ReturnType<typeof parseRoute>['view']): void {
  const canonicalEl = document.querySelector<HTMLLinkElement>('link[rel="canonical"]');
  const descEl = document.querySelector<HTMLMetaElement>('meta[name="description"]');

  if (view === 'privacy') {
    document.title = 'Security & Privacy | 3F Secure Share — 3F Construction';
    if (descEl) {
      descEl.content =
        'How 3F Secure Share protects files with client-side AES-256-GCM encryption, Cloudflare R2 SSE-C, automatic deletion, and minimal operational metadata.';
    }
    if (canonicalEl) canonicalEl.href = 'https://share.3fconstruction.net/privacy';
  } else if (view === 'share') {
    document.title = 'Encrypted File Transfer | 3F Secure Share';
    if (canonicalEl) canonicalEl.removeAttribute('href');
  } else if (view === 'request-upload') {
    document.title = 'Secure One-Time File Upload | 3F Secure Share';
    if (canonicalEl) canonicalEl.removeAttribute('href');
  } else if (view === 'request-create') {
    document.title = 'Request Files | 3F Secure Share';
    if (canonicalEl) canonicalEl.removeAttribute('href');
  } else if (view === 'dashboard') {
    document.title = 'My Shares & Requests | 3F Secure Share';
    if (canonicalEl) canonicalEl.removeAttribute('href');
  } else if (view === 'unauthorized') {
    document.title = 'Access Denied | 3F Secure Share';
    if (canonicalEl) canonicalEl.removeAttribute('href');
  } else {
    document.title = '3F Secure Share | End-to-End Encrypted File Transfer — 3F Construction';
    if (descEl) {
      descEl.content =
        'End-to-end encrypted file transfer up to 1 GB (zero-knowledge by default) for 3F Construction & Monroe Residential on Cloudflare.';
    }
    if (canonicalEl) canonicalEl.href = 'https://share.3fconstruction.net/';
  }
}

function PageFallback() {
  return (
    <div className="flex min-h-[55vh] items-center justify-center bg-[var(--color-stone-bg)]">
      <Loader2 className="h-7 w-7 animate-spin text-[var(--color-brand-dark)]" />
    </div>
  );
}

export function App() {
  const [locationKey, setLocationKey] = useState(
    () => window.location.pathname + window.location.search,
  );
  const [auth, setAuth] = useState<AuthMeResponse | null>(null);
  const [loadingAuth, setLoadingAuth] = useState(true);

  const navigate = useCallback((nextPath: string) => {
    const current = window.location.pathname + window.location.search;
    if (nextPath !== current) {
      window.history.pushState({}, '', nextPath);
      setLocationKey(window.location.pathname + window.location.search);
      window.scrollTo({ top: 0 });
    }
  }, []);

  useEffect(() => {
    const onPopState = () => setLocationKey(window.location.pathname + window.location.search);
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const pathname = locationKey.split('?')[0] || '/';
  const search = locationKey.includes('?') ? locationKey.slice(locationKey.indexOf('?')) : '';
  const route = parseRoute(pathname);
  const isPublicTransferRoute = route.view === 'share' || route.view === 'request-upload';

  useEffect(() => {
    updateRouteHead(route.view);
  }, [route.view]);

  useEffect(() => {
    if (isPublicTransferRoute) {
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
  }, [isPublicTransferRoute, route.view]);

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
        user={isPublicTransferRoute ? null : auth?.user ?? null}
        currentPath={pathname}
        onNavigate={navigate}
        onLogout={() => void handleLogout()}
      />

      <main id="main-content" className="flex-1">
        <RouteErrorBoundary key={pathname}>
          <Suspense fallback={<PageFallback />}>
            {route.view === 'share' ? (
              <DownloadPage shareId={route.shareId} />
            ) : route.view === 'request-upload' ? (
              <RequestUploadPage requestId={route.requestId} />
            ) : route.view === 'privacy' ? (
              <PrivacyPage appName={appName} onBack={() => navigate('/')} />
            ) : route.view === 'unauthorized' ? (
              <UnauthorizedPage
                reason={new URLSearchParams(search).get('reason')}
                allowedDomains={allowedDomains}
                onGoHome={() => navigate('/')}
              />
            ) : loadingAuth ? (
              <LoginPage appName={appName} allowedDomains={allowedDomains} />
            ) : !auth?.authenticated || !auth.user ? (
              <LoginPage appName={appName} allowedDomains={allowedDomains} />
            ) : route.view === 'request-create' ? (
              <RequestFilesPage
                maxExpiryDays={auth.config.maxExpiryDays}
                onGoDashboard={() => navigate('/dashboard?tab=requests')}
              />
            ) : route.view === 'dashboard' ? (
              <DashboardPage
                maxExpiryDays={auth.config.maxExpiryDays}
                initialSection={
                  new URLSearchParams(search).get('tab') === 'requests' ? 'requests' : 'shares'
                }
                onNewShare={() => navigate('/')}
                onNewRequest={() => navigate('/request')}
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
        </RouteErrorBoundary>
      </main>

      <Footer onNavigate={navigate} />
    </div>
  );
}
