import '@fontsource-variable/public-sans';
import '@fontsource-variable/urbanist';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import './index.css';

// Recover cleanly if a stale tab tries to import a lazy chunk removed by a newer deploy (fixes M-1)
window.addEventListener('vite:preloadError', (event) => {
  event.preventDefault();
  const key = '3f_share_chunk_reload_at';
  const last = Number(sessionStorage.getItem(key) || '0');
  if (Date.now() - last > 30_000) {
    sessionStorage.setItem(key, String(Date.now()));
    window.location.reload();
  }
});

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
