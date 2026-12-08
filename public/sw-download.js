// Same-origin Service Worker for memory-safe streaming downloads (up to 1 GiB)
// Receives decrypted plaintext chunks via MessageChannel and streams them to the browser's
// native download manager with strict Content-Disposition: attachment headers.

const activeStreams = new Map();

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('message', (event) => {
  const data = event.data;
  if (!data || data.type !== 'register-download' || !data.token || !event.ports || !event.ports[0]) {
    return;
  }

  const port = event.ports[0];
  const filename = typeof data.filename === 'string' ? data.filename : 'download';
  const size = typeof data.size === 'number' && data.size >= 0 ? data.size : null;

  const stream = new ReadableStream({
    start(controller) {
      port.onmessage = (msgEvent) => {
        const payload = msgEvent.data;
        if (!payload) return;
        if (payload.type === 'chunk' && payload.bytes) {
          controller.enqueue(new Uint8Array(payload.bytes));
          port.postMessage({ type: 'ack' });
        } else if (payload.type === 'end') {
          controller.close();
          port.close();
        } else if (payload.type === 'abort') {
          controller.error(new Error(payload.reason || 'Decryption aborted'));
          port.close();
        }
      };
    },
    cancel() {
      try {
        port.postMessage({ type: 'cancel' });
        port.close();
      } catch {
        // Ignore closed port
      }
    },
  });

  activeStreams.set(data.token, { stream, filename, size, createdAt: Date.now() });

  // Clean up unclaimed tokens after 60s
  setTimeout(() => {
    activeStreams.delete(data.token);
  }, 60_000);

  port.postMessage({ type: 'ready' });
});

function buildContentDisposition(filename) {
  const asciiFallback = filename.replace(/[^\x20-\x7e]/g, '_').replace(/["\\;]/g, '_');
  const encoded = encodeURIComponent(filename).replace(
    /['()*]/g,
    (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase(),
  );
  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encoded}`;
}

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith('/sw-download/')) {
    return;
  }

  const token = url.pathname.slice('/sw-download/'.length);
  const entry = activeStreams.get(token);
  if (!entry) {
    event.respondWith(new Response('Download link expired', { status: 404 }));
    return;
  }
  activeStreams.delete(token);

  const headers = new Headers({
    'Content-Type': 'application/octet-stream',
    'Content-Disposition': buildContentDisposition(entry.filename),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store, no-cache',
  });
  if (entry.size !== null) {
    headers.set('Content-Length', String(entry.size));
  }

  event.respondWith(new Response(entry.stream, { status: 200, headers }));
});
