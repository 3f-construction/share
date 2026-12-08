// Same-origin Service Worker for pull-driven, memory-safe streaming downloads (up to 1 GiB).
// Scoped to /sw-download/ with true pull() backpressure: the page only sends the next
// decrypted chunk when the browser's download stream calls pull().

const activeStreams = new Map();

self.addEventListener('message', (event) => {
  const data = event.data;
  if (!data || data.type !== 'register-download' || !data.token || !event.ports || !event.ports[0]) {
    return;
  }

  const port = event.ports[0];
  const filename = typeof data.filename === 'string' ? data.filename : 'download';
  const size = typeof data.size === 'number' && data.size >= 0 ? data.size : null;

  let pendingPull = null;
  let closed = false;

  const stream = new ReadableStream(
    {
      start(controller) {
        port.onmessage = (msgEvent) => {
          const payload = msgEvent.data;
          if (!payload || closed) return;
          if (payload.type === 'chunk' && payload.bytes) {
            controller.enqueue(new Uint8Array(payload.bytes));
            if (pendingPull) {
              const resolve = pendingPull;
              pendingPull = null;
              resolve();
            }
          } else if (payload.type === 'end') {
            closed = true;
            controller.close();
            if (pendingPull) {
              const resolve = pendingPull;
              pendingPull = null;
              resolve();
            }
            port.close();
          } else if (payload.type === 'abort') {
            closed = true;
            controller.error(new Error(payload.reason || 'Decryption aborted'));
            if (pendingPull) {
              const resolve = pendingPull;
              pendingPull = null;
              resolve();
            }
            port.close();
          }
        };
      },
      pull() {
        if (closed) return;
        return new Promise((resolve) => {
          pendingPull = resolve;
          port.postMessage({ type: 'pull' });
        });
      },
      cancel() {
        closed = true;
        try {
          port.postMessage({ type: 'cancel' });
          port.close();
        } catch {
          // Ignore closed port
        }
      },
    },
    { highWaterMark: 1 },
  );

  const timerId = setTimeout(() => {
    const stale = activeStreams.get(data.token);
    if (stale) {
      activeStreams.delete(data.token);
      closed = true;
      try {
        stale.port.postMessage({ type: 'cancel' });
        stale.port.close();
      } catch {
        // Ignore closed port
      }
    }
  }, 60_000);

  activeStreams.set(data.token, { stream, filename, size, port, timerId });
  port.postMessage({ type: 'ready' });
});

function buildContentDisposition(filename) {
  try {
    const safe =
      typeof filename.toWellFormed === 'function' ? filename.toWellFormed() : filename;
    const asciiFallback = safe.replace(/[^\x20-\x7e]/g, '_').replace(/["\\;]/g, '_');
    const encoded = encodeURIComponent(safe).replace(
      /['()*]/g,
      (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase(),
    );
    return `attachment; filename="${asciiFallback || 'download'}"; filename*=UTF-8''${encoded || 'download'}`;
  } catch {
    return 'attachment; filename="download"';
  }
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
  clearTimeout(entry.timerId);

  try {
    entry.port.postMessage({ type: 'claimed' });
  } catch {
    // Ignore closed port
  }

  const headers = new Headers({
    'Content-Type': 'application/octet-stream',
    'Content-Disposition': buildContentDisposition(entry.filename),
    'Content-Security-Policy': "default-src 'none'; sandbox",
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store, no-cache',
  });
  if (entry.size !== null) {
    headers.set('Content-Length', String(entry.size));
  }

  event.respondWith(new Response(entry.stream, { status: 200, headers }));
});
