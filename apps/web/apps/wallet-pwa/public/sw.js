/* Lemonz Wallet service worker: app-shell cache only. Never caches API responses,
   never caches POST bodies, never sends analytics.
   Versioning note (Phase 3 Wave 2): navigation is network-first and Vite emits content-hashed
   /assets/* (immutable), so a new deploy is picked up without a cache-name bump. If CACHE is ever
   bumped (v2 → v3), update the pinned assertion in packages/core/tests/proving-cache.test.ts in
   the same change; _headers serves /sw.js with Cache-Control: no-cache so browsers re-check it.
   Phase 17B (@sucuk #846 P1): `.wasm` files under fixed names (/prover/*.wasm) are NETWORK-FIRST
   with a cache fallback — cache-first on an unhashed binary would pin old clients to a stale
   proving wasm forever. Only content-hashed `/assets/*` stays cache-first. A non-200 navigation
   response (e.g. 502 during a deploy) never overwrites the cached offline /index.html. */
const CACHE = 'lec-wallet-shell-v2';
const SHELL = ['/', '/index.html', '/manifest.webmanifest', '/icon.svg'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (req.method !== 'GET') return; // never cache POST/OHTTP responses
  if (url.origin !== self.location.origin) return; // never intercept third parties
  if (url.pathname.startsWith('/v1/') || url.pathname === '/ohttp' || url.pathname === '/ohttp-config') return;
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req)
        .then((res) => {
          // Only a real 200 document replaces the offline shell (never a 502/503 deploy error).
          if (res.ok && res.status === 200) {
            const copy = res.clone();
            caches.open(CACHE).then((c) => c.put('/index.html', copy));
          }
          return res;
        })
        .catch(() => caches.match('/index.html').then((r) => r || Response.error())),
    );
    return;
  }
  // Fixed-name binaries (proving wasm etc.): network-first, cache fallback, refresh on 200.
  // Phase 24C (@sucuk #895) — only cache a real `200` whose content-type contains `wasm`;
  // a deploy-time `200 text/html` fallback page must never poison the proving-wasm cache.
  if (url.pathname.endsWith('.wasm')) {
    event.respondWith(
      fetch(req)
        .then((res) => {
          const ct = (res.headers.get('content-type') || '').toLowerCase();
          if (res.ok && res.status === 200 && ct.includes('wasm')) {
            const copy = res.clone();
            caches.open(CACHE).then((c) => c.put(req, copy));
          }
          return res;
        })
        .catch(() => caches.match(req).then((r) => r || Response.error())),
    );
    return;
  }
  // Content-hashed `/assets/*` (Vite) is immutable: cache-first is safe.
  event.respondWith(
    caches.match(req).then(
      (hit) =>
        hit ||
        fetch(req).then((res) => {
          if (res.ok && url.pathname.startsWith('/assets/')) {
            const copy = res.clone();
            caches.open(CACHE).then((c) => c.put(req, copy));
          }
          return res;
        }),
    ),
  );
});
