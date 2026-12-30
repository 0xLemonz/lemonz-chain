/* Lemonz Wallet service worker: app-shell cache only. Never caches API responses,
   never caches POST bodies, never sends analytics.
   Versioning note (Phase 3 Wave 2): navigation is network-first and Vite emits content-hashed
   /assets/* (immutable), so a new deploy is picked up without a cache-name bump. If CACHE is ever
   bumped (v2 → v3), update the pinned assertion in packages/core/tests/proving-cache.test.ts in
   the same change; _headers serves /sw.js with Cache-Control: no-cache so browsers re-check it. */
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
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put('/index.html', copy));
          return res;
        })
        .catch(() => caches.match('/index.html').then((r) => r || Response.error())),
    );
    return;
  }
  event.respondWith(
    caches.match(req).then(
      (hit) =>
        hit ||
        fetch(req).then((res) => {
          if (res.ok && (url.pathname.startsWith('/assets/') || url.pathname.endsWith('.wasm'))) {
            const copy = res.clone();
            caches.open(CACHE).then((c) => c.put(req, copy));
          }
          return res;
        }),
    ),
  );
});
