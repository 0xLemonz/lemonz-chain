/**
 * Phase 17B — behavioral regression for @sucuk #846 (P1) + P2 in `public/sw.js`:
 *
 *   - `.wasm` files under fixed names (`/prover/*.wasm`) are NETWORK-FIRST with cache
 *     fallback: an updated proving wasm must be picked up (never pinned to a stale
 *     cache-first copy), while an offline request still answers from cache.
 *   - content-hashed `/assets/*` stays cache-first (no network hit on repeat).
 *   - a non-200 navigation response (502/503 during a deploy) never overwrites the
 *     cached offline `/index.html`.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import vm from 'node:vm';
import { describe, expect, it } from 'vitest';

const SW_PATH = resolve(__dirname, '../public/sw.js');
const ORIGIN = 'https://wallet.example';

type Handler = (event: { request: any; respondWith: (p: Promise<Response>) => void; waitUntil?: (p: Promise<unknown>) => void }) => void;

function makeSw(fetchImpl: (req: any) => Promise<Response>) {
  const store = new Map<string, Response>();
  const listeners: Record<string, Handler> = {};
  const norm = (req: any): string =>
    typeof req === 'string' ? new URL(req, ORIGIN).href : new URL(req.url).href;
  const cacheObj = {
    put: async (req: any, res: Response) => {
      store.set(norm(req), res.clone());
    },
    addAll: async () => undefined,
    match: async (req: any) => store.get(norm(req))?.clone(),
  };
  const caches = {
    open: async () => cacheObj,
    match: async (req: any) => store.get(norm(req))?.clone(),
    keys: async () => [],
    delete: async () => true,
  };
  const self = {
    location: { origin: ORIGIN },
    addEventListener: (type: string, fn: Handler) => {
      listeners[type] = fn;
    },
    skipWaiting: async () => undefined,
    clients: { claim: async () => undefined },
  };
  const sandbox = { self, caches, fetch: fetchImpl, URL, Response, console };
  vm.runInNewContext(readFileSync(SW_PATH, 'utf8'), sandbox);
  return { listeners, store, norm };
}

function reqOf(path: string, mode: 'cors' | 'navigate' = 'cors') {
  return { url: new URL(path, ORIGIN).href, method: 'GET', mode };
}

async function dispatch(listeners: Record<string, Handler>, request: any): Promise<Response | undefined> {
  let out: Promise<Response> | undefined;
  listeners.fetch!({ request, respondWith: (p) => { out = p; } });
  return out ? await out : undefined;
}

const tick = () => new Promise((r) => setTimeout(r, 5));

describe('wallet-pwa sw.js — fixed-name .wasm is network-first, hashed assets cache-first', () => {
  it('.wasm refresh: network-first picks up new bytes, offline falls back to cache', async () => {
    let online = true;
    let version = 'v1';
    let fetchCalls = 0;
    const sw = makeSw(async () => {
      fetchCalls += 1;
      if (!online) throw new Error('offline');
      return new Response(version, { status: 200, headers: { 'content-type': 'application/wasm' } });
    });
    sw.listeners.install!({ request: null as any, respondWith: () => undefined, waitUntil: () => undefined } as never);
    await tick();

    const req = reqOf('/prover/lec_shielded_prover_wasm_bg.wasm');
    const first = await dispatch(sw.listeners, req);
    expect(await first!.text()).toBe('v1');
    expect(fetchCalls).toBe(1);
    await tick();
    expect(sw.store.size).toBeGreaterThanOrEqual(1);

    // Server publishes a new wasm at the SAME fixed filename: the SW must fetch it, not
    // serve the stale cache-first copy.
    version = 'v2';
    const second = await dispatch(sw.listeners, req);
    expect(await second!.text()).toBe('v2');
    expect(fetchCalls).toBe(2);
    await tick();

    // Offline: falls back to the latest cached wasm copy.
    online = false;
    const offline = await dispatch(sw.listeners, req);
    expect(await offline!.text()).toBe('v2');
  });

  it('Phase 24C: a 200 text/html response on a .wasm path is never cached (no cache poisoning)', async () => {
    let mode: 'wasm' | 'html' = 'wasm';
    const sw = makeSw(async () => {
      if (mode === 'html') {
        return new Response('<html>deploy fallback</html>', {
          status: 200,
          headers: { 'content-type': 'text/html; charset=utf-8' },
        });
      }
      return new Response('wasm-bytes-v1', { status: 200, headers: { 'content-type': 'application/wasm' } });
    });
    const req = reqOf('/prover/lec_shielded_prover_wasm_bg.wasm');
    // Prime the cache with a real wasm response.
    expect(await (await dispatch(sw.listeners, req))!.text()).toBe('wasm-bytes-v1');
    await tick();
    expect(await sw.store.get(new URL(req.url).href)!.clone().text()).toBe('wasm-bytes-v1');

    // Server now answers 200 text/html at the same .wasm URL: the SW passes it through
    // but must NOT overwrite the cached wasm copy.
    mode = 'html';
    expect(await (await dispatch(sw.listeners, req))!.text()).toBe('<html>deploy fallback</html>');
    await tick();
    const cached = sw.store.get(new URL(req.url).href)!;
    expect(cached.headers.get('content-type')).toContain('wasm');
    expect(await cached.clone().text()).toBe('wasm-bytes-v1');
  });

  it('content-hashed /assets/* stays cache-first (repeat request never hits network)', async () => {
    let fetchCalls = 0;
    const sw = makeSw(async () => {
      fetchCalls += 1;
      return new Response(`asset-${fetchCalls}`, { status: 200 });
    });
    const req = reqOf('/assets/index-F8s6y6nr.js');
    const a = await dispatch(sw.listeners, req);
    expect(await a!.text()).toBe('asset-1');
    await tick();
    const b = await dispatch(sw.listeners, req);
    expect(await b!.text()).toBe('asset-1');
    expect(fetchCalls).toBe(1);
  });

  it('a 502/503 navigation response never overwrites the cached offline /index.html', async () => {
    let status = 200;
    let body = '<html>good shell</html>';
    const sw = makeSw(async () => new Response(body, { status }));
    // Seed the offline shell (install addAll is a no-op in the fake, so seed via a 200 nav).
    const good = await dispatch(sw.listeners, reqOf('/some/route', 'navigate'));
    expect(await good!.text()).toBe('<html>good shell</html>');
    await tick();
    const cachedUrl = new URL('/index.html', ORIGIN).href;
    expect(await sw.store.get(cachedUrl)!.clone().text()).toBe('<html>good shell</html>');

    // Deploy error page: must NOT replace the cached shell.
    status = 502;
    body = '<html>502 Bad Gateway</html>';
    const bad = await dispatch(sw.listeners, reqOf('/other/route', 'navigate'));
    expect(await bad!.text()).toBe('<html>502 Bad Gateway</html>');
    await tick();
    expect(await sw.store.get(cachedUrl)!.clone().text()).toBe('<html>good shell</html>');
  });

  it('never intercepts API paths or non-GET requests', () => {
    const sw = makeSw(async () => new Response('x'));
    for (const path of ['/v1/tip', '/v1/submit', '/ohttp', '/ohttp-config']) {
      let called = false;
      sw.listeners.fetch!({ request: reqOf(path), respondWith: () => { called = true; } });
      expect(called, path).toBe(false);
    }
    let called = false;
    sw.listeners.fetch!({ request: { url: `${ORIGIN}/v1/submit`, method: 'POST', mode: 'cors' }, respondWith: () => { called = true; } });
    expect(called).toBe(false);
  });
});
